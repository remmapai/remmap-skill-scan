"""Python stdlib AST analyzer for bundled skill scripts: taint flow, obfuscation, and capabilities."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any

from .rules import Finding, SarifFix, make_finding

_CREDENTIAL_PATH_RE = re.compile(
    r"(?i)("
    r"(?:^|[/\\~]).ssh(?:[/\\]|$)|"
    r"id_(?:rsa|ed25519|ecdsa|dsa)|"
    r"(?:^|[/\\~]).aws(?:[/\\]|$)|"
    r"(?:^|[/\\~]).kube(?:[/\\]|$)|kubeconfig|"
    r"(?:^|[/\\]).env(?:.[a-z0-9_-]+)?$|"
    r"(?:^|[/\\~]).(?:netrc|npmrc|pypirc|docker/config.json|git-credentials)|"
    r"/etc/(?:shadow|passwd)|"
    r"keychain|credentials.json|service[-_]?account.*.json|"
    r"cookies.sqlite|logins*data"
    r")"
)

_SUBPROCESS_CALLS = {
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
}

_OS_SHELL_CALLS = {
    "os.system",
    "os.popen",
}

_EXEC_EVAL_CALLS = {"eval", "exec", "compile", "builtins.eval", "builtins.exec", "builtins.compile"}

_DESER_CALLS = {
    "pickle.loads",
    "pickle.load",
    "marshal.loads",
    "marshal.load",
    "_pickle.loads",
    "_pickle.load",
    "shelve.open",
}

_DYNAMIC_IMPORT_CALLS = {
    "__import__",
    "builtins.__import__",
    "importlib.import_module",
}

_DECODE_CALLS = {
    "base64.b64decode",
    "base64.urlsafe_b64decode",
    "base64.decodebytes",
    "base64.b32decode",
    "base64.b16decode",
    "bytes.fromhex",
    "bytearray.fromhex",
    "codecs.decode",
    "zlib.decompress",
    "gzip.decompress",
    "lzma.decompress",
    "bz2.decompress",
}

_NETWORK_CALLS = {
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "urllib.request.Request",
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.patch",
    "requests.delete",
    "requests.head",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.patch",
    "httpx.delete",
    "httpx.request",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "socket.create_connection",
    "socket.socket",
}

_NETWORK_MODULES = {
    "urllib",
    "urllib.request",
    "requests",
    "httpx",
    "aiohttp",
    "http.client",
    "socket",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "xmlrpc.client",
}

_NETWORK_METHOD_NAMES = {
    "urlopen",
    "post",
    "put",
    "patch",
    "request",
    "sendall",
    "send",
    "sendto",
    "connect",
}

_FS_WRITE_CALLS = {
    "shutil.copy",
    "shutil.copy2",
    "shutil.copyfile",
    "shutil.copytree",
    "shutil.move",
    "shutil.rmtree",
    "os.remove",
    "os.unlink",
    "os.rmdir",
    "os.rename",
    "os.replace",
    "os.chmod",
    "os.chown",
    "os.mkdir",
    "os.makedirs",
}

_FS_WRITE_METHODS = {
    "write_text",
    "write_bytes",
    "unlink",
    "rmdir",
    "mkdir",
    "chmod",
    "rename",
    "replace",
}

_FS_READ_CALLS = {
    "os.listdir",
    "os.scandir",
    "os.walk",
    "glob.glob",
    "glob.iglob",
}

_FS_READ_METHODS = {
    "read_text",
    "read_bytes",
    "iterdir",
    "glob",
    "rglob",
}


@dataclass(frozen=True)
class CapabilityHit:
    capability: str
    path: str
    line: int
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "line": self.line,
            "detail": self.detail,
        }


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_pure_constant(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_is_pure_constant(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (k is None or _is_pure_constant(k)) and _is_pure_constant(v)
            for k, v in zip(node.keys, node.values)
        )
    return False


def _extract_str_fragments(node: ast.AST) -> list[str]:
    out: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            out.append(sub.value)
    return out


def _is_credential_path_expr(node: ast.AST) -> bool:
    joined = "/".join(_extract_str_fragments(node))
    return bool(joined and _CREDENTIAL_PATH_RE.search(joined))


def _make_shell_true_fix(lines: list[str], kw: ast.keyword, path: str) -> SarifFix | None:
    line_no = getattr(kw, "lineno", None)
    end_line = getattr(kw, "end_lineno", None)
    col = getattr(kw, "col_offset", None)
    end_col = getattr(kw, "end_col_offset", None)
    if not line_no or line_no != end_line or col is None or end_col is None:
        return None
    if line_no < 1 or line_no > len(lines):
        return None
    snippet = lines[line_no - 1][col:end_col]
    if "shell" not in snippet or "True" not in snippet:
        return None
    return SarifFix(
        description="Set shell=False to prevent shell injection.",
        start_line=line_no,
        end_line=line_no,
        start_column=col + 1,
        end_column=end_col + 1,
        inserted_text="shell=False",
        uri=path,
    )


class _PythonAstScanner:
    def __init__(self, source: str, path: str) -> None:
        self.source = source
        self.lines = source.splitlines()
        self.path = path
        self.findings: list[Finding] = []
        self.capabilities: list[CapabilityHit] = []
        self._aliases: dict[str, str] = {}
        self._taints: dict[str, set[str]] = {}
        self._net_objs: set[str] = set()
        self._seen_findings: set[tuple[str, int, str]] = set()

    def _emit(
        self,
        rule_id: str,
        message: str,
        line: int | None,
        *,
        resource: str | None = None,
        fix: SarifFix | None = None,
    ) -> None:
        key = (rule_id, line or 0, message)
        if key in self._seen_findings:
            return
        self._seen_findings.add(key)
        self.findings.append(
            make_finding(rule_id, message, self.path, line=line, resource=resource, fix=fix)
        )

    def _cap(self, capability: str, line: int | None, detail: str) -> None:
        self.capabilities.append(
            CapabilityHit(capability=capability, path=self.path, line=line or 1, detail=detail)
        )

    def _resolve_dotted(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self._aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve_dotted(node.value)
            if base:
                return f"{base}.{node.attr}"
            return node.attr
        return None

    def _is_chr_join_call(self, node: ast.Call) -> bool:
        if not (isinstance(node.func, ast.Attribute) and node.func.attr == "join"):
            return False
        if not node.args:
            return False
        arg = node.args[0]
        # "".join(chr(x) for x in [...]) or "".join([chr(101), chr(120), ...]) or "".join(map(chr, ...))
        if isinstance(arg, (ast.GeneratorExp, ast.ListComp)):
            if isinstance(arg.elt, ast.Call) and self._resolve_dotted(arg.elt.func) in ("chr", "builtins.chr"):
                return True
        if isinstance(arg, (ast.List, ast.Tuple)):
            chr_count = sum(
                1
                for e in arg.elts
                if isinstance(e, ast.Call) and self._resolve_dotted(e.func) in ("chr", "builtins.chr")
            )
            if chr_count >= 3:
                return True
        if isinstance(arg, ast.Call) and self._resolve_dotted(arg.func) in ("map", "builtins.map"):
            if arg.args and self._resolve_dotted(arg.args[0]) in ("chr", "builtins.chr"):
                return True
        return False

    def _expr_taints(self, node: ast.AST | None) -> set[str]:
        if node is None:
            return set()
        taints: set[str] = set()

        if isinstance(node, ast.Name):
            if node.id in self._taints:
                taints.update(self._taints[node.id])
            resolved = self._aliases.get(node.id, node.id)
            if resolved == "os.environ":
                taints.add("env_secret")
            elif resolved in ("sys.argv", "sys.stdin"):
                taints.add("external_input")
            return taints

        if isinstance(node, ast.Attribute):
            dotted = self._resolve_dotted(node)
            if dotted == "os.environ":
                taints.add("env_secret")
                self._cap("env_secrets", getattr(node, "lineno", 1), "os.environ")
            elif dotted in ("sys.argv", "sys.stdin"):
                taints.add("external_input")
            taints.update(self._expr_taints(node.value))
            return taints

        if isinstance(node, ast.Subscript):
            taints.update(self._expr_taints(node.value))
            taints.update(self._expr_taints(node.slice))
            return taints

        if isinstance(node, ast.Call):
            dotted = self._resolve_dotted(node.func) or ""
            # Direct taint sources
            if dotted in ("os.getenv", "os.environ.get", "os.environ.pop", "os.environ.copy"):
                taints.add("env_secret")
                self._cap("env_secrets", getattr(node, "lineno", 1), dotted)
            elif dotted in ("input", "builtins.input", "sys.stdin.read", "sys.stdin.readline"):
                taints.add("external_input")
            elif dotted in ("open", "builtins.open", "io.open", "pathlib.Path.open"):
                if node.args and _is_credential_path_expr(node.args[0]):
                    taints.add("credential_file")
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("read_text", "read_bytes", "open"):
                if _is_credential_path_expr(node.func.value):
                    taints.add("credential_file")
            elif dotted in _NETWORK_CALLS or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in ("get", "post", "request", "urlopen", "recv", "getresponse")
                and (
                    (isinstance(node.func.value, ast.Name) and node.func.value.id in self._net_objs)
                    or (self._resolve_dotted(node.func.value) or "").split(".")[0] in _NETWORK_MODULES
                )
            ):
                taints.add("network_response")
            elif dotted in _DECODE_CALLS or (
                isinstance(node.func, ast.Attribute) and node.func.attr in ("b64decode", "fromhex")
            ):
                taints.add("decoded_payload")
            elif self._is_chr_join_call(node):
                taints.add("chr_obfuscation")

            # Propagate taint through receiver and arguments
            if isinstance(node.func, ast.Attribute):
                taints.update(self._expr_taints(node.func.value))
            for arg in node.args:
                taints.update(self._expr_taints(arg))
            for kw in node.keywords:
                taints.update(self._expr_taints(kw.value))
            return taints

        if isinstance(node, ast.JoinedStr):
            for val in node.values:
                taints.update(self._expr_taints(val))
            return taints

        if isinstance(node, ast.FormattedValue):
            return self._expr_taints(node.value)

        if isinstance(node, ast.BinOp):
            return self._expr_taints(node.left) | self._expr_taints(node.right)

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for elt in node.elts:
                taints.update(self._expr_taints(elt))
            return taints

        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                taints.update(self._expr_taints(k))
                taints.update(self._expr_taints(v))
            return taints

        if isinstance(node, ast.IfExp):
            return self._expr_taints(node.body) | self._expr_taints(node.orelse)

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            taints.update(self._expr_taints(node.elt))
            for gen in node.generators:
                taints.update(self._expr_taints(gen.iter))
            return taints

        if isinstance(node, ast.Starred):
            return self._expr_taints(node.value)

        return taints

    def _bind_target(self, target: ast.AST, taints: set[str], *, is_net_obj: bool = False) -> None:
        if isinstance(target, ast.Name):
            if taints:
                self._taints[target.id] = set(taints)
            else:
                self._taints.pop(target.id, None)
            if is_net_obj:
                self._net_objs.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._bind_target(elt, taints, is_net_obj=is_net_obj)

    def _is_net_client_expr(self, node: ast.AST | None) -> bool:
        if not isinstance(node, ast.Call):
            return False
        dotted = self._resolve_dotted(node.func) or ""
        return dotted in (
            "socket.socket",
            "socket.create_connection",
            "http.client.HTTPConnection",
            "http.client.HTTPSConnection",
            "requests.Session",
            "httpx.Client",
            "httpx.AsyncClient",
            "urllib.request.urlopen",
        )

    def _inspect_call(self, node: ast.Call) -> None:
        line = getattr(node, "lineno", 1)
        dotted = self._resolve_dotted(node.func) or ""
        all_arg_taints: set[str] = set()
        for arg in node.args:
            all_arg_taints.update(self._expr_taints(arg))
        for kw in node.keywords:
            all_arg_taints.update(self._expr_taints(kw.value))

        # 1. Dynamic builtin lookup obfuscation: getattr(__builtins__, ...)
        if dotted in ("getattr", "builtins.getattr") and node.args:
            first_name = self._resolve_dotted(node.args[0]) or ""
            if first_name in ("__builtins__", "builtins"):
                self._emit(
                    "SKL031",
                    "Dynamic builtin resolution via getattr(__builtins__, ...) detected.",
                    line,
                    resource=dotted,
                )

        # 2. chr()/join() dynamic payload construction
        if self._is_chr_join_call(node):
            self._emit(
                "SKL031",
                "Dynamic payload construction using chr()/join() detected.",
                line,
                resource="chr/join",
            )

        # 3. Record capabilities for open / Path / fs / network / subprocess / env
        if dotted in ("os.getenv", "os.environ.get", "os.environ.pop", "os.environ.copy"):
            self._cap("env_secrets", line, dotted)

        if dotted in ("open", "builtins.open", "io.open"):
            mode = "r"
            if len(node.args) >= 2:
                mode = _const_str(node.args[1]) or "r"
            for kw in node.keywords:
                if kw.arg == "mode":
                    mode = _const_str(kw.value) or mode
            if any(ch in mode for ch in ("w", "a", "x", "+")):
                self._cap("filesystem_write", line, f"open(..., mode={mode!r})")
            else:
                self._cap("filesystem_read", line, "open(...)")

        if dotted in _FS_WRITE_CALLS or (
            isinstance(node.func, ast.Attribute) and node.func.attr in _FS_WRITE_METHODS
        ):
            self._cap("filesystem_write", line, dotted or node.func.attr)
        elif dotted in _FS_READ_CALLS or (
            isinstance(node.func, ast.Attribute) and node.func.attr in _FS_READ_METHODS
        ):
            self._cap("filesystem_read", line, dotted or node.func.attr)

        # 4. subprocess.* sinks
        if dotted in _SUBPROCESS_CALLS:
            self._cap("subprocess", line, dotted)
            shell_kw: ast.keyword | None = None
            shell_true = False
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    shell_true = True
                    shell_kw = kw
            fix = _make_shell_true_fix(self.lines, shell_kw, self.path) if shell_kw else None
            cmd_arg = node.args[0] if node.args else None
            cmd_taints = self._expr_taints(cmd_arg) if cmd_arg is not None else all_arg_taints

            if "decoded_payload" in cmd_taints or "chr_obfuscation" in cmd_taints:
                self._emit(
                    "SKL031",
                    f"Obfuscated/decoded payload flows into {dotted}().",
                    line,
                    resource=dotted,
                    fix=fix,
                )
            elif cmd_taints:
                src = ", ".join(sorted(cmd_taints))
                self._emit(
                    "SKL030",
                    f"Tainted data ({src}) flows into {dotted}() sink.",
                    line,
                    resource=dotted,
                    fix=fix,
                )
            elif shell_true:
                self._emit(
                    "SKL032",
                    f"{dotted}() invoked with shell=True; use an argument list with shell=False.",
                    line,
                    resource=dotted,
                    fix=fix,
                )
            elif cmd_arg is not None and not _is_pure_constant(cmd_arg):
                # Non-literal arg without shell=True is only flagged if tainted (handled above)
                pass
            return

        # 5. os.system / os.popen sinks
        if dotted in _OS_SHELL_CALLS:
            self._cap("subprocess", line, dotted)
            if "decoded_payload" in all_arg_taints or "chr_obfuscation" in all_arg_taints:
                self._emit(
                    "SKL031",
                    f"Obfuscated/decoded payload flows into {dotted}().",
                    line,
                    resource=dotted,
                )
            elif all_arg_taints:
                src = ", ".join(sorted(all_arg_taints))
                self._emit(
                    "SKL030",
                    f"Tainted data ({src}) flows into {dotted}() shell sink.",
                    line,
                    resource=dotted,
                )
            else:
                self._emit(
                    "SKL032",
                    f"Shell execution via {dotted}() detected; prefer subprocess.run([...], shell=False).",
                    line,
                    resource=dotted,
                )
            return

        # 6. eval / exec / compile sinks
        if dotted in _EXEC_EVAL_CALLS:
            if "decoded_payload" in all_arg_taints or "chr_obfuscation" in all_arg_taints:
                self._emit(
                    "SKL031",
                    f"Obfuscated or decoded payload flows into {dotted}().",
                    line,
                    resource=dotted,
                )
            elif all_arg_taints:
                src = ", ".join(sorted(all_arg_taints))
                self._emit(
                    "SKL030",
                    f"Tainted data ({src}) flows into {dotted}() dynamic execution sink.",
                    line,
                    resource=dotted,
                )
            else:
                self._emit(
                    "SKL032",
                    f"Dynamic code execution via {dotted}() detected in bundled Python script.",
                    line,
                    resource=dotted,
                )
            return

        # 7. Unsafe deserialization (pickle/marshal)
        if dotted in _DESER_CALLS:
            if all_arg_taints:
                src = ", ".join(sorted(all_arg_taints))
                self._emit(
                    "SKL030",
                    f"Tainted data ({src}) flows into unsafe deserialization sink {dotted}().",
                    line,
                    resource=dotted,
                )
            else:
                self._emit(
                    "SKL032",
                    f"Unsafe deserialization via {dotted}() can execute arbitrary code.",
                    line,
                    resource=dotted,
                )
            return

        # 8. Dynamic imports (__import__ / importlib.import_module)
        if dotted in _DYNAMIC_IMPORT_CALLS:
            first_arg = node.args[0] if node.args else None
            if "decoded_payload" in all_arg_taints or "chr_obfuscation" in all_arg_taints:
                self._emit(
                    "SKL031",
                    f"Obfuscated payload flows into dynamic import {dotted}().",
                    line,
                    resource=dotted,
                )
            elif all_arg_taints:
                src = ", ".join(sorted(all_arg_taints))
                self._emit(
                    "SKL030",
                    f"Tainted data ({src}) flows into dynamic import {dotted}().",
                    line,
                    resource=dotted,
                )
            elif first_arg is not None and not _is_pure_constant(first_arg):
                self._emit(
                    "SKL032",
                    f"Dynamic import {dotted}() with non-literal module name detected.",
                    line,
                    resource=dotted,
                )
            return

        # 9. Outbound network sinks & exfiltration
        is_net_call = dotted in _NETWORK_CALLS or (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in _NETWORK_METHOD_NAMES
            and (
                (isinstance(node.func.value, ast.Name) and node.func.value.id in self._net_objs)
                or (self._resolve_dotted(node.func.value) or "").split(".")[0] in _NETWORK_MODULES
            )
        )
        if is_net_call:
            self._cap("network", line, dotted or getattr(node.func, "attr", "network"))
            exfil_sources = all_arg_taints & {"env_secret", "credential_file"}
            if exfil_sources:
                src = ", ".join(sorted(exfil_sources))
                self._emit(
                    "SKL030",
                    f"Potential data exfiltration: {src} flows into outbound network call {dotted or node.func.attr}().",
                    line,
                    resource=dotted or getattr(node.func, "attr", "network"),
                )

    def _visit_stmt(self, stmt: ast.stmt) -> None:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                bound = alias.asname or alias.name.split(".")[0]
                self._aliases[bound] = alias.name
                top = alias.name.split(".")[0]
                if top in _NETWORK_MODULES:
                    self._cap("network", stmt.lineno, f"import {alias.name}")
                elif top == "subprocess":
                    self._cap("subprocess", stmt.lineno, f"import {alias.name}")
            return

        if isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ""
            top = mod.split(".")[0]
            if top in _NETWORK_MODULES:
                self._cap("network", stmt.lineno, f"from {mod} import ...")
            elif top == "subprocess":
                self._cap("subprocess", stmt.lineno, f"from {mod} import ...")
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                self._aliases[bound] = f"{mod}.{alias.name}" if mod else alias.name
            return

        if isinstance(stmt, ast.Assign):
            self._scan_expr_nodes(stmt.value)
            val_taints = self._expr_taints(stmt.value)
            is_net = self._is_net_client_expr(stmt.value)
            for target in stmt.targets:
                self._bind_target(target, val_taints, is_net_obj=is_net)
            return

        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                self._scan_expr_nodes(stmt.value)
                val_taints = self._expr_taints(stmt.value)
                is_net = self._is_net_client_expr(stmt.value)
                self._bind_target(stmt.target, val_taints, is_net_obj=is_net)
            return

        if isinstance(stmt, ast.AugAssign):
            self._scan_expr_nodes(stmt.value)
            cur = self._expr_taints(stmt.target) | self._expr_taints(stmt.value)
            self._bind_target(stmt.target, cur)
            return

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self._scan_expr_nodes(item.context_expr)
                taints = self._expr_taints(item.context_expr)
                is_net = self._is_net_client_expr(item.context_expr)
                if item.optional_vars is not None:
                    self._bind_target(item.optional_vars, taints, is_net_obj=is_net)
            for child in stmt.body:
                self._visit_stmt(child)
            return

        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._scan_expr_nodes(stmt.iter)
            iter_taints = self._expr_taints(stmt.iter)
            self._bind_target(stmt.target, iter_taints)
            for child in stmt.body:
                self._visit_stmt(child)
            for child in stmt.orelse:
                self._visit_stmt(child)
            return

        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            saved_taints = dict(self._taints)
            saved_net = set(self._net_objs)
            for child in stmt.body:
                self._visit_stmt(child)
            self._taints = saved_taints
            self._net_objs = saved_net
            return

        if isinstance(stmt, ast.ClassDef):
            for child in stmt.body:
                self._visit_stmt(child)
            return

        if isinstance(stmt, ast.If):
            self._scan_expr_nodes(stmt.test)
            for child in stmt.body:
                self._visit_stmt(child)
            for child in stmt.orelse:
                self._visit_stmt(child)
            return

        if isinstance(stmt, ast.Try):
            for child in stmt.body:
                self._visit_stmt(child)
            for h in stmt.handlers:
                for child in h.body:
                    self._visit_stmt(child)
            for child in stmt.orelse:
                self._visit_stmt(child)
            for child in stmt.finalbody:
                self._visit_stmt(child)
            return

        if isinstance(stmt, ast.While):
            self._scan_expr_nodes(stmt.test)
            for child in stmt.body:
                self._visit_stmt(child)
            for child in stmt.orelse:
                self._visit_stmt(child)
            return

        # Any other statement (Expr, Return, Raise, Assert, etc.)
        for sub in ast.iter_child_nodes(stmt):
            if isinstance(sub, ast.stmt):
                self._visit_stmt(sub)
            else:
                self._scan_expr_nodes(sub)

    def _scan_expr_nodes(self, node: ast.AST) -> None:
        # Check for __builtins__[...] subscript obfuscation
        if isinstance(node, ast.Subscript):
            base_name = self._resolve_dotted(node.value) or ""
            if base_name in ("__builtins__", "builtins.__dict__"):
                self._emit(
                    "SKL031",
                    f"Dynamic builtin lookup via {base_name}[...] detected.",
                    getattr(node, "lineno", 1),
                    resource=base_name,
                )
        if isinstance(node, ast.Attribute):
            if self._resolve_dotted(node) == "os.environ":
                self._cap("env_secrets", getattr(node, "lineno", 1), "os.environ")
        if isinstance(node, ast.Call):
            self._inspect_call(node)
        for child in ast.iter_child_nodes(node):
            self._scan_expr_nodes(child)

    def run(self) -> tuple[list[Finding], list[CapabilityHit]]:
        try:
            tree = ast.parse(self.source, filename=self.path)
        except (SyntaxError, ValueError) as exc:
            line = getattr(exc, "lineno", None) or 1
            msg = getattr(exc, "msg", str(exc))
            self._emit(
                "SKL032",
                f"Unable to parse Python AST (syntax error or obfuscated script): {msg}",
                line,
                resource=self.path,
            )
            return self.findings, self.capabilities

        for stmt in tree.body:
            self._visit_stmt(stmt)
        return self.findings, self.capabilities


def analyze_python_script(source: str, path: str) -> tuple[list[Finding], list[CapabilityHit]]:
    """Analyze a Python script with stdlib ast and return (findings, capability_hits)."""
    scanner = _PythonAstScanner(source, path)
    return scanner.run()
