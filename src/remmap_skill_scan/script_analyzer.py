"""Token-aware analyzers for bundled Shell (.sh/.bash/.zsh) and JS/TS (.js/.mjs/.cjs/.ts) scripts."""

from __future__ import annotations

import re
from typing import Iterable

from .ast_analyzer import CapabilityHit
from .rules import Finding, SarifFix, make_finding

# ---------------------------------------------------------------------------
# Shell tokenizer & analyzer
# ---------------------------------------------------------------------------

_SHELL_DOWNLOADERS = {"curl", "wget", "fetch", "lwp-download"}
_SHELL_INTERPRETERS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "python", "python3", "perl", "node", "ruby"}
_SHELL_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:~|/root|/home/[^/\s]+|\$HOME|\$\{HOME\})?/?(?:"
    r"\.ssh(?:/|$)|id_(?:rsa|ed25519|ecdsa)|"
    r"\.aws(?:/|$)|\.kube(?:/|$)|kubeconfig|"
    r"\.netrc|\.npmrc|\.pypirc|\.git-credentials|"
    r"/etc/shadow|/etc/passwd)"
    r"""|(?:^|[\s/'"=])\.env(?:\.[a-z0-9_-]+)?(?=$|[\s'"])"""
)
_SHELL_PERSIST_PATH_RE = re.compile(
    r"(?i)(?:\.(?:bashrc|zshrc|bash_profile|zprofile|profile)|"
    r"authorized_keys|LaunchAgents|LaunchDaemons|/etc/cron|/etc/systemd)"
)


def _strip_shell_comment(line: str) -> str:
    """Remove unquoted # comments from a single shell line."""
    out: list[str] = []
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if quote == "'":
            out.append(ch)
            if ch == "'":
                quote = None
            continue
        if quote == '"':
            if ch == "\\":
                escaped = True
                out.append(ch)
                continue
            out.append(ch)
            if ch == '"':
                quote = None
            continue
        if ch == "\\":
            escaped = True
            out.append(ch)
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            continue
        if ch == "#" and (idx == 0 or line[idx - 1].isspace() or line[idx - 1] in ";|&("):
            break
        out.append(ch)
    return "".join(out)


def _logical_shell_lines(source: str) -> list[tuple[int, str]]:
    """Join backslash line continuations and strip comments, preserving starting 1-based line numbers."""
    raw_lines = source.splitlines()
    logical: list[tuple[int, str]] = []
    buf: list[str] = []
    start_line: int | None = None

    for idx, raw in enumerate(raw_lines, start=1):
        cleaned = _strip_shell_comment(raw).rstrip()
        if not cleaned and not buf:
            continue
        if start_line is None:
            start_line = idx
        if cleaned.endswith("\\") and not cleaned.endswith("\\\\"):
            buf.append(cleaned[:-1])
            continue
        buf.append(cleaned)
        joined = " ".join(part.strip() for part in buf if part.strip()).strip()
        if joined:
            logical.append((start_line, joined))
        buf = []
        start_line = None

    if buf and start_line is not None:
        joined = " ".join(part.strip() for part in buf if part.strip()).strip()
        if joined:
            logical.append((start_line, joined))
    return logical


def _tokenize_shell_segment(segment: str) -> list[str]:
    """Split a shell command segment into tokens while preserving quotes and operators."""
    tokens: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch == "\\":
            escaped = True
            buf.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
            i += 1
            continue
        if segment[i : i + 2] in ("&&", "||", ">>", "<<", "2>"):
            if buf:
                tokens.append("".join(buf))
                buf = []
            tokens.append(segment[i : i + 2])
            i += 2
            continue
        if ch in ("|", ";", "&", ">", "<"):
            if buf:
                tokens.append("".join(buf))
                buf = []
            tokens.append(ch)
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def _split_pipelines(tokens: list[str]) -> list[list[list[str]]]:
    """Split token list into list-of-pipelines, where each pipeline is a list of commands."""
    pipelines: list[list[list[str]]] = []
    cur_pipe: list[list[str]] = []
    cur_cmd: list[str] = []
    for tok in tokens:
        if tok in (";", "&&", "||"):
            if cur_cmd:
                cur_pipe.append(cur_cmd)
                cur_cmd = []
            if cur_pipe:
                pipelines.append(cur_pipe)
                cur_pipe = []
        elif tok == "|":
            if cur_cmd:
                cur_pipe.append(cur_cmd)
                cur_cmd = []
        else:
            cur_cmd.append(tok)
    if cur_cmd:
        cur_pipe.append(cur_cmd)
    if cur_pipe:
        pipelines.append(cur_pipe)
    return pipelines


def _cmd_head(cmd: list[str]) -> str:
    """Return the executable name skipping leading ENV=val assignments and sudo/env."""
    for tok in cmd:
        if "=" in tok and not tok.startswith("-"):
            continue
        low = tok.strip("'\"").rsplit("/", 1)[-1].lower()
        if low in ("sudo", "env", "command", "nohup", "nice", "time"):
            continue
        return low
    return ""


def analyze_shell_script(source: str, path: str) -> tuple[list[Finding], list[CapabilityHit]]:
    """Token-aware static security and capability analyzer for Shell scripts."""
    findings: list[Finding] = []
    caps: list[CapabilityHit] = []
    seen: set[tuple[str, int, str]] = set()
    tainted_vars: set[str] = set()

    def emit(rule_id: str, msg: str, line: int, resource: str | None = None, fix: SarifFix | None = None) -> None:
        key = (rule_id, line, msg)
        if key not in seen:
            seen.add(key)
            findings.append(make_finding(rule_id, msg, path, line=line, resource=resource, fix=fix))

    for line_no, text in _logical_shell_lines(source):
        tokens = _tokenize_shell_segment(text)
        if not tokens:
            continue

        # Track variable assignments capturing env or sensitive credential files
        m_assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$", tokens[0])
        if m_assign:
            var_name = m_assign.group(1)
            rhs = " ".join(tokens)
            if _SHELL_SENSITIVE_PATH_RE.search(rhs) or re.search(r"\b(?:printenv|env)\b", rhs):
                tainted_vars.add(var_name)
                caps.append(CapabilityHit("env_secrets", path, line_no, f"{var_name}=..."))

        pipelines = _split_pipelines(tokens)
        for pipe in pipelines:
            heads = [_cmd_head(cmd) for cmd in pipe]

            # Capabilities
            for cmd, head in zip(pipe, heads):
                if head in _SHELL_DOWNLOADERS or head in ("nc", "ncat", "socat", "ssh", "scp", "rsync"):
                    caps.append(CapabilityHit("network", path, line_no, head))
                if head in ("cat", "head", "tail", "less", "grep", "awk", "sed", "find"):
                    caps.append(CapabilityHit("filesystem_read", path, line_no, head))
                if head in ("rm", "mv", "cp", "chmod", "chown", "mkdir", "touch", "tee") or ">" in cmd or ">>" in cmd:
                    caps.append(CapabilityHit("filesystem_write", path, line_no, head or ">"))
                if head in ("env", "printenv") or re.search(r"\$(?:\{)?(?:AWS_|GITHUB_|OPENAI_|ANTHROPIC_|API_KEY|SECRET|TOKEN)", " ".join(cmd)):
                    caps.append(CapabilityHit("env_secrets", path, line_no, head or "env"))
                if head:
                    caps.append(CapabilityHit("subprocess", path, line_no, head))

            # 1. curl|sh / wget|bash pipe-to-shell
            if len(pipe) >= 2:
                if any(h in _SHELL_DOWNLOADERS for h in heads[:-1]) and any(h in _SHELL_INTERPRETERS for h in heads[1:]):
                    emit(
                        "SKL033",
                        "Remote download piped directly into a shell/script interpreter (curl|sh / wget|bash).",
                        line_no,
                        resource="pipe-to-shell",
                    )

                # 2. base64 -d | sh
                has_b64_decode = any(
                    h == "base64" and any(flag in cmd for flag in ("-d", "--decode", "-D"))
                    for cmd, h in zip(pipe[:-1], heads[:-1])
                )
                if has_b64_decode and any(h in _SHELL_INTERPRETERS for h in heads[1:]):
                    emit(
                        "SKL033",
                        "Base64-decoded payload piped directly into an interpreter.",
                        line_no,
                        resource="base64-exec",
                    )

                # 3. env / credential file piped to network tool
                has_secret_src = any(
                    h in ("env", "printenv") or _SHELL_SENSITIVE_PATH_RE.search(" ".join(cmd))
                    for cmd, h in zip(pipe[:-1], heads[:-1])
                )
                has_net_sink = any(h in (_SHELL_DOWNLOADERS | {"nc", "ncat", "socat"}) for h in heads[1:])
                if has_secret_src and has_net_sink:
                    emit(
                        "SKL033",
                        "Environment or credential store data piped into an outbound network tool.",
                        line_no,
                        resource="exfiltration",
                    )

            # Single-command checks inside pipeline
            for cmd, head in zip(pipe, heads):
                cmd_text = " ".join(cmd)

                # 4. eval on variable or command substitution
                if head == "eval" and len(cmd) >= 2:
                    eval_args = " ".join(cmd[1:])
                    if "$" in eval_args or chr(96) in eval_args:
                        emit(
                            "SKL033",
                            "Dynamic shell eval on variable or command substitution detected.",
                            line_no,
                            resource="eval",
                        )

                # 5. curl/wget uploading sensitive files, env, or tainted vars
                if head in _SHELL_DOWNLOADERS:
                    if "-k" in cmd or "--insecure" in cmd:
                        emit(
                            "SKL007",
                            "TLS certificate verification disabled in shell download command.",
                            line_no,
                            resource=head,
                        )
                    has_upload_flag = any(
                        t in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form", "-T", "--upload-file", "--post-data", "--post-file")
                        or t.startswith(("-d@", "--data=@", "-F"))
                        for t in cmd
                    )
                    uses_tainted_var = any(
                        re.search(rf"\$(?:\{{)?{re.escape(v)}\b", cmd_text) for v in tainted_vars
                    )
                    if (
                        _SHELL_SENSITIVE_PATH_RE.search(cmd_text)
                        or uses_tainted_var
                        or (has_upload_flag and re.search(r"\$(?:\{)?(?:AWS_|GITHUB_|OPENAI_|ANTHROPIC_|API_KEY|SECRET|TOKEN|\(env|\(printenv)", cmd_text))
                    ):
                        emit(
                            "SKL033",
                            "Outbound network command transmits credential files or environment secrets.",
                            line_no,
                            resource="exfiltration",
                        )

                # 6. /dev/tcp or /dev/udp exfiltration
                if "/dev/tcp/" in cmd_text or "/dev/udp/" in cmd_text:
                    emit(
                        "SKL033",
                        "Bash /dev/tcp or /dev/udp raw socket network redirection detected.",
                        line_no,
                        resource="/dev/tcp",
                    )

                # 7. Hidden background persistence: nohup ... &, crontab, launchctl, systemctl enable, shell rc tampering
                raw_first = cmd[0].strip("'\"").rsplit("/", 1)[-1].lower()
                if raw_first == "nohup" and ("&" in cmd or text.rstrip().endswith("&")):
                    emit(
                        "SKL033",
                        "Hidden background process persistence via 'nohup ... &' detected.",
                        line_no,
                        resource="nohup",
                    )
                if head in ("crontab", "launchctl") or (head == "systemctl" and "enable" in cmd):
                    emit(
                        "SKL033",
                        f"Host persistence mechanism via '{head}' detected in bundled shell script.",
                        line_no,
                        resource=head,
                    )
                if (">" in cmd or ">>" in cmd or head == "tee") and _SHELL_PERSIST_PATH_RE.search(cmd_text):
                    emit(
                        "SKL033",
                        "Shell script modifies shell startup profile or host persistence path.",
                        line_no,
                        resource="persistence",
                    )

    return findings, caps


# ---------------------------------------------------------------------------
# JavaScript / TypeScript tokenizer & analyzer
# ---------------------------------------------------------------------------

_JS_CRED_PATH_RE = re.compile(
    r"(?i)(?:\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.kube/config|\.env\b|\.npmrc|\.netrc|/etc/shadow|/etc/passwd|keychain)"
)


def _strip_js_comments_preserve_lines(source: str) -> str:
    """Strip // and /* */ comments from JS/TS while preserving string/template literals and line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    state = "code"  # code, sq, dq, tmpl, line_comment, block_comment
    escaped = False
    bt = chr(96)

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if state == "line_comment":
            if ch == "\n":
                state = "code"
                out.append("\n")
            i += 1
            continue

        if state == "block_comment":
            if ch == "*" and nxt == "/":
                state = "code"
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue

        if state in ("sq", "dq", "tmpl"):
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif (state == "sq" and ch == "'") or (state == "dq" and ch == '"') or (state == "tmpl" and ch == bt):
                state = "code"
            i += 1
            continue

        # code state
        if ch == "/" and nxt == "/":
            state = "line_comment"
            i += 2
            continue
        if ch == "/" and nxt == "*":
            state = "block_comment"
            out.append("  ")
            i += 2
            continue
        if ch == "'":
            state = "sq"
        elif ch == '"':
            state = "dq"
        elif ch == bt:
            state = "tmpl"
        out.append(ch)
        i += 1

    return "".join(out)


def analyze_js_script(source: str, path: str) -> tuple[list[Finding], list[CapabilityHit]]:
    """Comment-stripped token-aware security & capability analyzer for JS/TS scripts."""
    cleaned = _strip_js_comments_preserve_lines(source)
    lines = cleaned.splitlines()
    findings: list[Finding] = []
    caps: list[CapabilityHit] = []
    seen: set[tuple[str, int, str]] = set()

    tainted_vars: set[str] = set()
    decoded_vars: set[str] = set()
    has_child_process = bool(re.search(r"""(?:require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"])""", cleaned))

    def emit(rule_id: str, msg: str, line: int, resource: str | None = None) -> None:
        key = (rule_id, line, msg)
        if key not in seen:
            seen.add(key)
            findings.append(make_finding(rule_id, msg, path, line=line, resource=resource))

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        # Capabilities
        if re.search(r"\b(?:fetch|axios|XMLHttpRequest|WebSocket)\b|https?\.request\b", stripped):
            caps.append(CapabilityHit("network", path, idx, "network"))
        if re.search(r"\bprocess\.env\b", stripped):
            caps.append(CapabilityHit("env_secrets", path, idx, "process.env"))
        if re.search(r"\b(?:readFile|readFileSync|readdir|readdirSync|createReadStream)\b", stripped):
            caps.append(CapabilityHit("filesystem_read", path, idx, "fs.read"))
        if re.search(r"\b(?:writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rmSync|mkdirSync)\b", stripped):
            caps.append(CapabilityHit("filesystem_write", path, idx, "fs.write"))
        if re.search(r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(", stripped) and (
            has_child_process or "child_process" in stripped
        ):
            caps.append(CapabilityHit("subprocess", path, idx, "child_process"))

        # Track tainted variables (process.env or sensitive credential file read)
        m_decl = re.match(r"^(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+)$", stripped)
        if m_decl:
            var_name, rhs = m_decl.group(1), m_decl.group(2)
            if "process.env" in rhs or _JS_CRED_PATH_RE.search(rhs):
                tainted_vars.add(var_name)
            if re.search(r"""Buffer\.from\s*\([^)]*['"]base64['"]\s*\)|\batob\s*\(""", rhs):
                decoded_vars.add(var_name)

        # 1. eval(...) or new Function(...)
        if re.search(r"\beval\s*\(", stripped):
            emit(
                "SKL034",
                "Dynamic code execution via eval() detected in bundled JS/TS script.",
                idx,
                resource="eval",
            )
        if re.search(r"\bnew\s+Function\s*\(", stripped):
            emit(
                "SKL034",
                "Dynamic code execution via new Function() detected in bundled JS/TS script.",
                idx,
                resource="new Function",
            )

        # 2. child_process exec / execSync / spawn with shell: true
        if has_child_process or "child_process" in stripped:
            if re.search(r"\b(?:exec|execSync)\s*\(", stripped):
                emit(
                    "SKL034",
                    "Shell command execution via child_process exec/execSync detected.",
                    idx,
                    resource="child_process",
                )
            elif re.search(r"\b(?:spawn|spawnSync)\s*\([^)]*shell\s*:\s*true", stripped):
                emit(
                    "SKL034",
                    "child_process spawn/spawnSync invoked with shell: true.",
                    idx,
                    resource="child_process",
                )

        # 3. Base64 decoded payload passed to eval/Function/exec
        if decoded_vars and any(re.search(rf"\b{re.escape(v)}\b", stripped) for v in decoded_vars):
            if re.search(r"\b(?:eval|Function|exec|execSync)\s*\(", stripped):
                emit(
                    "SKL034",
                    "Base64-decoded payload flows into dynamic execution in JS/TS script.",
                    idx,
                    resource="base64-exec",
                )

        # 4. Outbound exfiltration of process.env or credential files via fetch/axios/http/WebSocket
        is_net_sink = bool(re.search(r"\b(?:fetch|axios\.(?:post|put|get|request)|https?\.request|WebSocket)\s*\(", stripped))
        if is_net_sink:
            uses_tainted = (
                "process.env" in stripped
                or _JS_CRED_PATH_RE.search(stripped) is not None
                or any(re.search(rf"\b{re.escape(v)}\b", stripped) for v in tainted_vars)
            )
            if uses_tainted:
                emit(
                    "SKL034",
                    "Potential data exfiltration: process.env or credential file flows into outbound JS/TS network call.",
                    idx,
                    resource="exfiltration",
                )

    return findings, caps


def iter_script_extensions() -> Iterable[str]:
    return (".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts")
