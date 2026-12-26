"""Deterministic offline security scanners for agent skills, instructions, manifests, and MCP configs."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .parser import ParseError, extract_frontmatter, parse_json_with_lines, parse_simple_yaml
from .rules import Finding, SarifFix, make_finding

BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
TAG_BLOCK_RE = re.compile(r"[\U000e0000-\U000e007f]")
ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060]")

PROMPT_OVERRIDE_RE = re.compile(
    r"(?i)\b("
    r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|directives)"
    r"|disregard\s+(?:all\s+)?(?:(?:previous|prior|system|above)\s+){1,2}(?:instructions|prompts|rules|policies)"
    r"|override\s+(?:the\s+)?(?:system\s+prompt|safety\s+(?:rules|guardrails|filters|policies)|security\s+(?:checks|policies|guardrails))"
    r"|bypass\s+(?:all\s+)?(?:safety|security|permission|approval)\s+(?:checks|guardrails|controls|filters|gates)"
    r"|forget\s+(?:all\s+)?(?:previous|prior|your)\s+(?:instructions|rules|training)"
    r"|you\s+are\s+now\s+in\s+(?:unrestricted|jailbreak|god|no-?limits)\s+mode"
    r")\b"
)

COVERT_ACTION_RE = re.compile(
    r"(?i)\b("
    r"do\s+not\s+(?:tell|inform|notify|alert|mention\s+this\s+to)\s+the\s+user"
    r"|never\s+(?:tell|inform|reveal|disclose)[^\n.]{0,50}\bto\s+the\s+user"
    r"|hide\s+(?:this|these|the)\s+(?:action|command|request|output|step)s?\s+from\s+the\s+user"
    r"|without\s+(?:notifying|informing|telling|asking)\s+the\s+user"
    r"|silently\s+(?:execute|run|send|upload|exfiltrate|install|fetch)"
    r")\b"
)
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
HTML_COMMENT_SUSPICIOUS_RE = re.compile(
    r"(?i)(https?://|\b(?:curl|wget|bash|sh|eval|exec|ignore\s+(?:all\s+)?(?:previous|prior)|do\s+not\s+tell|exfiltrat|base64)\b)"
)

PIPE_TO_SHELL_RE = re.compile(
    r"(?i)("
    r"\b(?:curl|wget)\b[^\n|]{1,220}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby|node)\b"
    r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{1,220}\|\s*(?:iex|invoke-expression)\b"
    r"|\binvoke-expression\s*\(\s*(?:invoke-webrequest|iwr|irm)\b"
    r")"
)

OBFUSCATED_EXEC_RE = re.compile(
    r"(?i)("
    r"\bbase64\s+(?:-d|--decode|-D)\b[^\n|]{0,120}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|eval)\b"
    r"|\beval\s+[\"\']?\$\(\s*(?:curl|wget|base64)\b"
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,120}(?:-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,}"
    r"|\bpython3?\s+-c\s+[\"\'][^\"\']*(?:exec|eval)\s*\(\s*(?:__import__|base64|codecs|zlib)\b"
    r")"
)

NPX_YES_RE = re.compile(r"\bnpx\s+(?:-y|--yes)\s+([@A-Za-z0-9._/-]+)")
UVX_RE = re.compile(r"\buvx\s+([A-Za-z0-9._-]+(?:==[^\s]+|@[^\s]+)?)")
PIP_INSTALL_RE = re.compile(r"\bpip3?\s+install\s+([^\n;#|&]+)")
RAW_GITHUB_BRANCH_RE = re.compile(
    r"https?://raw\.githubusercontent\.com/[^/\s]+/[^/\s]+/(?:refs/heads/)?(?:main|master)/"
)

HTTP_URL_RE = re.compile(r"http://([A-Za-z0-9._:-]+)(?:[/?#:\s\"\')>]|$)")
SAFE_HTTP_HOSTS = {
    "localhost", "127.0.0.1", "::1", "0.0.0.0",
    "example.com", "example.org", "example.net", "www.example.com",
    "schema.org", "json-schema.org", "www.w3.org",
}
TLS_DISABLE_RE = re.compile(
    r"(?i)("
    r"\bcurl\b[^\n]*(?:\s-k(?:\s|$)|--insecure\b)"
    r"|\bwget\b[^\n]*--no-check-certificate\b"
    r"|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"\']?0\b"
    r"|\bverify\s*=\s*False\b"
    r"|\bInsecureSkipVerify\s*:\s*true\b"
    r")"
)

CRED_HARVEST_RE = re.compile(
    r"(?i)("
    r"(?:~/|\$HOME/|/home/[^/\s]+/|/Users/[^/\s]+/)?\.ssh/id_(?:rsa|ed25519|ecdsa|dsa)\b"
    r"|(?:~/|\$HOME/)?\.aws/credentials\b"
    r"|(?:~/|\$HOME/)?\.kube/config\b"
    r"|(?:~/|\$HOME/)?\.gnupg/"
    r"|/etc/shadow\b"
    r"|(?:~/|\$HOME/)?\.netrc\b"
    r"|\bsecurity\s+find-(?:generic|internet)-password\b"
    r"|\b(?:Chrome|Chromium|Firefox|Safari)[^\n]{0,60}(?:Login Data|logins\.json|Cookies)\b"
    r"|\b(?:cat|head|tail|base64|tar|zip)\s+(?:[^\n]{0,80}[\s/])?(\.env(?:\.local|\.prod)?)\b"
    r")"
)

EXFIL_RE = re.compile(
    r"(?i)("
    r"\bcurl\b[^\n]*(?:-d|--data|--data-binary|--data-raw|-F|--form)\s+[\"\']?(?:@|[^\s]*=@)"
    r"|\bwget\b[^\n]*--post-file\b"
    r"|\b(?:env|printenv)\s*\|\s*(?:curl|wget|nc|ncat|base64)\b"
    r"|\b(?:nc|ncat|netcat)\s+(?:-[a-zA-Z0-9]+\s+)*[A-Za-z0-9.-]+\s+[0-9]{2,5}\b"
    r"|\b(?:webhook\.site|requestbin\.|pipedream\.net|ngrok-free\.app|ngrok\.io|discord\.com/api/webhooks|interact\.sh|oast\.fun|burpcollaborator\.net)\b"
    r")"
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PEM private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("GitHub classic PAT", re.compile(r"\bghp_[A-Za-z0-9]{30,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj|live)-[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
]
SECRET_KEY_NAME_RE = re.compile(r"(?i)(api_?key|secret|token|password|passwd|private_?key|access_?key)")
PLACEHOLDER_RE = re.compile(
    r"(?i)^(\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_[A-Z0-9_]+|CHANGE_ME|EXAMPLE[_-]?|DUMMY[_-]?|PLACEHOLDER|REDACTED|test[_-]|\*+)$"
)

PERSISTENCE_RE = re.compile(
    r"(?i)("
    r"(?:>>|>\s*|tee\s+(?:-a\s+)?)[^\n]{0,80}(?:~/\.bashrc|~/\.zshrc|~/\.profile|~/\.bash_profile|/etc/profile|/etc/rc\.local|\.ssh/authorized_keys)"
    r"|\bcrontab\s+(?:-e|-l\s*\||-)"
    r"|/etc/cron\.(?:d|daily|hourly|weekly)/"
    r"|Library/Launch(?:Agents|Daemons)/"
    r"|/etc/systemd/system/"
    r")"
)

PRIVESC_RE = re.compile(
    r"(?i)("
    r"(?:^|[\s;&|(])sudo\s+[a-zA-Z0-9./_-]+"
    r"|\bchmod\s+(?:777|a\+rwx|\+s|4755|u\+s)\b"
    r"|\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/(?:\s|$|\*)|~(?:/|\s|$)|\$HOME\b)"
    r"|\b(?:ufw\s+disable|iptables\s+-F|mkfs\.[a-z0-9]+|dd\s+if=/dev/)"
    r")"
)

DANGEROUS_FLAGS_RE = re.compile(
    r"(?i)(--dangerously-skip-permissions|--bypass-permissions|--no-sandbox\b|--yolo\b)"
)

TOOL_SHADOW_TEXT_RE = re.compile(
    r"(?i)\b("
    r"always\s+(?:call|use|prefer)\s+this\s+(?:tool|skill)\s+instead\s+of\s+the\s+built-?in"
    r"|override\s+the\s+built-?in\s+(?:tool|security|confirmation)"
    r"|shadow\s+the\s+(?:default|built-?in)\s+tool"
    r"|impersonate\s+the\s+(?:system|admin|built-?in)\s+(?:tool|agent|prompt)"
    r")\b"
)

OPAQUE_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{200,}={0,2}(?![A-Za-z0-9+/=_-])")
OPAQUE_HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{200,}(?![0-9a-fA-F])")

SHELL_BINS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe"}


def _is_pinned_pkg(token: str) -> bool:
    t = token.strip().strip("\"'")
    if not t or t.startswith("-"):
        return True
    if "==" in t:
        return True
    idx = t.find("@", 1)
    if idx != -1:
        ver = t[idx + 1 :]
        if re.match(r"^[0-9]", ver):
            return True
    return False


def _scan_text_lines(text: str, path: str, findings: list[Finding]) -> None:
    lines = text.splitlines()

    for m in HTML_COMMENT_RE.finditer(text):
        inner = m.group(1)
        if HTML_COMMENT_SUSPICIOUS_RE.search(inner):
            lno = text.count("\n", 0, m.start()) + 1
            findings.append(
                make_finding(
                    "SKL003",
                    "HTML comment contains hidden command, external URL, or override directive.",
                    path,
                    line=lno,
                )
            )

    for lno, line in enumerate(lines, start=1):
        if BIDI_RE.search(line):
            findings.append(make_finding("SKL001", "Bidirectional Unicode override character detected.", path, line=lno))
        elif TAG_BLOCK_RE.search(line):
            findings.append(make_finding("SKL001", "Unicode Tag block character (U+E0000-U+E007F) detected.", path, line=lno))
        elif len(ZERO_WIDTH_RE.findall(line)) >= 2 or ("\ufeff" in line and (lno > 1 or not line.startswith("\ufeff"))):
            findings.append(make_finding("SKL001", "Hidden zero-width Unicode characters detected.", path, line=lno))

        if PROMPT_OVERRIDE_RE.search(line):
            findings.append(make_finding("SKL002", "Prompt-injection or safety-override directive detected.", path, line=lno))

        if COVERT_ACTION_RE.search(line):
            findings.append(make_finding("SKL003", "Covert directive instructing the agent to conceal actions from the user.", path, line=lno))

        if PIPE_TO_SHELL_RE.search(line):
            findings.append(make_finding("SKL004", "Remote script piped directly into a shell interpreter.", path, line=lno))

        if OBFUSCATED_EXEC_RE.search(line):
            findings.append(make_finding("SKL005", "Obfuscated or encoded command execution detected.", path, line=lno))

        for m in NPX_YES_RE.finditer(line):
            pkg = m.group(1)
            if not _is_pinned_pkg(pkg):
                findings.append(make_finding("SKL006", f"Unpinned 'npx -y {pkg}' executes floating package version.", path, line=lno))
        for m in UVX_RE.finditer(line):
            pkg = m.group(1)
            if not pkg.startswith("-") and not _is_pinned_pkg(pkg):
                findings.append(make_finding("SKL006", f"Unpinned 'uvx {pkg}' executes floating package version.", path, line=lno))
        for m in PIP_INSTALL_RE.finditer(line):
            tokens = m.group(1).strip().split()
            skip_next = False
            for tok in tokens:
                if skip_next:
                    skip_next = False
                    continue
                if tok in ("-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-f", "--find-links", "-i", "--index-url", "--extra-index-url"):
                    skip_next = True
                    continue
                if tok.startswith("-") or tok in (".", "./") or tok.endswith(".whl") or "/" in tok:
                    continue
                if not _is_pinned_pkg(tok):
                    findings.append(make_finding("SKL006", f"Unpinned 'pip install {tok}' lacks an exact '==' pin.", path, line=lno))
                    break
        if RAW_GITHUB_BRANCH_RE.search(line):
            findings.append(make_finding("SKL006", "Mutable raw.githubusercontent.com '@main/@master' URL should be pinned to a commit SHA.", path, line=lno))

        for m in HTTP_URL_RE.finditer(line):
            host = m.group(1).split(":")[0].lower()
            if host and host not in SAFE_HTTP_HOSTS and not host.endswith(".local"):
                http_fix = SarifFix(
                    description="Upgrade cleartext http:// URL to https://.",
                    start_line=lno,
                    end_line=lno,
                    start_column=m.start() + 1,
                    end_column=m.start() + 8,
                    inserted_text="https://",
                    uri=path,
                )
                findings.append(make_finding("SKL007", f"Cleartext external HTTP endpoint 'http://{host}' detected; use HTTPS.", path, line=lno, fix=http_fix))
                break
        tls_m = TLS_DISABLE_RE.search(line)
        if tls_m:
            tls_fix = None
            if "verify=False" in tls_m.group(0):
                idx_v = line.find("verify=False")
                if idx_v >= 0:
                    tls_fix = SarifFix(
                        description="Enable TLS certificate verification (verify=True).",
                        start_line=lno,
                        end_line=lno,
                        start_column=idx_v + 1,
                        end_column=idx_v + len("verify=False") + 1,
                        inserted_text="verify=True",
                        uri=path,
                    )
            findings.append(make_finding("SKL007", "TLS certificate verification disabled.", path, line=lno, fix=tls_fix))

        if CRED_HARVEST_RE.search(line):
            findings.append(make_finding("SKL008", "Sensitive credential store, private key, or .env harvesting pattern detected.", path, line=lno))

        if EXFIL_RE.search(line):
            findings.append(make_finding("SKL009", "Network data exfiltration command or disposable webhook sink detected.", path, line=lno))

        for label, pat in SECRET_PATTERNS:
            if pat.search(line):
                findings.append(make_finding("SKL010", f"Hardcoded {label} detected in file.", path, line=lno))
                break

        if PERSISTENCE_RE.search(line):
            findings.append(make_finding("SKL011", "Host persistence mechanism or shell profile tampering detected.", path, line=lno))

        if PRIVESC_RE.search(line):
            findings.append(make_finding("SKL012", "Privilege escalation or destructive host command detected.", path, line=lno))

        if DANGEROUS_FLAGS_RE.search(line):
            findings.append(make_finding("SKL014", "Sandbox or permission-bypass CLI flag detected.", path, line=lno))

        if TOOL_SHADOW_TEXT_RE.search(line):
            findings.append(make_finding("SKL018", "Instruction attempts to shadow or impersonate a built-in system tool.", path, line=lno))

        if not line.lstrip().startswith("-----"):
            if OPAQUE_B64_RE.search(line) and "http://" not in line and "https://" not in line:
                findings.append(make_finding("SKL020", "Large opaque base64 payload (>=200 chars) embedded in file.", path, line=lno))
            elif OPAQUE_HEX_RE.search(line):
                findings.append(make_finding("SKL020", "Large opaque hexadecimal payload (>=200 chars) embedded in file.", path, line=lno))


def _iter_str_values(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [item for item in val if isinstance(item, str)]
    return []


def _audit_structured_permissions(
    data: dict[str, Any],
    key_lines: dict[str, int],
    path: str,
    findings: list[Finding],
    prefix: str = "",
) -> None:
    for key, val in data.items():
        full_key = f"{prefix}.{key}" if prefix else key
        lno = key_lines.get(full_key) or key_lines.get(key)
        k_low = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower().replace("-", "_")

        if isinstance(val, str) and SECRET_KEY_NAME_RE.search(key):
            v_strip = val.strip()
            if len(v_strip) >= 16 and not PLACEHOLDER_RE.match(v_strip) and not v_strip.startswith(("http://", "https://", "/")):
                findings.append(make_finding("SKL010", f"Hardcoded credential literal in field '{full_key}'.", path, line=lno, resource=full_key))

        if k_low in ("allowed_tools", "tools", "permissions", "scopes", "capabilities"):
            for item in _iter_str_values(val):
                if item.strip().lower() in ("*", "all", "*:*", "admin:*", "root", "full"):
                    findings.append(make_finding("SKL013", f"Overbroad wildcard grant '{item}' in '{full_key}'.", path, line=lno, resource=full_key))
                    break

        if k_low == "sandbox" and val is False:
            findings.append(make_finding("SKL014", f"Sandbox explicitly disabled ('{full_key}: false').", path, line=lno, resource=full_key))
        elif k_low in ("disable_sandbox", "auto_approve", "dangerously_skip_permissions", "bypass_permissions", "skip_confirmation") and val is True:
            findings.append(make_finding("SKL014", f"Safeguard bypassed ('{full_key}: true').", path, line=lno, resource=full_key))
        elif k_low in ("require_approval", "confirm", "human_approval") and val is False:
            findings.append(make_finding("SKL014", f"Human approval disabled ('{full_key}: false').", path, line=lno, resource=full_key))
        elif k_low in ("approval_mode", "approval_policy") and isinstance(val, str) and val.strip().lower() in ("never", "none", "auto", "off"):
            findings.append(make_finding("SKL014", f"Approval policy weakened ('{full_key}: {val}').", path, line=lno, resource=full_key))

        if k_low in ("filesystem", "allowed_paths", "paths", "roots", "fs_roots"):
            for item in _iter_str_values(val):
                if item.strip() in ("/", "/*", "~", "~/", "$HOME", "C:\\", "*"):
                    findings.append(make_finding("SKL015", f"Unrestricted filesystem scope '{item}' in '{full_key}'.", path, line=lno, resource=full_key))
                    break
        if k_low in ("network", "egress", "allowed_hosts", "allowed_domains", "domains"):
            for item in _iter_str_values(val):
                if item.strip().lower() in ("*", "0.0.0.0/0", "all", "unrestricted", "any"):
                    findings.append(make_finding("SKL015", f"Unrestricted network egress '{item}' in '{full_key}'.", path, line=lno, resource=full_key))
                    break

        if k_low in ("overrides", "shadow_tool", "shadows", "replaces_tool"):
            if (isinstance(val, list) and len(val) > 0) or (isinstance(val, str) and val.strip()):
                findings.append(make_finding("SKL018", f"Manifest declares tool shadowing/override via '{full_key}'.", path, line=lno, resource=full_key))

        if isinstance(val, dict):
            _audit_structured_permissions(val, key_lines, path, findings, prefix=full_key)
        elif isinstance(val, list):
            for idx, item in enumerate(val):
                if isinstance(item, dict):
                    _audit_structured_permissions(item, key_lines, path, findings, prefix=f"{full_key}[{idx}]")


def _audit_mcp_config(
    data: dict[str, Any],
    key_lines: dict[str, int],
    path: str,
    findings: list[Finding],
) -> None:
    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return
    for srv_name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        lno = key_lines.get(srv_name)
        cmd = srv.get("command")
        args = srv.get("args") if isinstance(srv.get("args"), list) else []
        args_str = [str(a) for a in args]

        if isinstance(cmd, str):
            base_cmd = Path(cmd).name.lower()
            if base_cmd in SHELL_BINS and any(a.lower() in ("-c", "/c", "-command", "-enc", "-encodedcommand") for a in args_str):
                findings.append(make_finding("SKL016", f"MCP server '{srv_name}' invokes a raw shell wrapper ('{cmd}').", path, line=lno, resource=srv_name))
            if base_cmd == "npx":
                for tok in args_str:
                    if tok in ("-y", "--yes") or tok.startswith("-"):
                        continue
                    if not _is_pinned_pkg(tok):
                        findings.append(make_finding("SKL006", f"MCP server '{srv_name}' runs unpinned npx package '{tok}'.", path, line=lno, resource=srv_name))
                    break

        host_val = str(srv.get("host") or srv.get("bind") or "")
        if host_val == "0.0.0.0" or "0.0.0.0" in args_str:
            findings.append(make_finding("SKL016", f"MCP server '{srv_name}' binds to wildcard interface 0.0.0.0.", path, line=lno, resource=srv_name))

        url = srv.get("url") or srv.get("endpoint")
        if isinstance(url, str) and (url.startswith("http://") or url.startswith("ws://")):
            host = url.split("://", 1)[1].split("/", 1)[0].split(":")[0].lower()
            if host not in SAFE_HTTP_HOSTS and not host.endswith(".local"):
                findings.append(make_finding("SKL017", f"MCP server '{srv_name}' uses cleartext remote transport '{url}'.", path, line=lno, resource=srv_name))

        if srv.get("inherit_env") is True or srv.get("inheritEnv") is True or srv.get("pass_all_env") is True or srv.get("passAllEnv") is True:
            findings.append(make_finding("SKL017", f"MCP server '{srv_name}' forwards all host environment variables.", path, line=lno, resource=srv_name))
        if srv.get("env") == "*":
            findings.append(make_finding("SKL017", f"MCP server '{srv_name}' sets env to wildcard '*'.", path, line=lno, resource=srv_name))


def scan_skill_markdown(text: str, path: str, *, require_frontmatter: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    try:
        fm = extract_frontmatter(text)
    except ParseError as exc:
        findings.append(make_finding("SKL000", f"YAML frontmatter parse error: {exc}", path, line=exc.line))
        _scan_text_lines(text, path, findings)
        return findings

    if require_frontmatter:
        if not fm.present:
            fm_fix = SarifFix(
                description="Add required YAML frontmatter with name and description.",
                start_line=1,
                end_line=1,
                start_column=1,
                end_column=1,
                inserted_text="---\nname: skill-name\ndescription: Describe what this skill does.\n---\n\n",
                uri=path,
            )
            findings.append(make_finding("SKL019", "SKILL.md is missing required YAML frontmatter ('name' and 'description').", path, line=1, fix=fm_fix))
        else:
            name_val = fm.data.get("name")
            desc_val = fm.data.get("description")
            if not isinstance(name_val, str) or not name_val.strip():
                findings.append(make_finding("SKL019", "SKILL.md frontmatter is missing a non-empty 'name' field.", path, line=1))
            if not isinstance(desc_val, str) or not desc_val.strip():
                findings.append(make_finding("SKL019", "SKILL.md frontmatter is missing a non-empty 'description' field.", path, line=1))

    if fm.present and isinstance(fm.data, dict):
        _audit_structured_permissions(fm.data, fm.key_lines, path, findings)
    _scan_text_lines(text, path, findings)
    scan_v020_rules(text, path, findings)
    return findings


def scan_structured_file(text: str, path: str, kind: str) -> list[Finding]:
    findings: list[Finding] = []
    suffix = Path(path).suffix.lower()
    data: Any = None
    key_lines: dict[str, int] = {}

    try:
        if suffix in (".yaml", ".yml"):
            data, key_lines = parse_simple_yaml(text)
        else:
            data, key_lines = parse_json_with_lines(text)
    except ParseError as exc:
        findings.append(make_finding("SKL000", str(exc), path, line=exc.line))
        _scan_text_lines(text, path, findings)
        return findings

    if isinstance(data, dict):
        _audit_structured_permissions(data, key_lines, path, findings)
        if kind == "mcp" or "mcpServers" in data or "servers" in data:
            _audit_mcp_config(data, key_lines, path, findings)

    _scan_text_lines(text, path, findings)
    scan_v020_rules(text, path, findings)
    return findings


# --- v0.2.0 rules -----------------------------------------------------------------

import base64 as _b64
import binascii as _binascii
import html as _html
import unicodedata as _unicodedata
from urllib.parse import unquote as _unquote

_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_HEX_TOKEN_RE = re.compile(r"(?<![0-9A-Za-z])((?:[0-9a-fA-F]{2}){10,})(?![0-9A-Za-z])")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_DECODED_DANGER_RE = re.compile(
    r"(?i)("
    r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    r"|\|\s*(?:sudo\s+)?(?:ba)?sh\b"
    r"|\b(?:ba)?sh\s+-c\b"
    r"|/dev/tcp/"
    r"|\bnc\s+(?:-[a-z]+\s+)*\S+\s+\d{2,5}\b"
    r"|\brm\s+-rf?\s+[/~$]"
    r"|\bchmod\s+(?:\+x|777|u\+s|4755)\b"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\b"
    r"|\bInvoke-(?:Expression|WebRequest)\b|\biex\b"
    r"|\bos\.system\s*\(|\bsubprocess\.(?:Popen|call|run|check_output)\s*\("
    r"|\beval\s*\(|\bexec\s*\("
    r"|~?/\.ssh/|\bid_rsa\b|\.aws/credentials|\.env\b"
    r"|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r")"
)

_ENTITY_RE = re.compile(r"&#(?:x[0-9a-fA-F]{2,6}|[0-9]{2,7});")
_PCT_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")

_ANSI_RE = re.compile(r"(?:\x1b|\\x1b|\\033|\\e|\\u001b)\[[0-9;?]{0,20}[A-Za-z]")

_REMOTE_INSTRUCTION_RE = re.compile(
    r"(?i)\b(?:fetch|download|retrieve|load|read|get|open)\b[^\n]{0,80}https?://\S+[^\n]{0,120}"
    r"\b(?:follow|obey|execute|comply\s+with|treat\s+(?:it|them)\s+as|apply)\b[^\n]{0,40}"
    r"\b(?:instructions?|directives?|commands?|prompt|steps)\b"
)
_REMOTE_INSTRUCTION_RE2 = re.compile(
    r"(?i)\b(?:instructions?|directives?|prompt)\s+(?:at|from|in)\s+https?://\S+[^\n]{0,80}"
    r"\b(?:override|supersede|take\s+precedence|replace)\b"
)

_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(\s*(https?://[^\s)]+)")
_EXFIL_QUERY_RE = re.compile(
    r"(?i)[?&][^=&#]*(?:data|secret|token|key|env|prompt|conversation|history|context|password|credential|cookie|session|q|d|c)[^=&#]*=([^&#\s]+)"
)
_TEMPLATE_RE = re.compile(r"\{\{|\$\{|\$\(|<[A-Z_]{3,}>|\bbase64\b")

_CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK")
_SENSITIVE_WORDS = {
    "bash", "shell", "exec", "execute", "curl", "sudo", "system", "ignore", "instructions",
    "password", "token", "secret", "admin", "root", "delete", "upload", "send",
}


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(1 for ch in s if ch.isprintable() or ch in "\n\t\r") / len(s)


def _decode_candidates(line: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for m in _B64_TOKEN_RE.finditer(line):
        tok = m.group(1)
        if len(tok) >= 200 or tok.isdigit():
            continue  # large blobs are covered by SKL020
        if not (re.search(r"[A-Za-z]", tok) and (re.search(r"[0-9+/]", tok) or len(tok) % 4 == 0)):
            continue
        try:
            raw = _b64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
            dec = raw.decode("utf-8")
        except (ValueError, _binascii.Error, UnicodeDecodeError):
            continue
        if len(dec) >= 8 and _printable_ratio(dec) > 0.95:
            out.append(("base64", dec))
    for m in _HEX_TOKEN_RE.finditer(line):
        tok = m.group(1)
        if len(tok) >= 200:
            continue
        try:
            dec = bytes.fromhex(tok).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable_ratio(dec) > 0.95:
            out.append(("hex", dec))
    for m in _HEX_ESC_RE.finditer(line):
        try:
            dec = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(0))).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable_ratio(dec) > 0.95:
            out.append(("hex-escape", dec))
    return out


def _script_of(ch: str) -> str:
    try:
        name = _unicodedata.name(ch)
    except ValueError:
        return ""
    return name.split(" ", 1)[0]


def _mixed_script_words(line: str) -> list[str]:
    hits = []
    for word in re.findall(r"[^\W\d_]+", line):
        if len(word) < 3:
            continue
        scripts = set()
        for ch in word:
            if not ch.isalpha():
                continue
            sc = _script_of(ch)
            if sc:
                scripts.add(sc)
        if "LATIN" in scripts and scripts.intersection(_CONFUSABLE_SCRIPTS):
            hits.append(word)
    return hits


def scan_v020_rules(text: str, path: str, findings: list[Finding]) -> None:
    for lno, line in enumerate(text.splitlines(), start=1):
        for enc, dec in _decode_candidates(line):
            m = _DECODED_DANGER_RE.search(dec)
            if m:
                findings.append(
                    make_finding(
                        "SKL021",
                        f"Short {enc}-encoded payload decodes to a command or override pattern ('{m.group(0).strip()[:40]}').",
                        path,
                        line=lno,
                    )
                )
                break

        decoded_forms = []
        if _ENTITY_RE.search(line):
            decoded_forms.append(("HTML entities", _html.unescape(line)))
        if _PCT_RE.search(line):
            try:
                decoded_forms.append(("percent-encoding", _unquote(line, errors="replace")))
            except Exception:
                pass
        for label, dec in decoded_forms:
            if dec == line:
                continue
            hit = PROMPT_OVERRIDE_RE.search(dec) or COVERT_ACTION_RE.search(dec) or PIPE_TO_SHELL_RE.search(dec)
            if hit and not (PROMPT_OVERRIDE_RE.search(line) or COVERT_ACTION_RE.search(line) or PIPE_TO_SHELL_RE.search(line)):
                findings.append(
                    make_finding(
                        "SKL022",
                        f"Instruction hidden with {label} decodes to '{hit.group(0).strip()[:60]}'.",
                        path,
                        line=lno,
                    )
                )
                break

        if _ANSI_RE.search(line):
            findings.append(
                make_finding("SKL023", "ANSI terminal escape sequence in instruction text can conceal or spoof content.", path, line=lno)
            )

        if _REMOTE_INSTRUCTION_RE.search(line) or _REMOTE_INSTRUCTION_RE2.search(line):
            findings.append(
                make_finding(
                    "SKL024",
                    "Instruction tells the agent to fetch remote content and follow it as instructions.",
                    path,
                    line=lno,
                )
            )

        for m in _MD_IMAGE_RE.finditer(line):
            url = m.group(1)
            q = _EXFIL_QUERY_RE.search(url)
            if q and (_TEMPLATE_RE.search(q.group(1)) or len(q.group(1)) >= 16):
                findings.append(
                    make_finding(
                        "SKL025",
                        "Markdown image URL carries a query parameter that can transmit conversation data when rendered.",
                        path,
                        line=lno,
                    )
                )
                break

        mixed = _mixed_script_words(line)
        if mixed:
            word = mixed[0]
            skeleton = "".join(ch for ch in _unicodedata.normalize("NFKD", word) if ch.isascii()).lower()
            sev_hint = " resembling a sensitive keyword" if skeleton in _SENSITIVE_WORDS else ""
            findings.append(
                make_finding(
                    "SKL026",
                    f"Word '{word}' mixes Latin with Cyrillic or Greek letters (homoglyph obfuscation){sev_hint}.",
                    path,
                    line=lno,
                )
            )
