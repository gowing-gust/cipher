"""Static application security testing (SAST) for CIPHER's own source.

Python files are parsed into an AST (not grepped), so comments and strings do
not trigger code rules. JavaScript/HTML/CSS are checked with line-based
patterns, a weaker method that the evidence labels as such.

Each rule has a documented default severity. Severity is a rule default, not a
contextual risk analysis; it is labelled that way in every finding.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from typing import Any

from .inventory import FileEntry, Inventory
from .model import HIGH, INFO, LOW, MEDIUM, FindingDraft
from .secrets_scan import redact

# rule id -> (title, severity, cwe, remediation)
RULES: dict[str, tuple[str, str, str, str]] = {
    "PY-EVAL": ("Dynamic code execution (eval/exec/compile)", HIGH, "CWE-95", "Remove dynamic evaluation; parse data with a safe parser."),
    "PY-DESERIALIZE": ("Unsafe deserialisation (pickle/marshal/shelve)", HIGH, "CWE-502", "Use JSON or another data-only format."),
    "PY-YAML-LOAD": ("yaml.load without a safe loader", HIGH, "CWE-502", "Use yaml.safe_load."),
    "PY-SHELL": ("Shell command execution", HIGH, "CWE-78", "Call subprocess with an argument list and shell=False."),
    "PY-WEAK-HASH": ("Weak hash function (MD5/SHA-1)", MEDIUM, "CWE-328", "Use SHA-256 or better, or mark usedforsecurity=False for non-security checksums."),
    "PY-INSECURE-RANDOM": ("Non-cryptographic random generator in security code", HIGH, "CWE-338", "Use the secrets module or os.urandom."),
    "PY-WEAK-CIPHER": ("Weak or unauthenticated cipher/mode", HIGH, "CWE-327", "Use an AEAD such as AES-256-GCM through the engine."),
    "PY-MKTEMP": ("Race-prone temporary file name (tempfile.mktemp)", MEDIUM, "CWE-377", "Use tempfile.mkstemp or NamedTemporaryFile."),
    "PY-BIND-ALL": ("Server bound to all network interfaces", MEDIUM, "CWE-1327", "Bind to 127.0.0.1."),
    "PY-DEBUG": ("Debug mode enabled", MEDIUM, "CWE-489", "Disable debug mode."),
    "PY-NETWORK-EGRESS": ("Undeclared network client code", HIGH, "CWE-200", "Remove it, or declare and document it in policy.json (the application must work offline)."),
    "PY-TLS-NOVERIFY": ("TLS certificate verification disabled", HIGH, "CWE-295", "Keep certificate verification enabled."),
    "PY-SQL-DYNAMIC": ("SQL built from formatted strings", MEDIUM, "CWE-89", "Use bound parameters."),
    "PY-LOG-SENSITIVE": ("Possible logging of a sensitive value", MEDIUM, "CWE-532", "Do not log passwords, keys, tokens or plaintext; log identifiers only."),
    "PY-ASSERT-SECURITY": ("assert used for a check in security code", LOW, "CWE-617", "Raise an exception; assert is removed with python -O."),
    "PY-SWALLOW-EXCEPTION": ("Broad exception silently ignored in security code", LOW, "CWE-390", "Handle or log the specific exception; never ignore authentication failures."),
    "JS-EVAL": ("Dynamic code execution in the browser", HIGH, "CWE-95", "Remove eval/new Function/string timers."),
    "JS-HTML-SINK": ("Interpolations into HTML sinks without esc() (review list)", INFO, "CWE-79", "Wrap interpolated values in esc() or build DOM nodes with textContent."),
    "JS-DOC-WRITE": ("document.write", MEDIUM, "CWE-79", "Build DOM nodes instead."),
    "JS-FRONTEND-CRYPTO": ("Cryptography implemented in the frontend", HIGH, "CWE-327", "All cryptography must stay in the backend engine."),
    "JS-STORAGE-SECRET": ("Sensitive value stored in browser storage", MEDIUM, "CWE-922", "Do not persist secrets in localStorage/sessionStorage."),
    "WEB-EXTERNAL-RESOURCE": ("External resource loaded by the interface", MEDIUM, "CWE-829", "Bundle the resource locally (CIPHER must work offline)."),
    "HTML-INLINE-HANDLER": ("Inline script or event handler", LOW, "CWE-79", "Move script to a file; the CSP forbids inline script."),
}

NETWORK_MODULES = {"requests", "httpx", "aiohttp", "urllib.request", "http.client", "smtplib", "ftplib", "urllib3", "websockets", "socketserver"}
SENSITIVE_NAME = re.compile(r"^(?:password|passphrase|passwd|pwd|secret|.*_secret|secret_.*|key|raw_key|private_key|key_bytes|token|access_token|session_token|plaintext|plain|cookie)$", re.I)
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
SAFE_HTML_WRAPPERS = ("esc(", "icon(", "tip(", "errorNotice(", "notice(", "badge(", "fmt", "Number(", "String(Number(")


def _finding(rule: str, entry: FileEntry, line: int, code: str, detail: str, method: str) -> FindingDraft:
    title, sev, cwe, fix = RULES[rule]
    return FindingDraft(
        rule_id=rule, title=title, description=detail, component=entry.component, severity=sev,
        impact=f"{title}. {detail}", remediation=fix, file=entry.path, line=line, cwe=cwe,
        evidence={"file": entry.path, "line": line, "code": redact(code.strip())[:240], "method": method},
        reproduce=f"python -m backend.audit run --only sast   (rule {rule}, {entry.path}:{line})",
        fingerprint_material=re.sub(r"\s+", " ", redact(code.strip()))[:240])


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _kw(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _const(node: ast.AST | None) -> Any:
    return node.value if isinstance(node, ast.Constant) else None


def _names_in(node: ast.AST) -> Iterable[str]:
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            yield n.id
        elif isinstance(n, ast.Attribute):
            yield n.attr


class _PyVisitor(ast.NodeVisitor):
    def __init__(self, entry: FileEntry, lines: list[str], security_code: bool, egress_allowed: bool):
        self.e, self.lines, self.sec, self.egress_ok = entry, lines, security_code, egress_allowed
        self.out: list[FindingDraft] = []
        self.random_aliases: set[str] = set()

    def src(self, node: ast.AST) -> str:
        n = getattr(node, "lineno", 1)
        return self.lines[n - 1] if 0 < n <= len(self.lines) else ""

    def add(self, rule: str, node: ast.AST, detail: str) -> None:
        self.out.append(_finding(rule, self.e, getattr(node, "lineno", 0), self.src(node), detail, "python-ast"))

    # imports ---------------------------------------------------------------
    def _check_module(self, node: ast.AST, mod: str) -> None:
        root = mod.split(".")[0]
        if (mod in NETWORK_MODULES or root in {"requests", "httpx", "aiohttp", "urllib3", "websockets"}) and not self.egress_ok:
            self.add("PY-NETWORK-EGRESS", node, f"Imports network client module '{mod}'.")
        if root in {"pickle", "marshal", "shelve", "dill"}:
            self.add("PY-DESERIALIZE", node, f"Imports '{mod}'.")
        if root == "random" and self.sec:
            self.add("PY-INSECURE-RANDOM", node, "The 'random' module is imported in security code.")

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            self._check_module(node, a.name)
            if a.name == "random":
                self.random_aliases.add(a.asname or "random")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        self._check_module(node, mod)
        if mod == "urllib" and any(a.name == "request" for a in node.names) and not self.egress_ok:
            self.add("PY-NETWORK-EGRESS", node, "Imports urllib.request.")
        if mod == "http" and any(a.name == "client" for a in node.names) and not self.egress_ok:
            self.add("PY-NETWORK-EGRESS", node, "Imports http.client.")
        self.generic_visit(node)

    # calls -----------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        last = name.rsplit(".", 1)[-1]
        if name in {"eval", "exec", "compile", "builtins.eval", "builtins.exec"}:
            self.add("PY-EVAL", node, f"Calls {name}().")
        elif name in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "shelve.open"}:
            self.add("PY-DESERIALIZE", node, f"Calls {name}().")
        elif name == "yaml.load" and not any(
                "Safe" in _dotted(v) for v in [*node.args[1:], *(k.value for k in node.keywords if k.arg == "Loader")]):
            self.add("PY-YAML-LOAD", node, "yaml.load is called without SafeLoader.")
        elif name in {"os.system", "os.popen", "commands.getoutput"}:
            self.add("PY-SHELL", node, f"Calls {name}().")
        elif name.startswith("subprocess.") and _const(_kw(node, "shell")) is True:
            self.add("PY-SHELL", node, f"{name}() with shell=True.")
        elif name in {"hashlib.md5", "hashlib.sha1"} or (name == "hashlib.new" and str(_const(node.args[0]) if node.args else "").lower() in {"md5", "sha1"}):
            if _const(_kw(node, "usedforsecurity")) is not False:
                self.add("PY-WEAK-HASH", node, f"{name}() without usedforsecurity=False.")
        elif name in {"tempfile.mktemp"}:
            self.add("PY-MKTEMP", node, "tempfile.mktemp() is race-prone.")
        elif self.sec and name.split(".")[0] in self.random_aliases:
            self.add("PY-INSECURE-RANDOM", node, f"Calls {name}() in security code.")
        elif last in {"ECB", "ARC4", "TripleDES", "Blowfish", "CAST5", "IDEA", "SEED", "DES"} and "modes" in name or name.endswith(("algorithms.ARC4", "algorithms.TripleDES", "algorithms.Blowfish")):
            self.add("PY-WEAK-CIPHER", node, f"Uses {name}.")
        if _const(_kw(node, "verify")) is False and any(t in name for t in ("requests", "httpx", "get", "post", "Client")):
            self.add("PY-TLS-NOVERIFY", node, "verify=False disables certificate checks.")
        if _const(_kw(node, "debug")) is True:
            self.add("PY-DEBUG", node, f"{name}(debug=True).")
        host = _kw(node, "host")
        if _const(host) in {"0.0.0.0", "::"}:  # noqa: S104 - this is the detection rule, not a binding
            self.add("PY-BIND-ALL", node, f"host={_const(host)!r}.")
        if last in {"execute", "executemany", "executescript"} and node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
            self.add("PY-SQL-DYNAMIC", node, "The SQL statement is built with string formatting.")
        if name == "socket.create_connection" and not self.egress_ok:
            self.add("PY-NETWORK-EGRESS", node, "socket.create_connection() opens an outbound connection.")
        if last in LOG_METHODS and isinstance(node.func, ast.Attribute) and _dotted(node.func.value).split(".")[-1] in {"log", "logger", "logging", "_log", "LOG", "self.log"}:
            for arg in [*node.args, *(k.value for k in node.keywords)]:
                hits = sorted({n for n in _names_in(arg) if SENSITIVE_NAME.match(n)})
                if hits:
                    self.add("PY-LOG-SENSITIVE", node, f"A log call includes {', '.join(hits)}.")
                    break
        self.generic_visit(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        if self.sec:
            self.add("PY-ASSERT-SECURITY", node, "assert statements are removed when Python runs with -O.")
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        broad = node.type is None or _dotted(node.type) in {"Exception", "BaseException"}
        if self.sec and broad and all(isinstance(s, ast.Pass) for s in node.body):
            self.add("PY-SWALLOW-EXCEPTION", node, "A broad exception handler does nothing.")
        self.generic_visit(node)


def scan_python(entry: FileEntry, text: str, policy: dict[str, Any]) -> tuple[list[FindingDraft], str | None]:
    try:
        tree = ast.parse(text, filename=entry.path)
    except SyntaxError as e:
        return [], f"syntax error at line {e.lineno}: not analysed"
    sec = any(entry.path == p or entry.path.startswith(p) for p in policy.get("security_code_paths", []))
    egress_ok = any(entry.path == p or (p.endswith("/") and entry.path.startswith(p)) for p in policy.get("declared_network_egress", {}))
    v = _PyVisitor(entry, text.splitlines(), sec, egress_ok)
    v.visit(tree)
    return v.out, None


# --------------------------------------------------------------------------- #
# JavaScript / HTML / CSS (line-based; weaker than AST analysis)
# --------------------------------------------------------------------------- #
INTERP = re.compile(r"\$\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}")
EXTERNAL = re.compile(r"""(?:src|href|url|action)\s*[=(:]\s*["'(]?\s*(?:https?:)?//[a-z0-9]|(?:fetch|import)\s*\(\s*["'`]https?://|@import\s+["']?https?://""", re.I)


def _strip_js_comment(line: str) -> str:
    s = line.strip()
    return "" if s.startswith(("//", "*", "/*")) else line


def _safe_interp(expr: str) -> bool:
    e = expr.strip()
    if e.startswith(SAFE_HTML_WRAPPERS):
        return True
    if re.fullmatch(r"""[\w.]+\s*\?\s*(["'`])[^"'`$]*\1\s*:\s*(["'`])[^"'`$]*\2""", e):
        return True  # cond ? "literal" : "literal"
    if re.fullmatch(r"""(["'`])[^"'`$]*\1""", e):
        return True
    return bool(re.fullmatch(r"[\w.]+\.(?:length|size|toFixed\(\d\)|toLocaleString\(\))", e) or re.fullmatch(r"\d+", e))


def scan_web(entry: FileEntry, text: str) -> list[FindingDraft]:
    out: list[FindingDraft] = []
    in_html_template = False
    for no, raw in enumerate(text.splitlines(), start=1):
        line = _strip_js_comment(raw) if entry.type == "javascript" else raw
        if not line:
            continue
        if entry.type == "javascript":
            if re.search(r"(?<![\w.])eval\s*\(|new\s+Function\s*\(|set(?:Timeout|Interval)\s*\(\s*[\"'`]", line):
                out.append(_finding("JS-EVAL", entry, no, raw, "Dynamic code execution.", "line-pattern"))
            if "document.write" in line:
                out.append(_finding("JS-DOC-WRITE", entry, no, raw, "document.write is used.", "line-pattern"))
            if re.search(r"crypto\.subtle|subtle\.(?:encrypt|decrypt|importKey|deriveKey)|CryptoJS|sjcl\.|forge\.cipher", line):
                out.append(_finding("JS-FRONTEND-CRYPTO", entry, no, raw, "The browser code performs cryptographic operations.", "line-pattern"))
            if re.search(r"(?:local|session)Storage\.setItem\s*\(\s*[\"'`][^\"'`]*(?:token|password|secret|key)", line, re.I):
                out.append(_finding("JS-STORAGE-SECRET", entry, no, raw, "A value with a sensitive name is stored in browser storage.", "line-pattern"))
            sink = re.search(r"\.(?:innerHTML|outerHTML)\s*\+?=|insertAdjacentHTML\s*\(", line)
            if sink and "=" in line[sink.start():sink.end()]:
                rhs = line[sink.end():].strip().rstrip(";")
                if rhs and rhs[0] not in "`'\"" and not rhs.startswith("esc("):
                    out.append(_finding("JS-HTML-SINK", entry, no, raw,
                                        f"A non-literal value ('{rhs[:60]}') is assigned to an HTML sink. Manual review is needed.", "line-pattern"))
            if sink or in_html_template:
                for m in INTERP.finditer(line):
                    if not _safe_interp(m.group(1)):
                        out.append(_finding("JS-HTML-SINK", entry, no, raw,
                                            f"'${{{m.group(1).strip()[:60]}}}' is inserted into HTML without esc(). "
                                            "It may be a trusted constant or pre-escaped HTML; manual review is needed.", "line-pattern"))
                # a template literal opened on a sink line but not closed continues on the next lines
                if sink:
                    in_html_template = line[sink.end():].count("`") % 2 == 1
                elif line.count("`") % 2 == 1:
                    in_html_template = False
        if entry.type in {"html", "css", "javascript"} and EXTERNAL.search(line) and "w3.org/2000/svg" not in line:
            out.append(_finding("WEB-EXTERNAL-RESOURCE", entry, no, raw, "The interface references a remote resource.", "line-pattern"))
        if entry.type == "html" and (re.search(r"<script(?![^>]*\bsrc=)[^>]*>", line, re.I) or re.search(r"\son[a-z]+\s*=\s*[\"']", line, re.I)):
            out.append(_finding("HTML-INLINE-HANDLER", entry, no, raw, "Inline script or event handler.", "line-pattern"))
    return out


def _aggregate_sinks(entry: FileEntry, found: list[FindingDraft]) -> list[FindingDraft]:
    """Line-based HTML-sink matches cannot tell a trusted constant from user data, so they are
    reported as ONE informational review item per file (with every location), not as vulnerabilities."""
    sinks = [f for f in found if f.rule_id == "JS-HTML-SINK"]
    if not sinks:
        return found
    rest = [f for f in found if f.rule_id != "JS-HTML-SINK"]
    first = sinks[0]
    first.description = (f"{len(sinks)} interpolation(s) into innerHTML/insertAdjacentHTML templates are not wrapped in esc(). "
                         "A line pattern cannot tell trusted constants or pre-escaped HTML from untrusted data; each location needs manual review.")
    first.line = None
    first.evidence = {"file": entry.path, "method": "line-pattern", "locations": [{"line": f.line, "code": f.evidence["code"][:160]} for f in sinks]}
    first.fingerprint_material = "aggregate"
    first.severity_basis = "informational: review aid; not a confirmed vulnerability"
    return [*rest, first]


def scan(inv: Inventory, policy: dict[str, Any]) -> dict[str, Any]:
    findings: list[FindingDraft] = []
    inspected: list[str] = []
    not_analysed: list[dict[str, str]] = []
    fixtures = tuple(policy.get("test_fixture_paths", []))
    for entry in inv.files:
        if not entry.text or entry.type not in {"python", "javascript", "html", "css"}:
            continue
        text = entry.read_text(inv.root)
        if entry.type == "python":
            found, problem = scan_python(entry, text, policy)
            if problem:
                not_analysed.append({"path": entry.path, "reason": problem})
                continue
        else:
            found = _aggregate_sinks(entry, scan_web(entry, text))
        if entry.path.startswith(fixtures):
            for f in found:  # test code deliberately exercises dangerous behaviour; keep it visible but low
                f.severity_basis = "downgraded to informational: located in test code (policy.test_fixture_paths)"
                f.severity = INFO
        findings.extend(found)
        inspected.append(entry.path)
    return {"findings": findings, "inspected": inspected, "not_analysed": not_analysed,
            "rules": {k: {"title": v[0], "default_severity": v[1], "cwe": v[2]} for k, v in RULES.items()}}
