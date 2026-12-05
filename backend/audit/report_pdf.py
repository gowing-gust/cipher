"""PDF audit report, written directly as PDF 1.4 (standard library only, no external renderer).

The report is generated from a signed export bundle, and prints that bundle's
SHA-256 and the signing key fingerprint, so a reader can match the PDF to the
JSON export and verify the JSON with `python -m backend.audit verify-export`.
The PDF itself is not signed.
"""

from __future__ import annotations

import zlib
from typing import Any

from . import findings as fmod
from .export import audit_view
from .model import SEVERITY_RANK, UNRESOLVED

# Helvetica advance widths (Adobe AFM), ASCII 32..126, in 1/1000 em.
_W = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
      278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667,
      611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833,
      556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
PAGE_W, PAGE_H, MARGIN = 595.0, 842.0, 50.0
SEV_COLOR = {"critical": (0.62, 0.05, 0.1), "high": (0.78, 0.25, 0.05), "medium": (0.65, 0.48, 0.0), "low": (0.15, 0.35, 0.65),
             "informational": (0.4, 0.4, 0.45)}


def _ascii(s: Any) -> str:
    t = str(s if s is not None else "")
    t = (t.replace("\u2014", "-").replace("\u2013", "-").replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"')
         .replace("\u201d", '"').replace("\u2026", "...").replace("\u2265", ">=").replace("\u2264", "<=").replace("\u00d7", "x"))
    return "".join(c if 32 <= ord(c) < 127 else ("?" if ord(c) > 126 else " ") for c in t)


def _width(s: str, size: float, bold: bool = False) -> float:
    w = sum(_W[ord(c) - 32] if 32 <= ord(c) < 127 else 556 for c in s) * size / 1000
    return w * (1.06 if bold else 1.0)


def _wrap(text: str, size: float, width: float, bold: bool = False) -> list[str]:
    out: list[str] = []
    for para in _ascii(text).split("\n"):
        line = ""
        for word in para.split(" "):
            cand = f"{line} {word}" if line else word
            if _width(cand, size, bold) <= width:
                line = cand
                continue
            if line:
                out.append(line)
            while _width(word, size, bold) > width:  # hard-break very long tokens (hashes, paths)
                n = max(1, int(len(word) * width / _width(word, size, bold)) - 1)
                out.append(word[:n])
                word = word[n:]
            line = word
        out.append(line)
    return out


def _esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _Doc:
    def __init__(self, title: str):
        self.title = title
        self.pages: list[list[str]] = []
        self.y = 0.0
        self._new_page()

    def _new_page(self) -> None:
        self.pages.append([])
        self.y = PAGE_H - MARGIN

    def _need(self, h: float) -> None:
        if self.y - h < MARGIN + 20:
            self._new_page()

    def text(self, s: str, size: float = 9.5, bold: bool = False, color: tuple[float, float, float] = (0.1, 0.1, 0.12),
             indent: float = 0.0, gap: float = 2.0) -> None:
        lead = size * 1.32
        for line in _wrap(s, size, PAGE_W - 2 * MARGIN - indent, bold):
            self._need(lead)
            self.y -= lead
            r, g, b = color
            self.pages[-1].append(f"BT /{'F2' if bold else 'F1'} {size:.1f} Tf {r:.2f} {g:.2f} {b:.2f} rg "
                                  f"{MARGIN + indent:.1f} {self.y:.1f} Td ({_esc(line)}) Tj ET")
        self.y -= gap

    def heading(self, s: str, size: float = 14) -> None:
        self._need(size * 3)
        self.y -= size * 0.6
        self.text(s, size, True, (0.05, 0.12, 0.3), gap=3)
        self.pages[-1].append(f"0.75 0.8 0.9 RG 0.6 w {MARGIN:.1f} {self.y:.1f} m {PAGE_W - MARGIN:.1f} {self.y:.1f} l S")
        self.y -= 6

    def kv(self, k: str, v: Any, indent: float = 0.0) -> None:
        self.text(f"{k}: {_ascii(v)}", 9.5, False, indent=indent, gap=1)

    def rule(self) -> None:
        self._need(8)
        self.y -= 4
        self.pages[-1].append(f"0.88 0.9 0.94 RG 0.4 w {MARGIN:.1f} {self.y:.1f} m {PAGE_W - MARGIN:.1f} {self.y:.1f} l S")
        self.y -= 4

    def build(self, footer: str) -> bytes:
        objs: list[bytes] = []
        n_pages = len(self.pages)
        # 1 catalog, 2 pages, 3 F1, 4 F2, 5 info, then (page, content) pairs
        kids = " ".join(f"{6 + 2 * i} 0 R" for i in range(n_pages))
        objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objs.append(f"<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>".encode())
        objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        objs.append(f"<< /Title ({_esc(_ascii(self.title))}) /Producer (CIPHER audit report) >>".encode())
        for i, ops in enumerate(self.pages):
            foot = (f"BT /F1 7.5 Tf 0.45 0.45 0.5 rg {MARGIN:.1f} 28 Td ({_esc(_ascii(footer))}) Tj ET "
                    f"BT /F1 7.5 Tf 0.45 0.45 0.5 rg {PAGE_W - MARGIN - 40:.1f} 28 Td (Page {i + 1} of {n_pages}) Tj ET")
            stream = zlib.compress(("\n".join(ops) + "\n" + foot).encode("latin-1"))
            objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.0f} {PAGE_H:.0f}] "
                        f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {7 + 2 * i} 0 R >>".encode())
            objs.append(f"<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode() + stream + b"\nendstream")
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, o in enumerate(objs, start=1):
            offsets.append(len(out))
            out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
        out += b"".join(f"{off:010d} 00000 n \n".encode() for off in offsets)
        out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
        return bytes(out)


def _findings_from_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    class _Mini:
        def __init__(self, rows: list[dict[str, Any]]):
            self.rows = rows

        def query(self, **_: Any) -> list[dict[str, Any]]:
            return self.rows
    state = fmod.build_state(_Mini(records))  # type: ignore[arg-type]
    return sorted(state.values(), key=fmod.sort_key)


def render(export: dict[str, Any], chain: dict[str, Any] | None = None) -> bytes:
    view = audit_view(export)
    if not view["completed"]:
        raise ValueError("The export does not contain a completed audit.")
    started, done = view["started"]["payload"], view["completed"]["payload"]
    aid = view["audit_id"]
    a = done["assurance"]
    d = _Doc(f"CIPHER security self-assessment {aid}")
    d.text("CIPHER Security Self-Assessment Report", 20, True, (0.05, 0.12, 0.3), gap=6)
    d.text(export["notice"], 10, False, (0.55, 0.1, 0.1), gap=8)
    d.kv("Audit ID", aid)
    d.kv("Started", view["started"]["created_at"])
    d.kv("Finished", view["completed"]["created_at"])
    d.kv("CIPHER version", started["version"])
    d.kv("Source revision", f"{started.get('revision') or 'not a git checkout'}{' (uncommitted changes present)' if started.get('dirty_worktree') else ''}")
    d.kv("Trigger / actor", f"{started['trigger']} / {started['actor']}")
    d.kv("Platform", f"{started['platform']['system']}, Python {started['platform']['python']}, packaged build: {started['platform']['frozen']}")
    opts = started["options"]
    d.kv("Options", f"online checks: {opts['online']}, offline advisory file: {opts['advisory_file']}, external tools: {opts['external_tools']}, "
                    f"test suite: {opts['run_test_suite']}, restricted to: {opts['only'] or 'all checks'}")
    d.heading("Result")
    d.text(f"Internal assurance level {a['level']}: {a['name']}", 13, True, gap=4)
    d.text(a["statement"], 9.5)
    d.kv("Audit complete", f"{done['complete']} (partial: {done['partial']})")
    d.kv("Check results", ", ".join(f"{k}: {v}" for k, v in sorted(done["result_counts"].items())))
    if done["required_not_executed"]:
        d.kv("Required checks NOT executed (missing evidence)", ", ".join(done["required_not_executed"]))
    c = done["findings"]["counts"]
    d.kv("Unresolved findings by severity", ", ".join(f"{k}: {v}" for k, v in sorted(c["unresolved_by_severity"].items(), key=lambda x: SEVERITY_RANK.get(x[0], 9))) or "none")
    d.kv("Findings by status", ", ".join(f"{k}: {v}" for k, v in sorted(c["by_status"].items())))
    d.kv("Resolved by this audit (not reproduced)", ", ".join(done["findings"]["resolved_by_this_audit"]) or "none")
    d.kv("Files inventoried", f"{done['inventory']['files']} (excluded: {done['inventory']['excluded']}); tree digest {done['inventory']['tree_digest']}")
    d.heading("Assurance criteria")
    for cr in a["criteria"]:
        d.text(f"[{'MET' if cr['met'] else 'NOT MET'}] L{cr['level']} {cr['id']}: {cr['requirement']}", 9, cr["met"] is False,
               (0.1, 0.4, 0.15) if cr["met"] else (0.6, 0.1, 0.1), gap=1)
    d.text("Level 4 (externally assessed) is never computed by CIPHER.", 9, gap=4)
    ext = [r["payload"] for r in export["records"] if r["kind"] == "external_assessment"]
    d.heading("External assessments")
    if ext:
        for e in ext:
            d.text(f"{e['assessment_date']}: {e['assessor']} - scope: {e['scope']} - outcome: {e['outcome']} (reference {e.get('report_reference') or '-'})", 9)
        d.text("Recorded by an administrator. CIPHER has not verified these assessments.", 9, True)
    else:
        d.text("None recorded. No independent professional assessment of CIPHER is on record.", 9.5)
    d.heading("Checks performed")
    for cid, r in sorted(view["checks"].items(), key=lambda x: (x[1]["category"], x[0])):
        color = {"pass": (0.1, 0.4, 0.15), "fail": (0.65, 0.1, 0.1)}.get(r["result"], (0.55, 0.4, 0.0))
        d.text(f"{r['result'].upper():<10} {cid} - {r['title']}", 9, True, color, gap=0)
        extra = r.get("failure") or r["evidence"].get("reason") or ""
        d.text(f"{r['methodology']}, component {r['component']}, {r['started_at']}, {r['duration_ms']} ms"
               + (f", findings {', '.join(r['finding_ids'][:12])}{' ...' if len(r['finding_ids']) > 12 else ''}" if r["finding_ids"] else "")
               + (f". {extra}" if extra else ""), 8, indent=12, gap=2)
    d.heading("Findings")
    fl = _findings_from_records(export["records"])
    if not fl:
        d.text("No findings recorded.", 9.5)
    for f in fl:
        sev = f.get("severity") or "informational"
        d.rule()
        d.text(f"{f['id']}  [{sev.upper()}]  [{f['status']}]  {f.get('title')}", 10, True, SEV_COLOR.get(sev, (0, 0, 0)), gap=1)
        loc = f"{f.get('file') or '-'}{':' + str(f['line']) if f.get('line') else ''}"
        d.text(f"Component {f.get('component')} | location {loc} | rule {f.get('rule_id')} | check {f.get('check_id')}"
               + (f" | {f['cwe']}" if f.get("cwe") else "") + (f" | CVSS {f['cvss_score']} {f['cvss_vector']}" if f.get("cvss_vector") else ""), 8, indent=8)
        d.text(f"Description: {f.get('description')}", 8.5, indent=8, gap=1)
        d.text(f"Impact: {f.get('impact')}", 8.5, indent=8, gap=1)
        d.text(f"Remediation: {f.get('remediation')}", 8.5, indent=8, gap=1)
        d.text(f"Severity basis: {f.get('severity_basis')}", 8, indent=8, gap=1)
        if f.get("reproduce"):
            d.text(f"Reproduce: {f['reproduce']}", 8, indent=8, gap=1)
        d.text(f"Discovered {f['discovered_at']} (audit {f['discovered_in']}); "
               + (f"resolved {f['resolved_at']} by audit {f['resolved_in']}" if f.get("resolved_at") else "not resolved")
               + (f"; triage: {f['triage']['status']} - {f['triage']['justification']}" if f.get("triage") else ""), 8, indent=8)
    d.heading("Framework mapping")
    d.text(done["frameworks"]["summary"]["disclaimer"], 9, True)
    for fw, counts in done["frameworks"]["summary"]["by_framework"].items():
        d.text(f"{fw}: " + ", ".join(f"{k} {v}" for k, v in counts.items() if v), 9)
    for ctl in done["frameworks"]["controls"]:
        d.text(f"{ctl['id']} - {ctl['status']}" + (f" - deficiencies: {'; '.join(map(str, ctl['deficiencies']))[:220]}" if ctl["deficiencies"] else ""),
               7.5, gap=0)
    d.heading("What this report does not establish")
    for line in (
        "This is a self-assessment by software written by the same author as the application. It cannot establish independent security.",
        "Passing automated checks does not prove the absence of vulnerabilities. Static rules find known patterns only.",
        "Properties reported UNVERIFIED (constant-time behaviour, memory erasure, OS random-number quality) were not established.",
        "Internal results are not ISO/IEC 27001, SOC 2, NIST or any other certification, and are not compliance claims.",
        "An independent professional review (cryptographic design, code review, penetration test) is required for those assurances.",
    ):
        d.text("- " + line, 9.5, gap=1)
    d.heading("Integrity")
    d.kv("Export bundle SHA-256", export["bundle_sha256"])
    d.kv("Signing key fingerprint (Ed25519)", export["signing_key_fingerprint"])
    d.kv("Audit completion record hash", view["completed"]["hash"])
    if chain:
        d.kv("Audit database chain check at export", f"valid: {chain.get('valid')}, records: {chain.get('records')}, problems: {chain.get('problem_count')}")
    d.text("Verify the JSON export with: python -m backend.audit verify-export <file.json> [--fingerprint <expected>]. The PDF is not signed; "
           "match its bundle SHA-256 to the verified JSON.", 8.5)
    unresolved = sum(1 for f in fl if f["status"] in UNRESOLVED)
    return d.build(f"CIPHER self-assessment {aid} - level {a['level']} - {unresolved} unresolved finding(s) - not a certification")
