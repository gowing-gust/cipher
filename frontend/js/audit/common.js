// Shared helpers for the Assurance pages. They only DISPLAY results computed and recorded by the backend
// auditor; nothing here computes a score or a status.
import { get, getBlob, post } from "../api.js";
import { esc, modal, saveBlob, toast } from "../ui.js";

export const NOTICE = "Internal self-assessment by CIPHER of itself — not an independent audit and not a certification.";
const SEV = { critical: "danger", high: "danger", medium: "warn", low: "accent", informational: "" };
const RES = { pass: "ok", fail: "danger", error: "danger", not_run: "warn", unverified: "warn", skipped: "", not_applicable: "" };
const LABEL = { pass: "Pass", fail: "Fail", error: "Error", not_run: "Not run", unverified: "Unverified", skipped: "Skipped", not_applicable: "N/A" };
const FST = { open: "Open", fix_proposed: "Fix proposed", fix_applied: "Fix applied (unverified)", resolved: "Resolved (verified)",
  false_positive: "False positive", accepted_risk: "Accepted risk" };

export const sevChip = (s) => `<span class="chip ${SEV[s] ?? ""}">${esc(s)}</span>`;
export const resChip = (r) => `<span class="chip ${RES[r] ?? ""}">${esc(LABEL[r] || r)}</span>`;
export const fstatus = (s) => FST[s] || s;
export const when = (iso) => (iso ? esc(new Date(iso).toLocaleString()) : "—");
export const pre = (obj) => `<pre class="evidence">${esc(JSON.stringify(obj, null, 2))}</pre>`;
export const auditLink = (id) => (id ? `<button class="linkish" type="button" data-audit="${esc(id)}">${esc(id)}</button>` : "—");

export async function download(path) {
  try { const { blob, filename } = await getBlob(path); saveBlob(blob, filename); } catch (e) { toast("danger", "Export failed", e.message); }
}

/** Delegated click handling for [data-audit] and [data-finding] links inside root. */
export function wireLinks(root, onChange) {
  root.addEventListener("click", (ev) => {
    const a = ev.target.closest("[data-audit]");
    if (a) { ev.preventDefault(); showAudit(a.dataset.audit); return; }
    const f = ev.target.closest("[data-finding]");
    if (f) { ev.preventDefault(); showFinding(f.dataset.finding, onChange); }
  });
}

export async function showAudit(id) {
  let a;
  try { a = await get(`/api/v1/audit/runs/${encodeURIComponent(id)}`); } catch (e) { toast("danger", "Could not load the audit", e.message); return; }
  const c = a.completed || {};
  const checks = Object.values(a.checks || {});
  const rows = checks.map((r) => `<tr><td>${resChip(r.result)}</td><td><code>${esc(r.check_id)}</code>${r.required ? "" : ' <span class="muted small">(optional)</span>'}<div class="small muted">${esc(r.title)}</div></td>
    <td class="small">${esc(r.methodology)}<br>${esc(r.component)}</td><td class="small">${esc(r.duration_ms)} ms</td>
    <td class="small">${(r.finding_ids || []).map((f) => `<button class="linkish" type="button" data-finding="${esc(f)}">${esc(f)}</button>`).join(" ")}
      ${r.failure ? `<div class="muted">${esc(r.failure)}</div>` : ""}<details><summary>Evidence</summary>${pre(r.evidence)}</details></td></tr>`).join("");
  const { el } = modal({ title: `Audit ${a.audit_id}`, wide: true, body: `
    <dl class="kv"><dt>Started</dt><dd>${when(a.started?.at)} by ${esc(a.started?.actor)}</dd>
      <dt>Finished</dt><dd>${c.at ? when(c.at) : "not finished (interrupted or still running) — treated as incomplete"}</dd>
      <dt>Complete</dt><dd>${c.complete ? "yes" : "<strong>no</strong>"}${c.partial ? " (partial run)" : ""}</dd>
      <dt>Required checks not executed</dt><dd>${esc((c.required_not_executed || []).join(", ") || "none")}</dd>
      <dt>Assurance</dt><dd>${c.assurance ? `Level ${esc(c.assurance.level)} ${esc(c.assurance.name)}` : "—"}</dd>
      <dt>Options</dt><dd><code>${esc(JSON.stringify(a.started?.options || {}))}</code></dd>
      <dt>Source</dt><dd>${a.started?.dirty_worktree ? "uncommitted changes present" : "clean"}</dd></dl>
    <p class="hint mt">${esc(NOTICE)}</p>
    <div class="table-wrap"><table class="table"><thead><tr><th>Result</th><th>Check</th><th>Method / component</th><th>Time</th><th>Findings & evidence</th></tr></thead><tbody>${rows}</tbody></table></div>`,
  footer: `<button class="btn btn-ghost" type="button" data-json>Export JSON</button><button class="btn btn-primary" type="button" data-pdf>PDF report</button>` });
  el.querySelector("[data-json]").addEventListener("click", () => download(`/api/v1/audit/export.json?audit_id=${encodeURIComponent(a.audit_id)}`));
  el.querySelector("[data-pdf]").addEventListener("click", () => download(`/api/v1/audit/report.pdf?audit_id=${encodeURIComponent(a.audit_id)}`));
  el.addEventListener("click", (ev) => { const f = ev.target.closest("[data-finding]"); if (f) showFinding(f.dataset.finding); });
}

export async function showFinding(id, onChange) {
  let f;
  try { f = await get(`/api/v1/audit/findings/${encodeURIComponent(id)}`); } catch (e) { toast("danger", "Could not load the finding", e.message); return; }
  const triageable = ["open", "reopened", "fix_proposed", "fix_applied", "false_positive", "accepted_risk"].includes(f.status);
  const hist = (f.history || []).map((h) => `<li><span class="muted small">${when(h.at)}</span> ${esc(h.event)}${h.audit_id ? ` (${esc(h.audit_id)})` : ""}${h.reason ? ` — ${esc(h.reason)}` : ""}${h.actor ? ` by ${esc(h.actor)}` : ""}</li>`).join("");
  const { el, close } = modal({ title: `${f.id}: ${f.title}`, wide: true, body: `
    <div class="btn-row">${sevChip(f.severity)}<span class="chip">${esc(fstatus(f.status))}</span>${f.cwe ? `<span class="chip">${esc(f.cwe)}</span>` : ""}</div>
    <dl class="kv mt"><dt>Component</dt><dd>${esc(f.component)}${f.file ? ` — <code>${esc(f.file)}${f.line ? `:${esc(f.line)}` : ""}</code>` : ""}</dd>
      <dt>Rule / check</dt><dd><code>${esc(f.rule_id)}</code> / <code>${esc(f.check_id)}</code></dd>
      <dt>Description</dt><dd>${esc(f.description)}</dd><dt>Impact</dt><dd>${esc(f.impact)}</dd>
      <dt>Severity basis</dt><dd>${esc(f.severity_basis || "")}${f.cvss_vector ? `<br>CVSS 3.1 <code>${esc(f.cvss_vector)}</code> (${esc(f.cvss_score)})` : ""}</dd>
      <dt>Reproduce</dt><dd><code>${esc(f.reproduce)}</code></dd><dt>Remediation</dt><dd>${esc(f.remediation)}</dd>
      <dt>Discovered</dt><dd>${when(f.discovered_at)} in ${esc(f.discovered_in)}</dd>
      <dt>Resolved</dt><dd>${f.resolved_at ? `${when(f.resolved_at)} — verified by ${esc(f.resolved_in)}` : "not resolved"}</dd></dl>
    <details><summary>Evidence</summary>${pre(f.evidence)}</details>
    <h3 class="small mt">History (append-only)</h3><ul class="small">${hist}</ul>
    ${triageable ? `<div class="field mt"><label class="label" for="tj">Triage justification (at least 20 characters, kept permanently)</label>
      <textarea class="textarea" id="tj" rows="3" maxlength="4000"></textarea></div>` : ""}`,
  footer: triageable ? `${f.status !== "open" ? '<button class="btn btn-ghost" type="button" data-t="open">Reopen</button>' : ""}
    <button class="btn btn-ghost" type="button" data-t="false_positive">Mark false positive</button>
    <button class="btn btn-danger" type="button" data-t="accepted_risk">Accept risk</button>` : "" });
  el.querySelectorAll("[data-t]").forEach((b) => b.addEventListener("click", async () => {
    try {
      await post(`/api/v1/audit/findings/${encodeURIComponent(f.id)}/triage`, { status: b.dataset.t, justification: el.querySelector("#tj")?.value || "" });
      toast("info", "Finding updated", "The change is recorded in the audit history."); close(); onChange?.();
    } catch (e) { toast("danger", "Not changed", e.message); }
  }));
}
