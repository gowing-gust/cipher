import { get } from "../api.js";
import { $, esc, icon, errorNotice } from "../ui.js";
import { fstatus, sevChip, when, wireLinks } from "../audit/common.js";

export const title = "Security findings";

export function render(root) {
  root.innerHTML = `<div class="stack">
  <div class="page-intro"><p>Every finding the auditor has recorded. A finding becomes “Resolved” only when the check that found it runs again and no longer finds it —
    a code change alone never resolves it. Triage decisions (false positive, accepted risk) need a written justification and stay in the history.</p></div>
  <section class="card"><div class="card-head"><h2>${icon("alert")}Findings</h2>
    <div class="btn-row"><label class="sr-only" for="fs">Status</label><select class="select select-sm" id="fs" data-st>
      <option value="unresolved">Unresolved</option><option value="">All</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option><option value="accepted_risk">Accepted risk</option></select>
      <label class="sr-only" for="fv">Severity</label><select class="select select-sm" id="fv" data-sev><option value="">Any severity</option>
      ${["critical", "high", "medium", "low", "informational"].map((s) => `<option>${s}</option>`).join("")}</select>
      <button class="btn btn-ghost btn-sm" type="button" data-refresh>${icon("refresh")}Refresh</button></div></div>
    <div data-list><div class="empty">Loading…</div></div></section></div>`;
  root = root.firstElementChild; // listeners stay on this page's own element
  const list = $("[data-list]", root);
  wireLinks(root, load);
  async function load() {
    const st = $("[data-st]", root).value;
    const q = new URLSearchParams();
    if (st && st !== "unresolved") q.set("status", st);
    if ($("[data-sev]", root).value) q.set("severity", $("[data-sev]", root).value);
    let rows;
    try { rows = await get(`/api/v1/audit/findings?${q}`); } catch (e) { list.innerHTML = errorNotice(e); return; }
    if (st === "unresolved") rows = rows.filter((f) => ["open", "reopened", "fix_proposed", "fix_applied"].includes(f.status));
    list.innerHTML = rows.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>ID</th><th>Severity</th><th>Title</th><th>Component</th><th>Status</th><th>Discovered</th></tr></thead><tbody>
      ${rows.map((f) => `<tr><td class="nowrap"><button class="linkish" type="button" data-finding="${esc(f.id)}">${esc(f.id)}</button></td><td>${sevChip(f.severity)}</td>
        <td>${esc(f.title)}${f.file ? `<div class="small muted"><code>${esc(f.file)}${f.line ? `:${esc(f.line)}` : ""}</code></div>` : ""}</td><td class="small">${esc(f.component)}</td>
        <td class="small">${esc(fstatus(f.status))}</td><td class="small">${when(f.discovered_at)}</td></tr>`).join("")}</tbody></table></div>` :
      `<div class="empty">No findings match.</div>`;
  }
  root.querySelectorAll("select").forEach((s) => s.addEventListener("change", load));
  $("[data-refresh]", root).addEventListener("click", load);
  load();
}
