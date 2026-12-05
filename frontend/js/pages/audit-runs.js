import { get } from "../api.js";
import { $, esc, icon, errorNotice } from "../ui.js";
import { auditLink, download, resChip, when, wireLinks } from "../audit/common.js";

export const title = "Audit reports";

export function render(root) {
  root.innerHTML = `<div class="stack">
  <div class="page-intro"><p>Every audit is kept permanently. Records are hash-chained and signed with a key that is stored separately from your encryption keys,
    so changes to past results are detected. Exports are signed too and can be checked with <code>python -m backend.audit verify-export</code>.</p></div>
  <section class="card"><div class="card-head"><h2>${icon("shield")}Audit database integrity</h2><button class="btn btn-ghost btn-sm" type="button" data-verify>Verify now</button></div><div data-chain class="small muted">Not checked yet in this view.</div></section>
  <section class="card"><div class="card-head"><h2>${icon("clock")}All audits</h2></div><div data-list><div class="empty">Loading…</div></div></section></div>`;
  root = root.firstElementChild; // listeners stay on this page's own element
  wireLinks(root);
  root.addEventListener("click", (ev) => { const b = ev.target.closest("[data-dl]"); if (b) download(b.dataset.dl); });
  async function load() {
    let o;
    try { o = await get("/api/v1/audit/overview"); } catch (e) { $("[data-list]", root).innerHTML = errorNotice(e); return; }
    const rows = [...(o.incomplete_audits || []).map((x) => ({ ...x, interrupted: true })), ...o.history];
    $("[data-list]", root).innerHTML = rows.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Audit</th><th>Date</th><th>Status</th><th>Level</th><th>Results</th><th>Reports</th></tr></thead><tbody>
      ${rows.map((h) => `<tr><td class="nowrap">${auditLink(h.audit_id)}</td><td>${when(h.at || h.started_at)}</td>
        <td>${h.interrupted ? "<strong>never finished</strong> (interrupted)" : h.complete ? "complete" : "<strong>incomplete</strong>"}${h.partial ? " · partial" : ""}</td>
        <td>${h.interrupted ? "—" : `Level ${esc(h.level)}`}</td><td>${h.result_counts ? Object.entries(h.result_counts).map(([r, n]) => `${resChip(r)} ${n}`).join(" ") : "—"}</td>
        <td>${h.interrupted ? "—" : `<button class="btn btn-ghost btn-sm" type="button" data-dl="/api/v1/audit/export.json?audit_id=${esc(h.audit_id)}">JSON</button>
          <button class="btn btn-ghost btn-sm" type="button" data-dl="/api/v1/audit/report.pdf?audit_id=${esc(h.audit_id)}">PDF</button>`}</td></tr>`).join("")}</tbody></table></div>` :
      `<div class="empty">No audits yet. Start one on the <a href="#/audit">Security assurance</a> page.</div>`;
  }
  $("[data-verify]", root).addEventListener("click", async () => {
    const el = $("[data-chain]", root);
    try {
      const c = await get("/api/v1/audit/chain");
      el.innerHTML = c.valid ? `<span class="chip ok">Intact</span> ${esc(c.records)} records; signing key ${esc(c.signing_key_fingerprint)}. Truncation of the newest records cannot be detected without an external copy of the last hash: <code>${esc(c.head_hash || "")}</code>.`
        : `<span class="chip danger">Integrity problem</span><ul>${c.problems.map((p) => `<li>${esc(typeof p === "string" ? p : JSON.stringify(p))}</li>`).join("")}</ul>`;
    } catch (e) { el.innerHTML = errorNotice(e); }
  });
  load();
}
