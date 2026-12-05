import { get } from "../api.js";
import { $, esc, icon, errorNotice } from "../ui.js";
import { auditLink, pre, wireLinks } from "../audit/common.js";

export const title = "Framework mapping";
const ST = { Verified: "ok", "Implemented but unverified": "warn", "Partially implemented": "warn", "Not implemented": "danger", "Not assessed": "", "Not applicable": "" };

export function render(root) {
  root.innerHTML = `<div class="stack">
  <div class="page-intro"><p>How CIPHER's controls map to OWASP ASVS 5.0, the OWASP Top 10:2025, NIST CSF 2.0, NIST SSDF, ISO/IEC 27001:2022 Annex A and NIST cryptographic guidance.
    Statuses are computed from the latest audit's evidence. <strong>A mapping is not compliance or certification.</strong></p></div>
  <section class="card"><div class="card-head"><h2>${icon("shield")}Controls</h2><div class="btn-row">
    <label class="sr-only" for="fw">Framework</label><select class="select select-sm" id="fw" data-fw><option value="">All frameworks</option></select>
    <label class="sr-only" for="fx">Status</label><select class="select select-sm" id="fx" data-st><option value="">Any status</option>${Object.keys(ST).map((s) => `<option>${s}</option>`).join("")}</select></div></div>
    <div data-summary class="hint"></div><div data-list><div class="empty">Loading…</div></div></section></div>`;
  root = root.firstElementChild; // listeners stay on this page's own element
  wireLinks(root);
  let data = null;
  function show() {
    const fw = $("[data-fw]", root).value; const st = $("[data-st]", root).value;
    const rows = data.controls.filter((c) => (!fw || c.framework === fw) && (!st || c.status === st));
    $("[data-list]", root).innerHTML = `<div class="table-wrap"><table class="table"><thead><tr><th>Control</th><th>Requirement</th><th>Status</th><th>Evidence</th></tr></thead><tbody>
      ${rows.map((c) => `<tr><td class="nowrap"><code>${esc(c.id)}</code><div class="small muted">${esc(c.framework)}</div></td><td class="small">${esc(c.requirement)}${c.note ? `<div class="muted">${esc(c.note)}</div>` : ""}</td>
      <td><span class="chip ${ST[c.status] ?? ""}">${esc(c.status)}</span>${c.deficiencies?.length ? `<ul class="small">${c.deficiencies.map((d) => `<li>${esc(d)}</li>`).join("")}</ul>` : ""}</td>
      <td class="small">${esc(c.methodology)}<details><summary>Details</summary>${pre(c.evidence)}</details></td></tr>`).join("")}</tbody></table></div>`;
  }
  (async () => {
    try { data = await get("/api/v1/audit/frameworks"); } catch (e) { $("[data-list]", root).innerHTML = errorNotice(e); return; }
    if (!data) { $("[data-list]", root).innerHTML = `<div class="empty">No audit has been completed yet, so every control is “Not assessed”.</div>`; return; }
    const fws = [...new Set(data.controls.map((c) => c.framework))];
    $("[data-fw]", root).insertAdjacentHTML("beforeend", fws.map((f) => `<option>${esc(f)}</option>`).join(""));
    $("[data-summary]", root).innerHTML = `From audit ${auditLink(data.audit_id)}: ${esc(data.controls.length)} controls. ${esc(data.summary?.disclaimer || "")}`;
    root.querySelectorAll("select").forEach((s) => s.addEventListener("change", show));
    show();
  })();
}
