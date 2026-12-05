import { get, post } from "../api.js";
import { $, esc, icon, tip, errorNotice, toast } from "../ui.js";
import { NOTICE, auditLink, download, resChip, sevChip, when, wireLinks } from "../audit/common.js";

export const title = "Security assurance";
const SEVS = ["critical", "high", "medium", "low", "informational"];
const AREA = { encryption: "Encryption", authentication: "Authentication & access", dependencies: "Dependencies", configuration: "Configuration",
  code: "Code, secrets & network", independent_tools: "Independent tools", regression: "Regression tests", verification: "Claims & coverage" };

export function render(root) {
  root.innerHTML = `<div class="stack">
  <div class="page-intro"><p>CIPHER checks its own code, configuration, cryptography and dependencies and records every result with its evidence
    in a tamper-evident, signed audit database. Every number on this page comes from a recorded check; click an audit ID to see the evidence.</p>
    <div class="notice warn">${icon("alert")}<div class="notice-body"><strong>Self-assessment only</strong>${esc(NOTICE)} Passing checks do not prove that no vulnerabilities exist.</div></div></div>
  <section class="card" aria-labelledby="r-h"><div class="card-head"><h2 id="r-h">${icon("shield")}Run an audit</h2></div>
    <div class="grid grid-3">
      <label class="check"><input type="checkbox" data-opt="run_test_suite"> Run the regression test suite ${tip("Needs a source checkout with pytest. Adds about 20 seconds.")}</label>
      <label class="check"><input type="checkbox" data-opt="online"> Query online vulnerability databases ${tip("Sends ONLY package names and versions to api.osv.dev and pypi.org over HTTPS. No source code, keys or data are sent. Off by default; without it the dependency vulnerability check does not run and the audit is incomplete.")}</label>
      <label class="check"><input type="checkbox" data-opt="external_tools" checked> Use independent tools if installed (bandit, ruff)</label>
    </div>
    <div class="btn-row"><button class="btn btn-primary" type="button" data-run>${icon("refresh")}Start audit</button>
      <button class="btn btn-ghost" type="button" data-json>Export latest (JSON)</button><button class="btn btn-ghost" type="button" data-pdf>Latest PDF report</button></div>
    <div data-progress class="hint"></div></section>
  <div class="stack" data-body><div class="empty">Loading…</div></div></div>`;
  root = root.firstElementChild; // listeners stay on this page's own element
  const body = $("[data-body]", root);
  let timer = null;
  wireLinks(root, load);

  async function load() {
    let o;
    try { o = await get("/api/v1/audit/overview"); } catch (e) { body.innerHTML = errorNotice(e); return; }
    showProgress(o.running);
    const L = o.latest;
    if (!L) { body.innerHTML = `<div class="card"><div class="empty">No audit has been run yet. Status: UNASSESSED (Level 0).</div></div>`; return; }
    const a = L.assurance;
    const crit = (o.findings.unresolved_by_severity.critical || 0) + (o.findings.unresolved_by_severity.high || 0);
    const areas = Object.entries(L.areas).map(([k, v]) => `<li><span class="dot ${v.failed ? "danger" : v.not_executed.length ? "warn" : "ok"}"></span><div class="sl-body">
      <strong>${esc(AREA[k] || k)}</strong><div class="sl-sub">${v.passed} passed, ${v.failed} failed, ${v.not_executed.length} not executed${v.not_executed.length ? ` (${esc(v.not_executed.join(", "))})` : ""}</div></div></li>`).join("");
    const crits = a.criteria.map((c) => `<li><span class="dot ${c.met ? "ok" : "danger"}"></span><div class="sl-body"><code>${esc(c.id)}</code> ${esc(c.requirement)}<div class="sl-sub">${c.met ? "met" : "NOT met"}</div></div></li>`).join("");
    const hist = o.history.slice(0, 12).map((h) => `<tr><td class="nowrap">${auditLink(h.audit_id)}</td><td>${when(h.at)}</td><td>${esc(h.trigger)}</td><td>${h.complete ? "complete" : "<strong>incomplete</strong>"}</td>
      <td>Level ${esc(h.level)}</td><td>${Object.entries(h.result_counts).map(([r, n]) => `${resChip(r)} ${n}`).join(" ")}</td><td>${esc(h.unresolved)}</td></tr>`).join("");
    const rem = o.remediation;
    body.innerHTML = `
    <div class="grid grid-3">
      <section class="card"><div class="card-head"><h2>${icon("shield")}Internal assurance level</h2></div>
        <p class="assur-level">Level ${esc(a.level)} · ${esc(a.name)}</p><p class="small muted">${esc(a.statement)}</p>
        <dl class="kv"><dt>Overall status</dt><dd>${esc(o.status)}</dd><dt>Latest audit</dt><dd>${auditLink(L.audit_id)} · ${when(L.at)}</dd>
          <dt>Audit complete</dt><dd>${L.complete ? "yes" : `<strong>no</strong> — missing: ${esc(L.required_not_executed.join(", ") || "partial run")}`}</dd>
          <dt>Next-level blockers</dt><dd>${esc(a.next_level_blockers.join(", ") || "none")}</dd>
          <dt>Unverified properties</dt><dd>${esc(a.unverified_properties.join(", ") || "none")}</dd></dl></section>
      <section class="card"><div class="card-head"><h2>${icon("alert")}Unresolved findings</h2><a class="btn btn-ghost btn-sm" href="#/audit-findings">All findings</a></div>
        <p class="assur-level">${esc(o.findings.unresolved)}</p><div class="btn-row">${SEVS.map((s) => `${sevChip(s)} ${o.findings.unresolved_by_severity[s] || 0}`).join(" ")}</div>
        <p class="small ${crit ? "" : "muted"}">${crit ? `${crit} critical/high finding(s) need attention.` : "No unresolved critical or high findings in the latest records."}</p>
        <dl class="kv"><dt>Remediation</dt><dd>${rem.resolved_by_verification} resolved by a verification test, ${rem.fix_applied_unverified} fixed but not yet verified, ${rem.fix_proposed} with a proposed fix, ${rem.triaged} triaged, ${rem.open} open</dd></dl></section>
      <section class="card"><div class="card-head"><h2>${icon("info")}Certification readiness</h2></div>
        <p class="small">Level 4 (external assessment) can never be awarded by CIPHER itself.</p>
        <dl class="kv"><dt>External assessments</dt><dd>${o.external_assessments.length ? esc(o.external_assessments.map((e) => `${e.assessor} (${e.date})`).join("; ")) + " — recorded, not verified by CIPHER" : "none recorded"}</dd>
          <dt>Framework controls</dt><dd>${esc(L.frameworks.total)} mapped, ${esc(L.frameworks.not_assessed_applicable)} applicable but not assessed. <a href="#/audit-frameworks">Details</a></dd>
          <dt>Last crypto audit</dt><dd>${o.last_crypto_audit ? `${auditLink(o.last_crypto_audit.audit_id)} · ${when(o.last_crypto_audit.at)}` : "never"}</dd></dl>
        <p class="hint">${esc(L.frameworks.disclaimer)}</p></section>
    </div>
    <div class="grid grid-2">
      <section class="card"><div class="card-head"><h2>Assessment by area</h2></div><ul class="status-list">${areas}</ul></section>
      <section class="card"><div class="card-head"><h2>Assurance criteria</h2></div><ul class="status-list">${crits}</ul></section>
    </div>
    <section class="card"><div class="card-head"><h2>${icon("clock")}Audit history</h2><a class="btn btn-ghost btn-sm" href="#/audit-runs">All audits</a></div>
      <div class="table-wrap"><table class="table"><thead><tr><th>Audit</th><th>Date</th><th>Trigger</th><th>Completeness</th><th>Level</th><th>Results</th><th>Unresolved</th></tr></thead><tbody>${hist}</tbody></table></div></section>`;
  }
  function showProgress(p) {
    const el = $("[data-progress]", root);
    clearTimeout(timer);
    if (p?.running) {
      el.textContent = `Audit running: ${p.done}${p.total ? ` of ${p.total}` : ""} checks done${p.current ? ` (now: ${p.current})` : ""}…`;
      $("[data-run]", root).disabled = true;
      timer = setTimeout(poll, 1000);
    } else {
      $("[data-run]", root).disabled = false;
      el.textContent = p?.error ? `The last audit stopped with an error: ${p.error}` : "";
    }
  }
  async function poll() {
    try { const p = await get("/api/v1/audit/progress"); if (p.running) showProgress(p); else { showProgress(p); load(); } } catch { timer = setTimeout(poll, 3000); }
  }
  $("[data-run]", root).addEventListener("click", async () => {
    const opts = {}; root.querySelectorAll("[data-opt]").forEach((c) => { opts[c.dataset.opt] = c.checked; });
    try { showProgress(await post("/api/v1/audit/run", opts)); toast("info", "Audit started"); } catch (e) { toast("danger", "Could not start the audit", e.message); }
  });
  $("[data-json]", root).addEventListener("click", () => download("/api/v1/audit/export.json"));
  $("[data-pdf]", root).addEventListener("click", () => download("/api/v1/audit/report.pdf"));
  load();
  return () => clearTimeout(timer);
}
