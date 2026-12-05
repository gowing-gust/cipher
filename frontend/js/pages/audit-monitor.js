import { get, post, put } from "../api.js";
import { $, esc, icon, errorNotice, toast } from "../ui.js";
import { sevChip, when, wireLinks } from "../audit/common.js";

export const title = "Security monitoring";

export function render(root) {
  root.innerHTML = `<div class="stack">
  <div class="page-intro"><p>Optional continuous monitoring while CIPHER is running: scheduled audits, and checks for changes to security-critical files and settings since the last complete audit.
    It is <strong>off by default</strong>. Notifications are shown here; nothing is sent anywhere else.</p></div>
  <div class="grid grid-2">
    <section class="card"><div class="card-head"><h2>${icon("gear")}Monitoring settings</h2></div><div data-form><div class="empty">Loading…</div></div></section>
    <section class="card"><div class="card-head"><h2>${icon("shield")}Changes since the last complete audit</h2><button class="btn btn-ghost btn-sm" type="button" data-refresh>${icon("refresh")}Check</button></div><div data-drift></div></section>
  </div>
  <section class="card"><div class="card-head"><h2>${icon("alert")}Notifications</h2></div><div data-notes></div></section>
  <section class="card"><div class="card-head"><h2>${icon("info")}External assessments</h2></div>
    <p class="small">Record an assessment performed by an independent professional. CIPHER cannot verify it, it does not change the computed level, and it is shown as “recorded, not verified”.</p>
    <div class="grid grid-2"><div class="field"><label class="label" for="ea">Assessor</label><input class="input" id="ea" maxlength="200"></div>
      <div class="field"><label class="label" for="ed">Date</label><input class="input" id="ed" type="date"></div>
      <div class="field"><label class="label" for="es">Scope</label><input class="input" id="es" maxlength="2000"></div>
      <div class="field"><label class="label" for="eo">Outcome</label><input class="input" id="eo" maxlength="2000"></div>
      <div class="field"><label class="label" for="er">Report reference (optional)</label><input class="input" id="er" maxlength="400"></div></div>
    <div class="btn-row"><button class="btn btn-ghost" type="button" data-ext>Record assessment</button></div><div data-exts></div></section></div>`;
  root = root.firstElementChild; // listeners stay on this page's own element
  wireLinks(root);
  async function load() {
    let m, ext;
    try { [m, ext] = await Promise.all([get("/api/v1/audit/monitor"), get("/api/v1/audit/external-assessments")]); } catch (e) { $("[data-form]", root).innerHTML = errorNotice(e); return; }
    const c = m.config;
    $("[data-form]", root).innerHTML = `
      <div class="field"><label class="switch"><input type="checkbox" data-k="enabled" ${c.enabled ? "checked" : ""}><span class="track"></span><span><span class="label">Enable monitoring</span></span></label></div>
      <div class="grid grid-2"><div class="field"><label class="label" for="mi">Scheduled audit every (hours)</label><input class="input" id="mi" type="number" min="1" max="720" data-k="interval_hours" value="${esc(c.interval_hours)}"></div>
      <div class="field"><label class="label" for="md">Check for changes every (minutes)</label><input class="input" id="md" type="number" min="1" max="1440" data-k="drift_minutes" value="${esc(c.drift_minutes)}"></div></div>
      <label class="check"><input type="checkbox" data-k="online" ${c.online ? "checked" : ""}> Scheduled audits query online vulnerability databases (package names and versions only)</label>
      <label class="check"><input type="checkbox" data-k="run_test_suite" ${c.run_test_suite ? "checked" : ""}> Scheduled audits run the test suite</label>
      ${m.scheduler_error ? `<p class="small">Last scheduler error: ${esc(m.scheduler_error)}</p>` : ""}
      <div class="btn-row"><button class="btn btn-primary" type="button" data-save>Save</button></div>`;
    $("[data-save]", root).addEventListener("click", async () => {
      const patch = {};
      root.querySelectorAll("[data-form] [data-k]").forEach((i) => { patch[i.dataset.k] = i.type === "checkbox" ? i.checked : Number(i.value); });
      try { await put("/api/v1/audit/monitor", patch); toast("info", "Monitoring settings saved"); load(); } catch (e) { toast("danger", "Not saved", e.message); }
    });
    const d = m.drift;
    $("[data-drift]", root).innerHTML = !d?.baseline ? `<div class="empty">No complete audit to compare against yet.</div>` :
      `<p class="small">Compared with audit ${esc(d.baseline)} (${when(d.baseline_at)}).</p>
      ${d.changed.length ? `<ul class="small">${d.changed.map((x) => `<li><code>${esc(x.path)}</code> ${x.now ? (x.before ? "modified" : "added") : "removed"}</li>`).join("")}</ul>` : `<p class="small muted">No security-critical file changed.</p>`}
      <p class="small">${d.config_changed ? "<strong>Settings changed</strong> since that audit." : "Settings unchanged (or not comparable)."}</p>`;
    $("[data-notes]", root).innerHTML = m.notifications.length ? `<ul class="list">${m.notifications.map((n) => `<li><div class="li-body"><div class="li-title">${sevChip(n.severity)} ${esc(n.title)}</div>
      <div class="li-sub">${when(n.at)} · ${esc(n.source)} · ${esc(n.detail)}${n.acknowledged ? ` · acknowledged ${when(n.acknowledged_at)}` : ""}</div></div>
      ${n.acknowledged ? "" : `<button class="btn btn-ghost btn-sm" type="button" data-ack="${esc(n.seq)}">Acknowledge</button>`}</li>`).join("")}</ul>` : `<div class="empty">No notifications.</div>`;
    $("[data-exts]", root).innerHTML = ext.length ? `<ul class="small">${ext.map((e) => `<li>${esc(e.date)} — ${esc(e.assessor)}: ${esc(e.scope)} → ${esc(e.outcome)} (recorded ${when(e.recorded_at)}, not verified by CIPHER)</li>`).join("")}</ul>` : "";
  }
  root.addEventListener("click", async (ev) => {
    const b = ev.target.closest("[data-ack]");
    if (!b) return;
    try { await post(`/api/v1/audit/notifications/${encodeURIComponent(b.dataset.ack)}/ack`); load(); } catch (e) { toast("danger", "Not acknowledged", e.message); }
  });
  $("[data-refresh]", root).addEventListener("click", load);
  $("[data-ext]", root).addEventListener("click", async () => {
    const v = (id) => $(`#${id}`, root).value.trim();
    try { await post("/api/v1/audit/external-assessments", { assessor: v("ea"), date: v("ed"), scope: v("es"), outcome: v("eo"), reference: v("er") }); toast("info", "Assessment recorded"); load(); }
    catch (e) { toast("danger", "Not recorded", e.message); }
  });
  load();
}
