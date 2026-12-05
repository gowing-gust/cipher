import { del, get } from "../api.js";
import { entryHtml, opCategory } from "../activity-format.js";
import { $, esc, icon, tip, errorNotice, toast, confirmDialog } from "../ui.js";

export const title = "Activity history";

export function render(root) {
  root.innerHTML = `
  <div class="page-intro"><p>A local record of what CIPHER did and when. It never contains your text, file names, passwords or keys,
    and it stays on this computer. Switch it off or change how many entries are kept in <a href="#/app-settings">Application settings</a>.</p></div>
  <section class="card" aria-labelledby="a-h">
    <div class="card-head"><h2 id="a-h">${icon("clock")}Operations ${tip("Failed operations are kept too, so you can see, for example, repeated wrong-password attempts on the key store.")}</h2>
      <div class="btn-row">
        <label class="sr-only" for="a-filter">Show</label>
        <select class="select select-sm" id="a-filter" data-filter>
          <option value="all">All operations</option><option value="text">Text</option><option value="file">Files</option>
          <option value="keys">Keys and key store</option><option value="failed">Failures only</option></select>
        <button class="btn btn-ghost btn-sm" type="button" data-refresh>${icon("refresh")}Refresh</button>
        <button class="btn btn-danger btn-sm" type="button" data-clear>${icon("trash")}Clear history</button>
      </div></div>
    <div data-summary class="hint"></div>
    <div data-list><div class="empty">Loading…</div></div>
  </section>`;
  const list = $("[data-list]", root);
  const filter = $("[data-filter]", root);
  let entries = [];
  let enabled = true;

  function show() {
    const f = filter.value;
    const shown = entries.filter((e) => f === "all" || (f === "failed" ? e.status !== "ok" : opCategory(e.op) === f));
    const failed = entries.filter((e) => e.status !== "ok").length;
    $("[data-summary]", root).textContent = entries.length ?
      `${entries.length} entries, ${failed} not successful.${enabled ? "" : " The log is switched off: no new entries are recorded."}` : "";
    if (!entries.length) {
      list.innerHTML = `<div class="empty">${enabled ? "No activity yet." : "The activity log is switched off, and there is no history."}</div>`;
      return;
    }
    list.innerHTML = shown.length ? `<ul class="list">${shown.map((e) => entryHtml(e, { full: true })).join("")}</ul>` :
      `<div class="empty">No entries match “${esc(filter.selectedOptions[0].textContent)}”.</div>`;
  }
  async function load() {
    try { ({ entries, enabled } = await get("/api/v1/activity")); show(); } catch (e) { list.innerHTML = errorNotice(e); }
  }
  filter.addEventListener("change", show);
  $("[data-refresh]", root).addEventListener("click", load);
  $("[data-clear]", root).addEventListener("click", async () => {
    if (!(await confirmDialog({ title: "Clear the activity history?", message: "Every entry will be deleted. This does not affect any encrypted data.", confirm: "Clear history", danger: true }))) return;
    try { await del("/api/v1/activity"); toast("info", "Activity history cleared"); load(); } catch (e) { toast("danger", "Could not clear", e.message); }
  });
  load();
}
