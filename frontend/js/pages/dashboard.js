import { del, get, post } from "../api.js";
import { refreshStatus, state } from "../state.js";
import { $, esc, icon, tip, ago, fmtBytes, fmtDuration, errorNotice, toast, confirmDialog, triggerDownload } from "../ui.js";
import { startOnboarding } from "../onboarding.js";

export const title = "Dashboard";

const OPS = {
  text_encrypt: "Encrypted text", text_decrypt: "Decrypted text", file_encrypt: "Encrypted a file", file_decrypt: "Decrypted a file",
  file_verify: "Verified a file", key_generate: "Generated a stored key", key_generate_onetime: "Generated a one-time key",
  key_import: "Imported a key", key_export: "Exported a key backup", key_delete: "Deleted a key",
  keystore_create: "Created the key store", keystore_unlock: "Unlocked the key store", keystore_password: "Changed the key store password",
};
const MODES = { password: "password", key: "stored key", raw: "raw key" };

export function render(root) {
  root.innerHTML = `
  <div class="stack">
    <section class="hero" aria-labelledby="d-h">
      <svg class="hero-logo" aria-hidden="true"><use href="#i-logo"/></svg>
      <div class="hero-body"><h2 id="d-h">Welcome to CIPHER</h2>
        <p>Encrypt text and files on this computer with a password or a key. Everything happens locally: nothing is uploaded to the internet,
          and there is no account. CIPHER cannot recover a forgotten password — keep yours safe.</p></div>
      <div class="btn-row"><button class="btn btn-primary" type="button" data-tour>${icon("spark")}Start the guided tour</button><a class="btn btn-ghost" href="#/help">${icon("help")}Help</a></div>
    </section>

    <section aria-labelledby="d-qa"><h2 id="d-qa" class="sr-only">Quick actions</h2>
      <div class="actions">
        <a class="action" href="#/text-encrypt"><span class="a-icon">${icon("lock")}</span><span class="a-title">Encrypt text</span><span class="a-sub">Turn a message into protected text you can copy anywhere.</span></a>
        <a class="action" href="#/text-decrypt"><span class="a-icon">${icon("unlock")}</span><span class="a-title">Decrypt text</span><span class="a-sub">Read a CIPHER1. message with its password or key.</span></a>
        <a class="action" href="#/file-encrypt"><span class="a-icon">${icon("file-lock")}</span><span class="a-title">Encrypt a file</span><span class="a-sub">Any file type; the original is never changed.</span></a>
        <a class="action" href="#/file-decrypt"><span class="a-icon">${icon("file-open")}</span><span class="a-title">Decrypt a file</span><span class="a-sub">Verify and restore a .cipher file.</span></a>
        <a class="action" href="#/keys"><span class="a-icon">${icon("key")}</span><span class="a-title">Key manager</span><span class="a-sub">Generate, back up and restore keys.</span></a>
      </div></section>

    <div class="grid grid-3">
      <section class="card" aria-labelledby="d-s"><div class="card-head"><h2 id="d-s">${icon("shield")}System status</h2><button class="icon-btn" type="button" data-refresh aria-label="Refresh status">${icon("refresh")}</button></div><div data-status></div></section>
      <section class="card" aria-labelledby="d-a"><div class="card-head"><h2 id="d-a">${icon("clock")}Recent activity ${tip("Only what was done and when — never your text, file names, passwords or keys. You can switch this off in Settings.")}</h2><button class="btn btn-ghost btn-sm" type="button" data-clear-act>Clear</button></div><div data-activity></div></section>
      <section class="card" aria-labelledby="d-i"><div class="card-head"><h2 id="d-i">${icon("info")}Security at a glance</h2></div>
        <ul class="small muted">
          <li><strong>AES-256-GCM</strong> authenticated encryption: changed or damaged data is detected and refused.</li>
          <li>Passwords are stretched with <strong>PBKDF2-HMAC-SHA256</strong> (<span data-iter>…</span> iterations) to slow down guessing.</li>
          <li>A fresh random salt and nonce for every encryption.</li>
          <li>CIPHER only listens on this computer (127.0.0.1)<span data-session></span>.</li>
          <li>Encryption cannot protect data while it is decrypted and open, or on a computer that is already compromised. <a href="#/help">Learn more</a>.</li>
        </ul></section>
    </div>

    <div class="grid grid-2">
      <section class="card" aria-labelledby="d-j"><div class="card-head"><h2 id="d-j">${icon("refresh")}File operations</h2></div><div data-jobs></div></section>
      <section class="card" aria-labelledby="d-o"><div class="card-head"><div><h2 id="d-o">${icon("folder")}Output folder</h2><div class="card-sub break" data-outdir></div></div><button class="icon-btn" type="button" data-refresh-out aria-label="Refresh output folder">${icon("refresh")}</button></div><div data-out></div></section>
    </div>
    <p class="xs muted" data-version></p>
  </div>`;

  const st = $("[data-status]", root);
  async function loadStatus() {
    try {
      const s = await refreshStatus();
      const ks = s.keystore;
      const row = (cls, t, sub) => `<li><span class="dot ${cls}"></span><div class="sl-body"><div>${t}</div>${sub ? `<div class="sl-sub">${sub}</div>` : ""}</div></li>`;
      st.innerHTML = `<ul class="status-list">
        ${row(s.self_test?.passed ? "ok" : "danger", s.self_test?.passed ? "Cryptographic self-test passed" : "<strong>Self-test FAILED — do not use CIPHER</strong>",
          "Known-answer tests of AES-GCM, PBKDF2 and HKDF run at every start.")}
        ${row("ok", "Engine running", `Uptime ${esc(fmtDuration(s.uptime_seconds))} · format v${esc(s.engine.format_version)} (reads v${esc(s.engine.readable_versions.join(", v"))})`)}
        ${row(ks.unlocked ? "ok" : ks.exists ? "warn" : "", ks.exists ? (ks.unlocked ? `Key store unlocked (${esc(ks.key_count)} keys)` : "Key store locked") : "No key store yet",
          ks.exists ? "" : "Optional — only needed for key-based encryption.")}
        ${row(s.active_jobs ? "warn" : "ok", s.active_jobs ? `${esc(s.active_jobs)} file operation(s) running` : "No file operations running")}
        ${row(s.output_dir ? "ok" : "danger", s.output_dir ? "Output folder available" : "Output folder unavailable", s.output_dir ? "" : "Choose another folder in Settings.")}
      </ul>`;
      $("[data-iter]", root).textContent = Number(s.engine.iterations).toLocaleString();
      $("[data-session]", root).textContent = s.session_protected ? ", and only this browser session can use it" : " (session protection is switched off)";
      $("[data-version]", root).textContent = `CIPHER ${s.version} · local API /api/v1 · ${s.local_only ? "local only" : ""}`;
    } catch (e) { st.innerHTML = errorNotice(e); }
  }

  const act = $("[data-activity]", root);
  async function loadActivity() {
    try {
      const { entries, enabled } = await get("/api/v1/activity");
      if (!enabled && !entries.length) { act.innerHTML = `<div class="empty">The activity log is switched off (Settings).</div>`; return; }
      if (!entries.length) { act.innerHTML = `<div class="empty">Nothing yet. Your recent operations will be listed here.</div>`; return; }
      act.innerHTML = `<ul class="list">${entries.slice(0, 8).map((e) => `<li><span class="dot ${e.status === "ok" ? "ok" : "danger"}"></span>
        <div class="li-body"><div class="li-title">${esc(OPS[e.op] || e.op)}${e.status === "ok" ? "" : ` — ${esc(e.status)}`}</div>
        <div class="li-sub">${esc(ago(e.time))}${e.mode ? ` · ${esc(MODES[e.mode] || e.mode)}` : ""}${e.bytes != null ? ` · ${esc(fmtBytes(e.bytes))}` : ""}${e.duration_ms != null ? ` · ${esc(e.duration_ms)} ms` : ""}</div></div></li>`).join("")}</ul>`;
    } catch (e) { act.innerHTML = errorNotice(e); }
  }

  const jobsBox = $("[data-jobs]", root);
  async function loadJobs() {
    try {
      const { jobs } = await get("/api/v1/jobs");
      if (!jobs.length) { jobsBox.innerHTML = `<div class="empty">No recent file operations.</div>`; return; }
      jobsBox.innerHTML = `<ul class="list">${jobs.slice(0, 8).map((j) => {
        const label = { encrypt: "Encrypt", decrypt: "Decrypt", verify: "Verify" }[j.kind];
        const stateTxt = j.cancellable ? `${j.state} · ${j.percent}%` : j.state;
        const cls = j.state === "succeeded" ? "ok" : j.cancellable ? "warn" : "danger";
        return `<li data-id="${esc(j.job_id)}"><span class="dot ${cls}"></span><div class="li-body"><div class="li-title">${esc(label)}${j.result?.filename ? `: ${esc(j.result.filename)}` : ""}</div>
          <div class="li-sub">${esc(stateTxt)}${j.error ? ` — ${esc(j.error.message)}` : ""}</div></div>
          ${j.cancellable ? `<button class="btn btn-ghost btn-sm" type="button" data-cancel>Cancel</button>` : ""}
          ${j.download_url ? `<button class="btn btn-sm" type="button" data-dl aria-label="Download">${icon("download")}</button>` : ""}
          ${!j.cancellable ? `<button class="icon-btn" type="button" data-forget aria-label="Remove from list and delete temporary result">${icon("x")}</button>` : ""}</li>`;
      }).join("")}</ul>`;
      jobsBox.querySelectorAll("li[data-id]").forEach((li) => {
        const j = jobs.find((x) => x.job_id === li.dataset.id);
        li.querySelector("[data-cancel]")?.addEventListener("click", async () => { await post(`/api/v1/jobs/${j.job_id}/cancel`).catch((e) => toast("danger", "Could not cancel", e.message)); loadJobs(); });
        li.querySelector("[data-dl]")?.addEventListener("click", () => triggerDownload(j.download_url, j.result.filename));
        li.querySelector("[data-forget]")?.addEventListener("click", async () => { await del(`/api/v1/jobs/${j.job_id}`).catch(() => {}); loadJobs(); });
      });
    } catch (e) { jobsBox.innerHTML = errorNotice(e); }
  }

  const outBox = $("[data-out]", root);
  async function loadOutput() {
    try {
      const o = await get("/api/v1/storage");
      $("[data-outdir]", root).textContent = o.directory;
      if (!o.files.length) { outBox.innerHTML = `<div class="empty">Files saved to the output folder appear here.</div>`; return; }
      outBox.innerHTML = `<ul class="list">${o.files.slice(0, 10).map((f) => `<li data-name="${esc(f.name)}"><span class="fi-icon">${icon(f.encrypted ? "file-lock" : "file-open")}</span>
        <div class="li-body"><div class="li-title break">${esc(f.name)}</div><div class="li-sub">${esc(fmtBytes(f.bytes))} · ${esc(ago(f.modified))}</div></div>
        <button class="btn btn-sm" type="button" data-dl aria-label="Download ${esc(f.name)}">${icon("download")}</button>
        <button class="icon-btn" type="button" data-rm aria-label="Delete ${esc(f.name)}">${icon("trash")}</button></li>`).join("")}</ul>
        <p class="hint">${esc(o.files.length)} file(s), ${esc(fmtBytes(o.total_bytes))} in total.</p>`;
      outBox.querySelectorAll("li[data-name]").forEach((li) => {
        const name = li.dataset.name;
        li.querySelector("[data-dl]").addEventListener("click", async () => {
          try { const { url } = await post(`/api/v1/storage/files/${encodeURIComponent(name)}/link`); triggerDownload(url, name); }
          catch (e) { toast("danger", "Could not download", e.message); }
        });
        li.querySelector("[data-rm]").addEventListener("click", async () => {
          if (!(await confirmDialog({ title: "Delete this file?", message: `<strong>${esc(name)}</strong> will be permanently deleted from the output folder.`, confirm: "Delete", danger: true }))) return;
          try { await del(`/api/v1/storage/files/${encodeURIComponent(name)}`); toast("info", "File deleted"); loadOutput(); }
          catch (e) { toast("danger", "Could not delete", e.message); }
        });
      });
    } catch (e) { outBox.innerHTML = errorNotice(e); }
  }

  $("[data-tour]", root).addEventListener("click", () => startOnboarding());
  $("[data-refresh]", root).addEventListener("click", loadStatus);
  $("[data-refresh-out]", root).addEventListener("click", loadOutput);
  $("[data-clear-act]", root).addEventListener("click", async () => {
    if (!(await confirmDialog({ title: "Clear the activity log?", message: "The list of recent operations will be deleted.", confirm: "Clear" }))) return;
    await del("/api/v1/activity").catch((e) => toast("danger", "Could not clear", e.message));
    loadActivity();
  });
  loadStatus(); loadActivity(); loadJobs(); loadOutput();
  const timer = setInterval(() => { if (state.status?.active_jobs) { loadJobs(); loadStatus(); } }, 2000);
  return () => clearInterval(timer);
}
