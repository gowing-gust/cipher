import { del, get, patch, post, postForBlob, request } from "../api.js";
import { passwordStrength } from "../components/credential.js";
import { refreshKeystore, state } from "../state.js";
import { $, esc, icon, tip, notice, errorNotice, busy, toast, modal, confirmDialog, passwordInput, wireReveal, saveBlob, ago } from "../ui.js";

export const title = "Key management";

export function render(root) {
  root.innerHTML = `
  <div class="page-intro"><p>A <strong>key</strong> is a random 256-bit secret. Unlike a password, it cannot be guessed — but it also cannot be remembered,
    so CIPHER keeps your keys in an encrypted <strong>key store</strong> protected by one password.</p></div>
  <div class="grid grid-main">
    <div class="stack">
      <section class="card" aria-labelledby="k-h1"><div class="card-head"><h2 id="k-h1">${icon("shield")}Key store</h2><span data-ks-chip></span></div>
        <div data-ks></div></section>
      <section class="card" aria-labelledby="k-h2" data-keys-card hidden>
        <div class="card-head"><div><h2 id="k-h2">${icon("key")}Your keys</h2><div class="card-sub">Keys are never shown. Only their identifiers are.</div></div>
          <div class="btn-row">
            <button class="btn btn-primary btn-sm" type="button" data-gen>${icon("plus")}Generate key</button>
            <button class="btn btn-ghost btn-sm" type="button" data-import>${icon("text")}Import key</button>
            <button class="btn btn-ghost btn-sm" type="button" data-backup-all>${icon("download")}Back up all keys</button>
            <button class="btn btn-ghost btn-sm" type="button" data-import-file>${icon("upload")}Restore backup</button>
          </div></div>
        <div data-keys></div>
      </section>
    </div>
    <div class="stack">
      <section class="card flat" aria-labelledby="k-h3"><div class="card-head"><h2 id="k-h3">${icon("info")}Password or key?</h2></div>
        <div class="compare">
          <div><h4>${icon("lock")}Needs a password</h4><ul class="small"><li>Encrypting/decrypting with the <em>Password</em> option</li><li>Creating, unlocking or changing the key store</li><li>Exporting a key backup (you choose a backup password)</li><li>Restoring a key backup</li></ul></div>
          <div><h4>${icon("key")}Needs a key</h4><ul class="small"><li><em>Stored key</em>: choose a key from this key store (it must be unlocked)</li><li><em>Raw key</em>: paste the 64-character key; it is used once and not stored</li></ul></div>
        </div>
        <p class="small muted">Data encrypted with a key can only be decrypted with that same key. The key ID shown on encrypted data tells you which one.</p>
      </section>
      <section class="card flat" aria-labelledby="k-h4"><div class="card-head"><h2 id="k-h4">${icon("download")}Backups and safe handling</h2></div>
        <ul class="small muted">
          <li><strong>Back up every key you use.</strong> If this computer fails or you forget the key store password, keys without a backup — and everything encrypted with them — are lost permanently.</li>
          <li>A backup (<code>.cipherkey</code>) is the key encrypted with a backup password you choose. Store it somewhere other than this computer, such as a USB drive kept safe.</li>
          <li>Never send a raw key and the data it protects through the same channel (for example, in the same email).</li>
          <li><strong>Rotate</strong> a key to replace it with a new one. The old key is kept as <em>retired</em>: it still decrypts existing files but is never used for new encryption. Then use <a href="#/reencrypt">Re-encrypt a file</a> to move files to the new key, and back up again.</li>
          <li>Lock the key store when you step away. It also locks itself after the auto-lock time set in Security settings.</li>
          <li>Nobody — including the makers of CIPHER — can recover a lost password or key.</li>
        </ul></section>
    </div>
  </div>`;
  const ksBox = $("[data-ks]", root);
  const ksChip = $("[data-ks-chip]", root);
  const keysCard = $("[data-keys-card]", root);
  const keysBox = $("[data-keys]", root);
  let timer = null;

  async function load() {
    let ks;
    try { ks = await refreshKeystore(); } catch (e) { ksBox.innerHTML = errorNotice(e); return; }
    ksChip.innerHTML = !ks.exists ? `<span class="chip">Not created</span>` : ks.unlocked ?
      `<span class="chip ok">${icon("unlock")}Unlocked</span>` : `<span class="chip warn">${icon("lock")}Locked</span>`;
    keysCard.hidden = !ks.unlocked;
    if (!ks.exists) renderCreate();
    else if (!ks.unlocked) renderUnlock();
    else { renderUnlocked(ks); await loadKeys(); }
  }

  function renderCreate() {
    ksBox.innerHTML = `<p class="small">Create a key store to generate and keep keys. Choose a strong password you will remember.</p>
      ${notice("warn", "If you forget this password, every key inside is lost", "and so is any data encrypted only with those keys. Export key backups after you create keys.")}
      <form data-form class="stack-sm" autocomplete="off" novalidate>
        <div class="field"><label class="label" for="ks-pw">Key store password</label>${passwordInput("ks-pw", { placeholder: "At least 8 characters" })}
          <div class="strength" data-strength data-level="0"><div class="strength-bar" aria-hidden="true"><span></span><span></span><span></span><span></span></div><div class="strength-text"></div></div></div>
        <div class="field"><label class="label" for="ks-pw2">Repeat password</label>${passwordInput("ks-pw2", { label: "repeated password" })}</div>
        <div class="btn-row"><button class="btn btn-primary" type="submit">${icon("shield")}Create key store</button></div>
      </form>`;
    wireReveal(ksBox);
    const pw = $("#ks-pw", ksBox); const pw2 = $("#ks-pw2", ksBox); const meter = $("[data-strength]", ksBox);
    const upd = () => { const s = passwordStrength(pw.value); meter.dataset.level = String(s.level); $(".strength-text", meter).textContent = s.text; };
    pw.addEventListener("input", upd); upd();
    $("[data-form]", ksBox).addEventListener("submit", async (e) => {
      e.preventDefault();
      if (pw.value !== pw2.value) { toast("warn", "The passwords do not match"); pw2.focus(); return; }
      await busy(e.submitter || $("button[type=submit]", ksBox), "Creating…", async () => {
        try { await post("/api/v1/keystore/create", { password: pw.value }); toast("ok", "Key store created", "It is unlocked. Generate your first key."); await load(); }
        catch (err) { toast("danger", "Could not create the key store", err.message); }
      });
    });
  }

  function renderUnlock() {
    ksBox.innerHTML = `<form data-form class="stack-sm" novalidate>
      <div class="field"><label class="label" for="ks-un">Key store password</label>${passwordInput("ks-un", { autocomplete: "current-password", placeholder: "Enter your key store password" })}</div>
      <div data-err></div>
      <div class="btn-row"><button class="btn btn-primary" type="submit">${icon("unlock")}Unlock</button></div></form>`;
    wireReveal(ksBox);
    const pw = $("#ks-un", ksBox);
    pw.focus();
    $("[data-form]", ksBox).addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!pw.value) { pw.focus(); return; }
      await busy($("button[type=submit]", ksBox), "Unlocking…", async () => {
        try { await post("/api/v1/keystore/unlock", { password: pw.value }); pw.value = ""; toast("ok", "Key store unlocked"); await load(); }
        catch (err) {
          pw.value = "";
          $("[data-err]", ksBox).innerHTML = err.code === "authentication_failed" ?
            notice("danger", "Wrong password", "The key store could not be unlocked. Passwords are case-sensitive.") : errorNotice(err);
        }
      });
    });
  }

  function renderUnlocked(ks) {
    const mins = Math.ceil((ks.autolock_remaining_seconds || 0) / 60);
    ksBox.innerHTML = `<dl class="kv"><dt>Keys</dt><dd>${esc(ks.key_count)}</dd>
      <dt>Auto-lock ${tip("After this much inactivity the keys are removed from memory and you need the password again. Change it in Security settings.")}</dt><dd>in about ${esc(mins)} min (after ${esc(ks.autolock_minutes)} min of inactivity)</dd></dl>
      <div class="btn-row"><button class="btn btn-ghost btn-sm" type="button" data-lock>${icon("lock")}Lock now</button>
      <button class="btn btn-ghost btn-sm" type="button" data-chpw>${icon("edit")}Change password</button></div>`;
    $("[data-lock]", ksBox).addEventListener("click", async () => { await post("/api/v1/keystore/lock"); toast("info", "Key store locked"); load(); });
    $("[data-chpw]", ksBox).addEventListener("click", changePassword);
  }

  async function loadKeys() {
    try {
      const { keys } = await get("/api/v1/keys");
      if (!keys.length) { keysBox.innerHTML = `<div class="empty">No keys yet. Select <strong>Generate key</strong> to create one.</div>`; return; }
      const retired = (k) => k.status === "retired";
      keysBox.innerHTML = `<ul class="list">${keys.map((k) => `<li class="key-item${retired(k) ? " retired" : ""}" data-id="${esc(k.id)}">
        <span class="fi-icon">${icon("key")}</span>
        <div class="li-body"><div class="li-title">${esc(k.label)} <span class="key-id">${esc(k.id)}</span>
            ${retired(k) ? `<span class="chip warn">Retired · decrypt only</span>` : `<span class="chip ok">Active</span>`}</div>
          ${k.description ? `<div class="li-sub">${esc(k.description)}</div>` : ""}<div class="li-sub">Created ${esc(ago(k.created))}${
            k.rotated_from ? ` · replaces <span class="key-id">${esc(k.rotated_from)}</span>` : ""}${
            retired(k) ? ` · retired ${esc(ago(k.retired_at))}${k.replaced_by ? `, replaced by <span class="key-id">${esc(k.replaced_by)}</span>` : ""}` : ""}</div></div>
        <div class="li-actions">
          ${retired(k) ? "" : `<button class="btn btn-ghost btn-sm" type="button" data-act="rotate" aria-label="Rotate ${esc(k.label)}">${icon("refresh")}Rotate</button>`}
          <button class="btn btn-sm" type="button" data-act="export">${icon("download")}Back up</button>
          <button class="btn btn-ghost btn-sm" type="button" data-act="edit" aria-label="Edit ${esc(k.label)}">${icon("edit")}Edit</button>
          <button class="btn btn-danger btn-sm" type="button" data-act="delete" aria-label="Delete ${esc(k.label)}">${icon("trash")}</button>
        </div></li>`).join("")}</ul>`;
      keysBox.querySelectorAll("[data-act]").forEach((b) => b.addEventListener("click", () => {
        const k = keys.find((x) => x.id === b.closest("[data-id]").dataset.id);
        ({ export: exportKey, edit: editKey, delete: deleteKey, rotate: rotateKey })[b.dataset.act](k);
      }));
    } catch (e) { keysBox.innerHTML = errorNotice(e); if (e.code === "keystore_locked") load(); }
  }

  function keyForm(k = {}) {
    return `<div class="field"><label class="label" for="kf-label">Name</label><input class="input" id="kf-label" maxlength="200" value="${esc(k.label || "")}" placeholder="For example: Tax documents"></div>
      <div class="field"><label class="label" for="kf-desc">Description <span class="opt">(optional)</span></label><textarea class="textarea" id="kf-desc" maxlength="1000" placeholder="What is this key used for? Where is its backup?">${esc(k.description || "")}</textarea></div>`;
  }

  function generate() {
    const m = modal({ title: "Generate a new key", body: `<p class="small muted">CIPHER's engine creates a random 256-bit key from your operating system's secure random generator and stores it in the key store. The key itself is never displayed.</p>${keyForm()}`,
      footer: `<button class="btn btn-ghost" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" data-ok>${icon("plus")}Generate</button>` });
    $("[data-ok]", m.el).addEventListener("click", (e) => busy(e.currentTarget, "Generating…", async () => {
      try {
        const k = await post("/api/v1/keys/generate", { label: $("#kf-label", m.el).value || null, description: $("#kf-desc", m.el).value || null, store: true });
        m.close(); toast("ok", "Key generated", `${k.label} (${k.id}). Back it up now.`); load();
      } catch (err) { toast("danger", "Could not generate the key", err.message); }
    }));
  }

  function importRaw() {
    const m = modal({ title: "Import an existing key", body: `<div class="field"><label class="label" for="ki-key">Key ${tip("64 hexadecimal characters or 43 base64url characters, for example a one-time key generated earlier.")}</label>${passwordInput("ki-key", { autocomplete: "off", label: "key" })}</div>${keyForm()}`,
      footer: `<button class="btn btn-ghost" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" data-ok>Import</button>` });
    wireReveal(m.el);
    $("#ki-key", m.el).classList.add("mono");
    $("[data-ok]", m.el).addEventListener("click", (e) => busy(e.currentTarget, "Importing…", async () => {
      try {
        const k = await post("/api/v1/keys/import", { key: $("#ki-key", m.el).value.trim(), label: $("#kf-label", m.el).value || null, description: $("#kf-desc", m.el).value || null });
        m.close(); toast("ok", "Key imported", `${k.label} (${k.id})`); load();
      } catch (err) { toast("danger", "Could not import the key", err.message); }
    }));
  }

  function importFile() {
    const m = modal({ title: "Restore a key backup", body: `<p class="small muted">Works with a single-key backup and with a full key store backup. Keys already in your key store are kept unchanged; only missing keys are added.</p>
      <div class="field"><label class="label" for="kb-file">Backup file (.cipherkey)</label><input class="input" type="file" id="kb-file" accept=".cipherkey"></div>
      <div class="field"><label class="label" for="kb-pw">Backup password</label>${passwordInput("kb-pw", { autocomplete: "current-password", label: "backup password" })}<div class="hint">The password chosen when the backup was made (not necessarily your key store password).</div></div>`,
      footer: `<button class="btn btn-ghost" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" data-ok>Restore</button>` });
    wireReveal(m.el);
    $("[data-ok]", m.el).addEventListener("click", (e) => busy(e.currentTarget, "Restoring…", async () => {
      const f = $("#kb-file", m.el).files[0];
      if (!f) { toast("warn", "Choose the backup file"); return; }
      const fd = new FormData();
      fd.append("file", f); fd.append("password", $("#kb-pw", m.el).value);
      try {
        const r = await request("POST", "/api/v1/keystore/restore", fd); m.close();
        toast("ok", `Restored ${r.restored.length} key(s)`, r.skipped.length ? `${r.skipped.length} already present and left unchanged.` : ""); load();
      } catch (err) { toast("danger", err.code === "authentication_failed" ? "Wrong backup password or damaged file" : "Could not restore the backup", err.message); }
    }));
  }

  function backupAll() {
    const m = modal({ title: "Back up all keys", body: `<p class="small muted">Creates one file containing every key in the key store (including retired keys and rotation history), encrypted with a backup password you choose. It does not contain your key store password.</p>
      <div class="field"><label class="label" for="ba-pw">Backup password</label>${passwordInput("ba-pw", { placeholder: "At least 8 characters" })}</div>
      <div class="field"><label class="label" for="ba-pw2">Repeat backup password</label>${passwordInput("ba-pw2", { label: "repeated password" })}</div>`,
      footer: `<button class="btn btn-ghost" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" data-ok>${icon("download")}Download backup</button>` });
    wireReveal(m.el);
    $("[data-ok]", m.el).addEventListener("click", (e) => busy(e.currentTarget, "Encrypting backup…", async () => {
      const a = $("#ba-pw", m.el).value;
      if (a !== $("#ba-pw2", m.el).value) { toast("warn", "The passwords do not match"); return; }
      try { const { blob, filename } = await postForBlob("/api/v1/keystore/backup", { password: a }); saveBlob(blob, filename); m.close();
        toast("ok", "Full backup created", `${filename}: store it away from this computer.`); }
      catch (err) { toast("danger", "Could not create the backup", err.message); }
    }));
  }

  async function rotateKey(k) {
    const okr = await confirmDialog({ title: `Rotate “${k.label}”?`, confirm: "Rotate key",
      message: `CIPHER creates a new key and retires <span class="key-id">${esc(k.id)}</span>. The retired key stays in the key store and still decrypts existing files, but cannot encrypt anything new. Afterwards, re-encrypt important files with the new key and make a new backup.` });
    if (!okr) return;
    try {
      const r = await post(`/api/v1/keys/${k.id}/rotate`, {});
      toast("ok", "Key rotated", `New key ${r.new.id}. Back it up now.`); load();
    } catch (err) { toast("danger", "Could not rotate the key", err.message); }
  }

  function exportKey(k) {
    const m = modal({ title: `Back up “${k.label}”`, body: `<p class="small muted">The backup file contains this key encrypted with a backup password. Anyone with the file <em>and</em> that password can use the key.</p>
      <div class="field"><label class="label" for="ke-pw">Backup password</label>${passwordInput("ke-pw", { placeholder: "At least 8 characters" })}</div>
      <div class="field"><label class="label" for="ke-pw2">Repeat backup password</label>${passwordInput("ke-pw2", { label: "repeated password" })}</div>`,
      footer: `<button class="btn btn-ghost" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" data-ok>${icon("download")}Download backup</button>` });
    wireReveal(m.el);
    $("[data-ok]", m.el).addEventListener("click", (e) => busy(e.currentTarget, "Encrypting backup…", async () => {
      const a = $("#ke-pw", m.el).value; const b = $("#ke-pw2", m.el).value;
      if (a !== b) { toast("warn", "The passwords do not match"); return; }
      try { const { blob, filename } = await postForBlob(`/api/v1/keys/${k.id}/export`, { password: a }); saveBlob(blob, filename); m.close();
        toast("ok", "Backup created", `${filename} — store it away from this computer.`); }
      catch (err) { toast("danger", "Could not create the backup", err.message); }
    }));
  }

  function editKey(k) {
    const m = modal({ title: "Edit key details", body: keyForm(k) + `<p class="hint">Key ID <span class="key-id">${esc(k.id)}</span> — the key itself cannot be changed.</p>`,
      footer: `<button class="btn btn-ghost" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" data-ok>Save</button>` });
    $("[data-ok]", m.el).addEventListener("click", (e) => busy(e.currentTarget, "Saving…", async () => {
      try { await patch(`/api/v1/keys/${k.id}`, { label: $("#kf-label", m.el).value, description: $("#kf-desc", m.el).value }); m.close(); toast("ok", "Saved"); load(); }
      catch (err) { toast("danger", "Could not save", err.message); }
    }));
  }

  async function deleteKey(k) {
    const okd = await confirmDialog({ title: `Delete “${k.label}”?`, danger: true, confirm: "Delete key permanently",
      message: `Anything encrypted with key <span class="key-id">${esc(k.id)}</span> can no longer be decrypted unless you have a backup of this key. This cannot be undone.` });
    if (!okd) return;
    try { await del(`/api/v1/keys/${k.id}`); toast("info", "Key deleted"); load(); } catch (err) { toast("danger", "Could not delete", err.message); }
  }

  function changePassword() {
    const m = modal({ title: "Change key store password", body: `<div class="field"><label class="label" for="cp-cur">Current password</label>${passwordInput("cp-cur", { autocomplete: "current-password", label: "current password" })}</div>
      <div class="field"><label class="label" for="cp-new">New password</label>${passwordInput("cp-new", { label: "new password" })}</div>
      <div class="field"><label class="label" for="cp-new2">Repeat new password</label>${passwordInput("cp-new2", { label: "repeated password" })}</div>`,
      footer: `<button class="btn btn-ghost" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" data-ok>Change password</button>` });
    wireReveal(m.el);
    $("[data-ok]", m.el).addEventListener("click", (e) => busy(e.currentTarget, "Re-encrypting key store…", async () => {
      if ($("#cp-new", m.el).value !== $("#cp-new2", m.el).value) { toast("warn", "The new passwords do not match"); return; }
      try { await post("/api/v1/keystore/password", { current_password: $("#cp-cur", m.el).value, new_password: $("#cp-new", m.el).value }); m.close(); toast("ok", "Password changed"); load(); }
      catch (err) { toast("danger", err.code === "authentication_failed" ? "The current password is wrong" : "Could not change the password", err.message); }
    }));
  }

  $("[data-gen]", root).addEventListener("click", generate);
  $("[data-import]", root).addEventListener("click", importRaw);
  $("[data-import-file]", root).addEventListener("click", importFile);
  $("[data-backup-all]", root).addEventListener("click", backupAll);
  load();
  timer = setInterval(() => { if (state.keystore?.unlocked) refreshKeystore().then((ks) => { if (!ks.unlocked) load(); }).catch(() => {}); }, 30000);
  return () => clearInterval(timer);
}
