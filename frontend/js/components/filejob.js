// Shared workflow for the file encryption, decryption and re-encryption pages:
// choose a file -> stream it to the backend (progress, cancellable) -> validate ->
// start a background job (progress, cancellable) -> show the verified result.
// The browser never reads file contents itself, and results are downloaded through
// a normal link so the browser streams them to disk (no in-memory copy).
import { del, get, post, uploadFile } from "../api.js";
import { setLeaveGuard } from "../router.js";
import { state } from "../state.js";
import { $, esc, icon, tip, fmtBytes, fmtDuration, notice, errorNotice, toast, triggerDownload } from "../ui.js";
import { createCredential } from "./credential.js";

const POLL_MS = 400;

export function createFileJob(root, { kind }) {
  const enc = kind === "encrypt";
  const re = kind === "reencrypt"; // decrypt with the current credential, encrypt with a new one, verify the new copy
  const s = state.settings || {};
  root.innerHTML = `
  <div class="grid grid-main">
    <div class="stack">
      <section class="card" aria-labelledby="fj-h1">
        <div class="card-head"><div><h2 id="fj-h1">${icon(enc ? "file-lock" : "file-open")}1. Choose a file</h2>
          <div class="card-sub">${enc ? "Any type of file, of any size your disk can hold. The original is never modified." :
            "A file encrypted by CIPHER (usually ending in .cipher)."}</div></div></div>
        <label class="dropzone" data-drop tabindex="0">
          <input type="file" data-input aria-label="Choose a file to ${enc ? "encrypt" : re ? "re-encrypt" : "decrypt"}">
          <span class="dz-icon">${icon("upload")}</span>
          <strong>Drag a file here, or click to browse</strong>
          <span class="hint">The file is copied into CIPHER's private temporary folder on this computer. Nothing is sent over the internet.</span>
        </label>
        <div data-file hidden></div>
      </section>

      <section class="card" aria-labelledby="fj-h2" data-step2>
        <div class="card-head"><div><h2 id="fj-h2">${icon("lock")}2. ${enc ? "Protect it" : re ? "Current password or key" : "Unlock it"}</h2>
          <div class="card-sub">${enc ? "Choose a password or a key. You will need exactly the same one to decrypt." :
            "Use the same password or key that was used to encrypt the file."}</div></div></div>
        <div data-cred></div>
        ${re ? `<hr><div class="card-head"><div><h2 id="fj-h2b">${icon("refresh")}3. New password or key</h2>
          <div class="card-sub">The new copy will only open with this. For key rotation, choose the replacement key.</div></div></div>
          <div data-cred-new></div>` : ""}
        <hr>
        <fieldset class="field" data-dest-field>
          <legend class="label">Where should the result go? ${tip("Download: your browser saves it to its Downloads folder. Output folder: CIPHER writes it straight into its output folder on disk (see Application settings).")}</legend>
          <label class="check"><input type="radio" name="fj-dest" value="download"> <span><strong>Download through the browser</strong><br><span class="hint">You choose where to save it, as with any download.</span></span></label>
          <label class="check"><input type="radio" name="fj-dest" value="folder"> <span><strong>Save to the CIPHER output folder</strong><br><span class="hint break" data-outdir></span></span></label>
        </fieldset>
        ${enc ? `<label class="check"><input type="checkbox" data-hide> <span>Hide the file name ${tip("The original name is always stored encrypted inside the file and restored on decryption. This option also gives the encrypted file a random name, so the name is not visible on disk.")}<br><span class="hint">The encrypted file gets a random name; the real name is restored when decrypting.</span></span></label>` : ""}
        <div class="btn-row" data-actions>
          <button class="btn btn-primary" type="button" data-start disabled>${icon(enc ? "lock" : re ? "refresh" : "unlock")}${enc ? "Encrypt file" : re ? "Re-encrypt file" : "Decrypt file"}</button>
          ${enc || re ? "" : `<button class="btn btn-ghost" type="button" data-verify disabled>${icon("shield")}Verify only</button>`}
          <button class="btn btn-ghost" type="button" data-reset>${icon("x")}Start over</button>
        </div>
        <div class="hint" data-why></div>
      </section>
    </div>
    <div class="stack">
      <section class="card" aria-labelledby="fj-h3" aria-live="polite">
        <div class="card-head"><h2 id="fj-h3">${icon("clock")}Progress &amp; result</h2></div>
        <div data-status><div class="empty">Choose a file to begin.</div></div>
      </section>
      <section class="card flat" aria-labelledby="fj-h4">
        <div class="card-head"><h2 id="fj-h4">${icon("shield")}How your file is protected</h2></div>
        <ul class="small muted">
          ${re ? `<li>The file is first decrypted and fully verified in CIPHER's private temporary folder.</li>
          <li>It is then encrypted with the new password or key, and the new copy is verified with the new credential before it is offered.</li>
          <li>Your original encrypted file is not changed or deleted. Delete it yourself once the new copy is safely stored.</li>
          <li>If any step fails, nothing is kept: no partial or decrypted data remains.</li>` :
          enc ? `<li>Encrypted with AES-256-GCM in chunks; every chunk is authenticated.</li>
          <li>Your original file is left untouched. Delete it yourself only after checking the encrypted copy decrypts.</li>
          <li>The result is written to a temporary file and only appears when complete; an existing file is never overwritten.</li>` :
          `<li>Every chunk is verified before it counts. If anything was modified, decryption fails and no output is kept.</li>
          <li>The decrypted file is only made available after the whole file verified successfully.</li>
          <li>An existing file with the same name is never overwritten: a number is added instead.</li>`}
        </ul>
      </section>
    </div>
  </div>`;

  const input = $("[data-input]", root);
  const drop = $("[data-drop]", root);
  const fileBox = $("[data-file]", root);
  const statusBox = $("[data-status]", root);
  const startBtn = $("[data-start]", root);
  const verifyBtn = $("[data-verify]", root);
  const why = $("[data-why]", root);
  const outdir = $("[data-outdir]", root);
  outdir.textContent = s.effective_output_dir ? `Folder: ${s.effective_output_dir}` : "The output folder is not available. Check Application settings.";
  const destDefault = s.default_destination || "download";
  root.querySelectorAll('input[name="fj-dest"]').forEach((r) => { r.checked = r.value === destDefault; });
  const hideBox = $("[data-hide]", root);
  if (hideBox) hideBox.checked = !!s.hide_filenames;

  let upload = null;       // server upload record
  let uploading = null;    // { abort }
  let job = null;          // current job
  let pollTimer = null;
  let disposed = false;

  const cred = createCredential($("[data-cred]", root), { purpose: enc ? "encrypt" : "decrypt", onChange: () => updateButtons() });
  const credNew = re ? createCredential($("[data-cred-new]", root), { purpose: "encrypt", onChange: () => updateButtons() }) : null;

  setLeaveGuard(() => {
    if (!uploading && !(job && job.cancellable)) return true;
    return window.confirm("A file operation is still running. Leave this page? (It keeps running in the background; you can find it on the Home page.)");
  });

  function updateButtons() {
    const running = !!uploading || !!(job && job.cancellable);
    let reason = "";
    if (!upload) reason = "Choose a file first.";
    else if (!enc && !upload.is_cipher) reason = "This file cannot be decrypted (see the details above).";
    else if (running) reason = "An operation is in progress.";
    startBtn.disabled = !!reason;
    if (verifyBtn) verifyBtn.disabled = !!reason;
    why.textContent = reason;
  }

  function showFile(file) {
    fileBox.hidden = false;
    fileBox.innerHTML = `<div class="file-info"><span class="fi-icon">${icon(enc ? "file-lock" : "file-open")}</span>
      <div class="fi-body"><div class="fi-name">${esc(file.name)}</div><div class="hint">${esc(fmtBytes(file.size))}${file.type ? ` · ${esc(file.type)}` : ""}</div>
      <div data-format></div></div>
      <button class="icon-btn" type="button" data-remove aria-label="Remove file">${icon("x")}</button></div>`;
    $("[data-remove]", fileBox).addEventListener("click", reset);
  }

  function progressHtml(label, pct, meta, cancellable) {
    const ind = pct == null;
    return `<div class="progress ${ind ? "indeterminate" : ""}" role="progressbar" aria-label="${esc(label)}" aria-valuemin="0" aria-valuemax="100" ${ind ? "" : `aria-valuenow="${Math.round(pct)}"`}>
      <div class="progress-meta"><span><strong>${esc(label)}</strong></span><span>${ind ? "" : `${pct.toFixed(1)}%`}</span></div>
      <div class="progress-track"><div class="progress-fill" data-fill></div></div>
      <div class="progress-meta"><span>${esc(meta || "")}</span></div></div>
      ${cancellable ? `<div class="btn-row"><button class="btn btn-ghost btn-sm" type="button" data-cancel>${icon("x")}Cancel</button></div>` : ""}`;
  }
  function setProgress(label, pct, meta, onCancel) {
    statusBox.innerHTML = progressHtml(label, pct, meta, !!onCancel);
    const fill = $("[data-fill]", statusBox);
    if (fill && pct != null) fill.style.width = `${Math.max(1, pct)}%`;
    if (onCancel) $("[data-cancel]", statusBox).addEventListener("click", onCancel);
  }

  async function chooseFile(file) {
    if (!file) return;
    if (uploading || (job && job.cancellable)) { toast("warn", "Please wait", "An operation is still in progress."); return; }
    await discardUpload();
    job = null;
    showFile(file);
    const t0 = performance.now();
    const up = uploadFile(file, (done, total) => {
      const secs = (performance.now() - t0) / 1000;
      setProgress("Copying the file into CIPHER", (100 * done) / total, `${fmtBytes(done)} of ${fmtBytes(total)}${secs > 1 ? ` · ${fmtBytes(done / secs)}/s` : ""}`,
        () => up.abort());
    });
    uploading = up;
    setProgress("Copying the file into CIPHER", 0, fmtBytes(file.size), () => up.abort());
    updateButtons();
    try {
      upload = await up.promise;
      statusBox.innerHTML = notice("info", "File ready", `${esc(upload.name)} · ${esc(fmtBytes(upload.bytes))}. ${enc ? "Choose a password or key, then select Encrypt file." : re ? "Enter the current and the new password or key, then select Re-encrypt file." : "Enter the password or key, then select Decrypt file."}`);
      showFormat();
    } catch (e) {
      upload = null;
      statusBox.innerHTML = errorNotice(e);
      fileBox.hidden = true;
    } finally {
      uploading = null;
      input.value = "";
      updateButtons();
    }
  }

  function showFormat() {
    const box = $("[data-format]", fileBox);
    if (!box || !upload) return;
    const c = upload.cipher;
    if (enc) {
      box.innerHTML = upload.is_cipher ? `<div class="hint">${icon("info")} This file already looks encrypted by CIPHER. Encrypting it again is allowed but usually not needed.</div>` : "";
      return;
    }
    if (!upload.is_cipher) {
      box.innerHTML = notice("danger", "Not a CIPHER encrypted file", esc(upload.format_error || "The format was not recognised."));
      cred.expect(null);
      return;
    }
    const prot = c.protection === "password" ? "Password" : "Key";
    box.innerHTML = `<div class="btn-row xs"><span class="chip ok">${icon("check")}Valid CIPHER format v${esc(c.version)}</span>
      <span class="chip accent">${icon(c.protection === "password" ? "lock" : "key")}${prot}-protected</span>
      ${c.key_id ? `<span class="chip">Key ID <span class="mono">${esc(c.key_id)}</span></span>` : ""}
      ${c.has_encrypted_metadata ? `<span class="chip">${icon("shield")}Name stored encrypted</span>` : ""}</div>
      <div class="hint">The header is valid. Its contents are verified only during decryption.</div>`;
    cred.expect(c);
  }

  async function start(which) {
    let credential, newCredential;
    try { credential = cred.value(); } catch (e) { toast("warn", "Check the form", e.message); cred.focus(); return; }
    if (re) {
      try { newCredential = credNew.value(); } catch (e) { toast("warn", "Check the new password or key", e.message); credNew.focus(); return; }
    }
    const destination = root.querySelector('input[name="fj-dest"]:checked')?.value || "download";
    const body = { upload_id: upload.upload_id, credential };
    if (which !== "verify") body.destination = destination;
    if (which === "encrypt") body.hide_filename = !!hideBox?.checked;
    if (which === "reencrypt") body.new_credential = newCredential;
    try {
      job = await post(`/api/v1/${which}/file`, body);
    } catch (e) {
      statusBox.innerHTML = errorNotice(e);
      if (e.code === "upload_not_found") reset();
      return;
    }
    updateButtons();
    renderJob();
    poll();
  }

  function poll() {
    clearTimeout(pollTimer);
    if (disposed || !job || !job.cancellable) return;
    pollTimer = setTimeout(async () => {
      try { job = await get(`/api/v1/jobs/${job.job_id}`); } catch (e) {
        statusBox.innerHTML = errorNotice(e); job = null; updateButtons(); return;
      }
      renderJob();
      if (!job.cancellable) finished();
      else poll();
    }, POLL_MS);
  }

  const VERB = { encrypt: "Encrypting", decrypt: "Decrypting and verifying", verify: "Verifying",
    reencrypt: "Re-encrypting (decrypt, encrypt, verify)" };
  function renderJob() {
    if (!job) return;
    if (job.cancellable) {
      const label = job.state === "queued" ? "Waiting to start" : job.state === "cancelling" ? "Cancelling…" : VERB[job.kind];
      const meta = job.bytes_total ? `${fmtBytes(job.bytes_done)} of ${fmtBytes(job.bytes_total)} · ${fmtDuration(job.elapsed_seconds)}` : "Deriving the key from the password…";
      setProgress(label, job.state === "queued" ? null : job.percent, meta, job.state === "cancelling" ? null : cancel);
      return;
    }
    if (job.state === "succeeded") statusBox.innerHTML = successHtml();
    else if (job.state === "cancelled") statusBox.innerHTML = notice("warn", "Cancelled", "The operation was stopped. No output file was kept.");
    else statusBox.innerHTML = errorNotice(job.error || { code: "internal_error", message: "The operation failed." }) +
      `<p class="hint">Nothing was written to disk${job.kind !== "encrypt" ? " and no partially decrypted data is available" : ""}.</p>`;
    wireResult();
  }

  function successHtml() {
    const r = job.result || {};
    const time = fmtDuration(job.elapsed_seconds);
    if (job.kind === "verify") {
      return notice("ok", "The file is intact", `${esc(r.message)}${r.original_name ? `<br>Original name: <strong>${esc(r.original_name)}</strong>` : ""}<br><span class="hint">Checked ${esc(fmtBytes(job.bytes_total))} in ${esc(time)}. Nothing was written to disk.</span>`);
    }
    const title = job.kind === "encrypt" ? "File encrypted" : job.kind === "reencrypt" ? "File re-encrypted and verified" : "File decrypted and verified";
    const lines = [`<strong>${esc(r.filename)}</strong> · ${esc(fmtBytes(r.bytes))} · ${esc(time)}`];
    if (job.kind === "reencrypt") lines.push(`The new copy was verified with the new ${r.new_key_id ? `key <span class="key-id">${esc(r.new_key_id)}</span>` : "password"}. Your original encrypted file was not changed.`);
    if (job.kind === "decrypt") lines.push("Every chunk was authenticated: the content is exactly what was encrypted.");
    if (r.filename_hidden) lines.push("The file name is hidden; the original name will be restored when decrypting.");
    if (r.saved) lines.push(`Saved in <span class="break">${esc(r.directory)}</span>`);
    let actions = "";
    if (!r.saved && job.download_url) {
      actions = `<div class="btn-row"><button class="btn btn-primary" type="button" data-download>${icon("download")}Download ${esc(r.filename)}</button>
        <button class="btn btn-ghost" type="button" data-discard>${icon("trash")}Discard temporary copy</button></div>
        <p class="hint">The result waits in CIPHER's private temporary folder until you discard it, or for ${esc(String(state.status?.limits?.result_ttl_minutes || 15))} minutes, then it is deleted automatically.</p>`;
    }
    if (job.kind === "encrypt" || job.kind === "reencrypt") actions += `<p class="hint">Keep your ${esc(job.mode.endsWith("password") ? "password" : "key")} safe: without it this file cannot be decrypted.</p>`;
    return notice("ok", title, lines.join("<br>")) + actions;
  }

  function wireResult() {
    const dl = $("[data-download]", statusBox);
    dl?.addEventListener("click", () => {
      triggerDownload(job.download_url, job.result.filename);
      toast("info", "Download started", "Your browser saves the file to its downloads location.");
    });
    $("[data-discard]", statusBox)?.addEventListener("click", async () => {
      try {
        await del(`/api/v1/jobs/${job.job_id}`);
        statusBox.innerHTML = notice("info", "Temporary copy deleted", "Downloaded copies are not affected.");
        job = null;
      } catch (e) { toast("danger", "Could not delete", e.message); }
    });
  }

  function finished() {
    updateButtons();
    if (job.state === "succeeded") {
      const what = { verify: "Verification passed", encrypt: "Encryption complete", reencrypt: "Re-encryption complete" }[job.kind] || "Decryption complete";
      toast("ok", what, job.result?.filename || "");
    } else if (job.state === "failed") toast("danger", "The operation failed", job.error?.message || "");
  }

  async function cancel() {
    if (!job) return;
    try { job = await post(`/api/v1/jobs/${job.job_id}/cancel`); renderJob(); } catch (e) { toast("danger", "Could not cancel", e.message); }
  }

  async function discardUpload() {
    if (upload) { const id = upload.upload_id; upload = null; try { await del(`/api/v1/uploads/${id}`); } catch { /* already gone */ } }
  }

  async function reset() {
    if (uploading) uploading.abort();
    if (job && job.cancellable) await cancel();
    clearTimeout(pollTimer);
    job = null;
    await discardUpload();
    fileBox.hidden = true;
    fileBox.innerHTML = "";
    statusBox.innerHTML = `<div class="empty">Choose a file to begin.</div>`;
    cred.clearSecrets();
    credNew?.clearSecrets();
    cred.expect(null);
    updateButtons();
  }

  input.addEventListener("change", () => chooseFile(input.files[0]));
  drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } });
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("dragging"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("dragging"); }));
  drop.addEventListener("drop", (e) => {
    const files = e.dataTransfer?.files;
    if (files && files.length > 1) toast("info", "One file at a time", "Only the first file was selected.");
    if (files && files[0]) chooseFile(files[0]);
  });
  startBtn.addEventListener("click", () => start(kind));
  verifyBtn?.addEventListener("click", () => start("verify"));
  $("[data-reset]", root).addEventListener("click", reset);
  updateButtons();

  return () => {
    disposed = true;
    clearTimeout(pollTimer);
    if (uploading) uploading.abort();
    // An unfinished job keeps running in the background (visible on the Home page); an unused upload is discarded.
    if (!job) discardUpload();
  };
}
