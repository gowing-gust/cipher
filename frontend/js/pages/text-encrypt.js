import { post } from "../api.js";
import { createCredential } from "../components/credential.js";
import { state } from "../state.js";
import { $, esc, icon, tip, notice, errorNotice, busy, copyText, saveTextFile, fmtNum, toast, confirmDialog } from "../ui.js";

export const title = "Encrypt text";

export function render(root) {
  const max = state.status?.limits?.max_text_chars || 10485760;
  root.innerHTML = `
  <div class="page-intro"><p>Type or paste text, choose a password or key, and CIPHER turns it into an encrypted block of text
    (starting with <code>CIPHER1.</code>) that you can safely store or send. Only someone with the same password or key can read it.</p></div>
  <div class="grid grid-main">
    <div class="stack">
      <section class="card" aria-labelledby="te-h1">
        <div class="card-head"><h2 id="te-h1">${icon("text")}Your text</h2></div>
        <div class="field">
          <label class="label sr-only" for="te-input">Text to encrypt</label>
          <textarea class="textarea tall" id="te-input" placeholder="Type or paste the text you want to protect…" spellcheck="false"></textarea>
          <div class="counter hint"><span id="te-count" aria-live="polite">0 characters</span><span>Up to ${esc(fmtNum(max))} characters</span></div>
        </div>
      </section>
      <section class="card" aria-labelledby="te-h2">
        <div class="card-head"><h2 id="te-h2">${icon("lock")}Protect it</h2></div>
        <div data-cred></div>
        <hr>
        <div class="btn-row">
          <button class="btn btn-primary" type="button" id="te-go">${icon("lock")}Encrypt text</button>
          <button class="btn btn-ghost" type="button" id="te-clear">${icon("x")}Clear</button>
        </div>
      </section>
    </div>
    <div class="stack">
      <section class="card" aria-labelledby="te-h3">
        <div class="card-head"><h2 id="te-h3">${icon("shield")}Encrypted result ${tip("This text is safe to share or store: without the password or key it reveals nothing except its approximate length.")}</h2></div>
        <div id="te-status" aria-live="polite"><div class="empty">The encrypted text will appear here.</div></div>
        <div class="output" id="te-outwrap" hidden>
          <label class="label sr-only" for="te-output">Encrypted text</label>
          <textarea class="textarea mono" id="te-output" readonly></textarea>
          <div class="output-actions">
            <button class="btn btn-sm" type="button" id="te-copy">${icon("copy")}Copy</button>
            <button class="btn btn-sm btn-ghost" type="button" id="te-save">${icon("download")}Save as .txt</button>
          </div>
        </div>
      </section>
    </div>
  </div>`;

  const input = $("#te-input", root);
  const count = $("#te-count", root);
  const out = $("#te-output", root);
  const outWrap = $("#te-outwrap", root);
  const status = $("#te-status", root);
  const cred = createCredential($("[data-cred]", root), { purpose: "encrypt" });

  const updateCount = () => {
    const n = [...input.value].length;
    count.textContent = `${fmtNum(n)} character${n === 1 ? "" : "s"}`;
    input.setAttribute("aria-invalid", String(n > max));
  };
  input.addEventListener("input", () => { updateCount(); if (!outWrap.hidden) { outWrap.hidden = true; status.innerHTML = `<div class="empty">The text changed. Encrypt again to update the result.</div>`; } });

  const go = $("#te-go", root);
  go.addEventListener("click", async () => {
    if (!input.value) { toast("warn", "Nothing to encrypt", "Type or paste some text first."); input.focus(); return; }
    if ([...input.value].length > max) { toast("warn", "Too much text", "Use file encryption for very large content."); return; }
    let credential;
    try { credential = cred.value(); } catch (e) { toast("warn", "Check the form", e.message); cred.focus(); return; }
    await busy(go, "Encrypting…", async () => {
      try {
        const r = await post("/api/v1/encrypt", { text: input.value, credential });
        out.value = r.token;
        outWrap.hidden = false;
        status.innerHTML = notice("ok", "Text encrypted", `${esc(fmtNum(r.length))} characters · format v${esc(r.format_version)} · ${esc(r.duration_ms)} ms${r.key_id ? ` · key <span class="key-id">${esc(r.key_id)}</span>` : ""}.
          <br>Keep your ${credential.mode === "password" ? "password" : "key"} safe: it is the only way to decrypt this.`);
        toast("ok", "Text encrypted");
      } catch (e) {
        outWrap.hidden = true; out.value = "";
        status.innerHTML = errorNotice(e);
      }
    });
  });
  $("#te-copy", root).addEventListener("click", () => copyText(out.value, "Encrypted text"));
  $("#te-save", root).addEventListener("click", () => saveTextFile(out.value, "encrypted-text.txt"));
  $("#te-clear", root).addEventListener("click", async () => {
    if (input.value && !(await confirmDialog({ title: "Clear everything?", message: "This clears the text, the password fields and the result.", confirm: "Clear" }))) return;
    input.value = ""; out.value = ""; outWrap.hidden = true;
    cred.clearSecrets();
    status.innerHTML = `<div class="empty">The encrypted text will appear here.</div>`;
    updateCount();
    input.focus();
  });
  updateCount();
  return () => { input.value = ""; out.value = ""; cred.clearSecrets(); };
}
