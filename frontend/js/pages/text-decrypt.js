import { post } from "../api.js";
import { createCredential } from "../components/credential.js";
import { $, esc, icon, tip, notice, errorNotice, busy, copyText, saveTextFile, fmtNum, toast } from "../ui.js";

export const title = "Decrypt text";

export function render(root) {
  root.innerHTML = `
  <div class="page-intro"><p>Paste encrypted text (it starts with <code>CIPHER1.</code>) and enter the password or key that was used.
    CIPHER verifies every byte before showing anything: if the data was changed or the password is wrong, nothing is shown.</p></div>
  <div class="grid grid-main">
    <div class="stack">
      <section class="card" aria-labelledby="td-h1">
        <div class="card-head"><h2 id="td-h1">${icon("text")}Encrypted text</h2></div>
        <div class="field">
          <label class="label sr-only" for="td-input">Encrypted text</label>
          <textarea class="textarea mono" id="td-input" placeholder="CIPHER1.…" spellcheck="false" autocomplete="off"></textarea>
          <div id="td-info" class="hint" aria-live="polite"></div>
        </div>
      </section>
      <section class="card" aria-labelledby="td-h2">
        <div class="card-head"><h2 id="td-h2">${icon("unlock")}Unlock it</h2></div>
        <div data-cred></div>
        <hr>
        <div class="btn-row">
          <button class="btn btn-primary" type="button" id="td-go">${icon("unlock")}Decrypt text</button>
          <button class="btn btn-ghost" type="button" id="td-clear">${icon("x")}Clear</button>
        </div>
      </section>
    </div>
    <div class="stack">
      <section class="card" aria-labelledby="td-h3">
        <div class="card-head"><h2 id="td-h3">${icon("eye")}Decrypted text ${tip("Shown only after the authentication check passed. Anyone who can see your screen can read it: clear it when you are done.")}</h2></div>
        <div id="td-status" aria-live="polite"><div class="empty">The decrypted text will appear here.</div></div>
        <div class="output" id="td-outwrap" hidden>
          <label class="label sr-only" for="td-output">Decrypted text</label>
          <textarea class="textarea tall" id="td-output" readonly></textarea>
          <div class="output-actions">
            <button class="btn btn-sm" type="button" id="td-copy">${icon("copy")}Copy</button>
            <button class="btn btn-sm btn-ghost" type="button" id="td-save">${icon("download")}Save as .txt</button>
            <button class="btn btn-sm btn-ghost" type="button" id="td-hide">${icon("eye-off")}Clear output</button>
          </div>
        </div>
      </section>
    </div>
  </div>`;

  const input = $("#td-input", root);
  const info = $("#td-info", root);
  const out = $("#td-output", root);
  const outWrap = $("#td-outwrap", root);
  const status = $("#td-status", root);
  const cred = createCredential($("[data-cred]", root), { purpose: "decrypt" });

  const clearOutput = (msg = "The decrypted text will appear here.") => {
    out.value = ""; outWrap.hidden = true;
    status.innerHTML = `<div class="empty">${esc(msg)}</div>`;
  };

  // Validate the header as soon as text is pasted (no decryption happens here).
  let timer = null;
  input.addEventListener("input", () => {
    clearTimeout(timer);
    if (!outWrap.hidden) clearOutput("The encrypted text changed. Decrypt again.");
    const v = input.value.trim();
    if (!v) { info.textContent = ""; cred.expect(null); return; }
    timer = setTimeout(async () => {
      try {
        const h = await post("/api/v1/inspect", { token: v });
        if (input.value.trim() !== v) return;
        info.innerHTML = `${icon("check")} Recognised CIPHER format v${esc(h.version)} · ${h.protection === "password" ? "password-protected" : `key-protected (key ID <span class="key-id">${esc(h.key_id)}</span>)`}. Contents are verified when you decrypt.`;
        info.classList.remove("error");
        cred.expect(h);
      } catch (e) {
        if (input.value.trim() !== v) return;
        info.textContent = e.message;
        info.classList.add("error");
        cred.expect(null);
      }
    }, 250);
  });

  const go = $("#td-go", root);
  go.addEventListener("click", async () => {
    const token = input.value.trim();
    if (!token) { toast("warn", "Nothing to decrypt", "Paste the encrypted text first."); input.focus(); return; }
    let credential;
    try { credential = cred.value(); } catch (e) { toast("warn", "Check the form", e.message); cred.focus(); return; }
    clearOutput("Decrypting…");
    await busy(go, "Decrypting…", async () => {
      try {
        const r = await post("/api/v1/decrypt", { token, credential });
        if (r.verified !== true) throw new Error("The backend did not confirm verification."); // defence in depth
        out.value = r.text;
        outWrap.hidden = false;
        status.innerHTML = notice("ok", "Decrypted and verified", `The text is exactly what was encrypted (${esc(fmtNum([...r.text].length))} characters, ${esc(r.duration_ms)} ms).`);
      } catch (e) {
        clearOutput();
        status.innerHTML = errorNotice(e);
      }
    });
  });
  $("#td-copy", root).addEventListener("click", () => copyText(out.value, "Decrypted text"));
  $("#td-save", root).addEventListener("click", () => saveTextFile(out.value, "decrypted-text.txt"));
  $("#td-hide", root).addEventListener("click", () => clearOutput("Output cleared."));
  $("#td-clear", root).addEventListener("click", () => {
    input.value = ""; info.textContent = ""; cred.clearSecrets(); cred.expect(null); clearOutput(); input.focus();
  });
  return () => { out.value = ""; input.value = ""; cred.clearSecrets(); };
}
