import { bindSettings, switchField } from "../components/settings-form.js";
import { loadSettings, refreshStatus } from "../state.js";
import { $, esc, icon, tip, errorNotice, confirmDialog } from "../ui.js";

export const title = "Security settings";

export async function render(root) {
  const s = await loadSettings();
  const L = s.limits;
  const n = (v) => esc(Number(v).toLocaleString());
  root.innerHTML = `
  <div class="page-intro"><p>These settings apply to data you encrypt from now on. Every encrypted file records its own parameters,
    so changing them never affects files you already have. Values are checked by the engine before they are saved.</p></div>
  <div class="grid grid-2">
    <section class="card" aria-labelledby="ss-k"><div class="card-head"><h2 id="ss-k">${icon("lock")}Password protection</h2></div>
      <div class="field"><label class="label" for="ss-kdf">Password key derivation ${tip("How a password is turned into an encryption key. Argon2id needs a lot of memory per guess, which makes large-scale guessing much more expensive than with PBKDF2.")}</label>
        <select class="select" id="ss-kdf" data-key="password_kdf">
          <option value="argon2id">Argon2id (recommended)</option>
          <option value="pbkdf2">PBKDF2-HMAC-SHA256 (compatible with CIPHER 2.0)</option></select>
        <div class="hint" data-kdf-hint></div></div>
      <div data-argon>
        <div class="field"><label class="label" for="ss-mem">Argon2id memory (MiB) ${tip("Memory used for every password guess. More memory makes guessing harder, and every computer that decrypts the data needs that much free memory.")}</label>
          <input class="input" type="number" id="ss-mem" data-key="argon2_memory_mib" min="${L.argon2_memory_mib[0]}" max="${L.argon2_memory_mib[1]}" step="1">
          <div class="hint">Allowed ${n(L.argon2_memory_mib[0])}–${n(L.argon2_memory_mib[1])} MiB. Default 64 MiB (RFC 9106 recommendation).</div></div>
        <div class="field"><label class="label" for="ss-pass">Argon2id passes</label>
          <input class="input" type="number" id="ss-pass" data-key="argon2_iterations" min="${L.argon2_iterations[0]}" max="${L.argon2_iterations[1]}">
          <div class="hint">Allowed ${n(L.argon2_iterations[0])}–${n(L.argon2_iterations[1])}. Default 3. Parallelism is fixed at 4 lanes.</div></div>
      </div>
      <div class="field" data-pbkdf2><label class="label" for="ss-iter">PBKDF2 iterations</label>
        <input class="input" type="number" id="ss-iter" data-key="pbkdf2_iterations" min="${L.pbkdf2_iterations[0]}" max="${L.pbkdf2_iterations[1]}" step="10000">
        <div class="hint">Allowed ${n(L.pbkdf2_iterations[0])}–${n(L.pbkdf2_iterations[1])}. Default 600,000 (OWASP guidance).</div></div>
    </section>

    <section class="card" aria-labelledby="ss-f"><div class="card-head"><h2 id="ss-f">${icon("file-lock")}Files and key store</h2></div>
      <div class="field"><label class="label" for="ss-chunk">File chunk size (KiB) ${tip("Files are encrypted in independently authenticated chunks. The default suits nearly everyone.")}</label>
        <input class="input" type="number" id="ss-chunk" data-key="chunk_size_kib" min="${L.chunk_size_kib[0]}" max="${L.chunk_size_kib[1]}"></div>
      ${switchField("hide_filenames", "Hide file names by default", "Encrypted files get random names. The original name is stored encrypted inside and restored on decryption.")}
      <div class="field"><label class="label" for="ss-lock">Key store auto-lock (minutes of inactivity)</label>
        <input class="input" type="number" id="ss-lock" data-key="keystore_autolock_minutes" min="${L.keystore_autolock_minutes[0]}" max="${L.keystore_autolock_minutes[1]}"></div>
    </section>

    <section class="card" aria-labelledby="ss-i"><div class="card-head"><h2 id="ss-i">${icon("shield")}Current protection</h2>
      <button class="icon-btn" type="button" data-refresh aria-label="Refresh">${icon("refresh")}</button></div>
      <dl class="kv" data-sec></dl>
      <p class="hint">Full details: <a href="#/about?doc=cryptography">Cryptographic design</a> and <a href="#/about?doc=threat-model">Threat model</a>. CIPHER has not been independently audited.</p>
    </section>
  </div>`;

  function onFill(st) {
    const argon = st.password_kdf === "argon2id";
    $("[data-argon]", root).hidden = !argon;
    $("[data-pbkdf2]", root).hidden = argon;
    $("[data-kdf-hint]", root).textContent = argon ?
      "New password-protected data opens in CIPHER 2.1 or newer." :
      "PBKDF2 is weaker against guessing on specialised hardware. Use it only if the data must open in CIPHER 2.0.";
    showSecurity();
  }
  bindSettings(root, {
    onFill,
    beforeSave: async (key, value) => key !== "password_kdf" || value !== "pbkdf2" || confirmDialog({
      title: "Use PBKDF2 for new data?", confirm: "Use PBKDF2",
      message: "Argon2id resists password guessing much better. Choose PBKDF2 only if new files must open in CIPHER 2.0. Existing files are not changed either way.",
    }),
  });

  async function showSecurity() {
    const box = $("[data-sec]", root);
    try {
      const st = await refreshStatus();
      const e = st.engine;
      box.innerHTML = `<dt>Encryption</dt><dd>${esc(e.algorithm)} (authenticated)</dd>
        <dt>New password data</dt><dd>${esc(e.kdf_description)}, random 16-byte salt</dd>
        <dt>Raw keys</dt><dd>${esc(e.raw_key_kdf)} with a random salt per message</dd>
        <dt>Can decrypt</dt><dd>${esc(e.readable_kdfs.join(", "))}; format v${esc(e.readable_versions.join(", v"))}</dd>
        <dt>Self-test</dt><dd>${st.self_test?.passed ? "Passed at start-up" : "<strong>FAILED</strong>"}</dd>
        <dt>Network</dt><dd>Listens on 127.0.0.1 only${st.session_protected ? "; session token required" : "; session token disabled"}</dd>`;
    } catch (err) { box.innerHTML = errorNotice(err); }
  }
  $("[data-refresh]", root).addEventListener("click", showSecurity);
}
