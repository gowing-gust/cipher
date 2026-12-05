import { get } from "../api.js";
import { loadSettings, saveSettings, state } from "../state.js";
import { $, $$, esc, icon, tip, errorNotice, toast } from "../ui.js";
import { startOnboarding } from "../onboarding.js";
import { quitApp } from "../main.js";

export const title = "Settings";

const sw = (key, label, hint) => `<div class="field"><label class="switch"><input type="checkbox" data-key="${key}"><span class="track"></span><span><span class="label">${label}</span>${hint ? `<span class="hint">${hint}</span>` : ""}</span></label></div>`;

export async function render(root) {
  const s = await loadSettings();
  const L = s.limits;
  root.innerHTML = `
  <div class="page-intro"><p>Changes are saved immediately and checked by the engine. Settings are stored in CIPHER's data folder on this computer.</p></div>
  <div class="grid grid-2">
    <section class="card" aria-labelledby="s-a"><div class="card-head"><h2 id="s-a">${icon("eye")}Appearance</h2></div>
      <div class="field"><label class="label" for="s-accent">Accent colour</label>
        <select class="select" id="s-accent" data-key="accent"><option value="blue">Blue</option><option value="violet">Violet</option><option value="aurora">Aurora (teal and violet)</option></select></div>
      <div class="field"><label class="label" for="s-density">Density</label>
        <select class="select" id="s-density" data-key="density"><option value="comfortable">Comfortable</option><option value="compact">Compact</option></select></div>
      <div class="field"><label class="label" for="s-font">Text size: <span data-font-val></span></label>
        <input type="range" id="s-font" data-key="font_scale" min="${L.font_scale[0]}" max="${L.font_scale[1]}" step="5"></div>
      ${sw("reduce_motion", "Reduce motion", "Turns off animations and transitions.")}
      ${sw("show_tooltips", "Show help bubbles", "The small ? buttons that explain terms.")}
    </section>

    <section class="card" aria-labelledby="s-f"><div class="card-head"><h2 id="s-f">${icon("folder")}Files</h2></div>
      <div class="field"><label class="label" for="s-dest">Default destination for results</label>
        <select class="select" id="s-dest" data-key="default_destination"><option value="download">Download through the browser</option><option value="folder">Save to the output folder</option></select></div>
      <div class="field"><label class="label" for="s-out">Output folder ${tip("Where CIPHER saves results when you choose 'Save to the output folder'. Leave empty to use the default folder inside CIPHER's data folder. The folder must already exist or be creatable.")}</label>
        <input class="input" id="s-out" data-key="output_dir" data-lazy placeholder="Default: ${esc(s.effective_output_dir || "data/output")}" spellcheck="false">
        <div class="hint">Currently: <span class="break" data-eff></span></div></div>
      ${sw("hide_filenames", "Hide file names by default", "Encrypted files get random names. The original name is stored encrypted inside and restored on decryption.")}
    </section>

    <section class="card" aria-labelledby="s-e"><div class="card-head"><h2 id="s-e">${icon("lock")}Encryption</h2></div>
      <div class="field"><label class="label" for="s-iter">Password strengthening (PBKDF2 iterations) ${tip("How much work it takes to test one password guess. Higher is slower for attackers and slightly slower for you. Data stores its own value, so changing this never breaks existing files.")}</label>
        <input class="input" type="number" id="s-iter" data-key="pbkdf2_iterations" data-lazy min="${L.pbkdf2_iterations[0]}" max="${L.pbkdf2_iterations[1]}" step="10000">
        <div class="hint">Allowed ${esc(Number(L.pbkdf2_iterations[0]).toLocaleString())}–${esc(Number(L.pbkdf2_iterations[1]).toLocaleString())}. The default (600,000) follows current OWASP guidance.</div></div>
      <div class="field"><label class="label" for="s-chunk">File chunk size (KiB) ${tip("Files are encrypted in independently authenticated chunks. The default suits nearly everyone.")}</label>
        <input class="input" type="number" id="s-chunk" data-key="chunk_size_kib" data-lazy min="${L.chunk_size_kib[0]}" max="${L.chunk_size_kib[1]}"></div>
      <div class="field"><label class="label" for="s-lock">Key store auto-lock (minutes of inactivity)</label>
        <input class="input" type="number" id="s-lock" data-key="keystore_autolock_minutes" data-lazy min="${L.keystore_autolock_minutes[0]}" max="${L.keystore_autolock_minutes[1]}"></div>
    </section>

    <section class="card" aria-labelledby="s-p"><div class="card-head"><h2 id="s-p">${icon("clock")}Privacy and interface</h2></div>
      ${sw("activity_log_enabled", "Keep an activity log", "Records only what was done and when — never content, file names, passwords or keys.")}
      <div class="field"><label class="label" for="s-alim">Activity entries to keep</label>
        <input class="input" type="number" id="s-alim" data-key="activity_log_limit" data-lazy min="${L.activity_log_limit[0]}" max="${L.activity_log_limit[1]}"></div>
      <div class="btn-row"><button class="btn btn-ghost" type="button" data-tour>${icon("spark")}Show the guided tour again</button></div>
    </section>

    <section class="card" aria-labelledby="s-sec"><div class="card-head"><h2 id="s-sec">${icon("shield")}Security information</h2></div>
      <dl class="kv" data-sec></dl>
      <p class="hint">Full details: <code>documentation/SECURITY.md</code>. CIPHER has not been independently audited.</p>
    </section>

    <section class="card" aria-labelledby="s-ab"><div class="card-head"><h2 id="s-ab">${icon("info")}About CIPHER</h2></div>
      <div data-about><div class="empty">Loading…</div></div>
      <div class="btn-row"><a class="btn btn-ghost btn-sm" href="/api/docs" target="_blank" rel="noopener">API reference</a>
        <button class="btn btn-danger btn-sm" type="button" data-quit>${icon("power")}Quit CIPHER</button></div>
    </section>
  </div>`;

  function fill(st) {
    $$("[data-key]", root).forEach((el) => {
      const v = st[el.dataset.key];
      if (el.type === "checkbox") el.checked = !!v; else el.value = v ?? "";
    });
    $("[data-font-val]", root).textContent = `${st.font_scale}%`;
    $("[data-eff]", root).textContent = st.effective_output_dir || "unavailable — choose another folder";
  }
  fill(s);

  async function save(el) {
    const key = el.dataset.key;
    let value = el.type === "checkbox" ? el.checked : el.type === "number" || el.type === "range" ? Number(el.value) : el.value;
    if (el.type === "number" && (el.value === "" || Number.isNaN(value))) { fill(state.settings); return; }
    if (key === "output_dir") value = value.trim();
    try {
      const st = await saveSettings({ [key]: value });
      fill(st);
      toast("ok", "Saved", "", 1800);
    } catch (e) {
      toast("danger", "Not saved", e.message);
      fill(state.settings);
    }
  }
  $$("[data-key]", root).forEach((el) => {
    el.addEventListener("change", () => save(el));
    if (el.type === "range") el.addEventListener("input", () => { $("[data-font-val]", root).textContent = `${el.value}%`; });
  });
  $("[data-tour]", root).addEventListener("click", () => startOnboarding());
  $("[data-quit]", root).addEventListener("click", quitApp);

  try {
    const st = state.status || await get("/api/v1/status");
    const e = st.engine;
    $("[data-sec]", root).innerHTML = `<dt>Encryption</dt><dd>${esc(e.algorithm)} (authenticated)</dd>
      <dt>Password key derivation</dt><dd>${esc(e.kdf)}, ${esc(Number(e.iterations).toLocaleString())} iterations, random 16-byte salt</dd>
      <dt>Raw key derivation</dt><dd>${esc(e.raw_key_kdf)} with a random salt per message</dd>
      <dt>Writes / reads format</dt><dd>v${esc(e.format_version)} / v${esc(e.readable_versions.join(", v"))}</dd>
      <dt>Self-test</dt><dd>${st.self_test?.passed ? "Passed at start-up" : "<strong>FAILED</strong>"}</dd>
      <dt>Network</dt><dd>Listens on 127.0.0.1 only${st.session_protected ? "; session token required" : "; session token disabled"}</dd>`;
  } catch (e2) { $("[data-sec]", root).innerHTML = errorNotice(e2); }

  try {
    const a = await get("/api/v1/about");
    const deps = Object.entries(a.dependencies).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v ? esc(v) : "<span class='chip danger'>missing</span>"}</dd>`).join("");
    $("[data-about]", root).innerHTML = `<dl class="kv"><dt>Version</dt><dd>CIPHER ${esc(a.version)} (${esc(a.license)} licence)</dd>
      <dt>Python</dt><dd>${esc(a.python)}</dd><dt>Platform</dt><dd>${esc(a.platform)}</dd><dt>OpenSSL</dt><dd>${esc(a.openssl)}</dd>
      <dt>Data folder</dt><dd class="break">${esc(a.paths.data)}</dd><dt>Log file</dt><dd class="break">${esc(a.paths.log_file || "disabled")}</dd>${deps}</dl>
      <p class="hint">CIPHER is a standalone application. It uses well-known open-source libraries (listed above) and makes no network connections.</p>`;
  } catch (e3) { $("[data-about]", root).innerHTML = errorNotice(e3); }
}
