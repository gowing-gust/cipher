import { bindSettings, switchField } from "../components/settings-form.js";
import { loadSettings } from "../state.js";
import { $, esc, icon, tip } from "../ui.js";
import { startOnboarding } from "../onboarding.js";
import { quitApp } from "../main.js";

export const title = "Application settings";

export async function render(root) {
  const s = await loadSettings();
  const L = s.limits;
  root.innerHTML = `
  <div class="page-intro"><p>Changes are saved immediately and checked by the engine. Settings are stored in CIPHER's data folder on this computer.
    Encryption options are in <a href="#/security-settings">Security settings</a>.</p></div>
  <div class="grid grid-2">
    <section class="card" aria-labelledby="as-a"><div class="card-head"><h2 id="as-a">${icon("eye")}Appearance</h2></div>
      <div class="field"><label class="label" for="as-theme">Theme</label>
        <select class="select" id="as-theme" data-key="theme"><option value="dark">Dark</option><option value="light">Light</option><option value="system">Match the system</option></select></div>
      <div class="field"><label class="label" for="as-accent">Accent colour</label>
        <select class="select" id="as-accent" data-key="accent"><option value="blue">Blue</option><option value="violet">Violet</option><option value="aurora">Aurora (teal and violet)</option></select></div>
      <div class="field"><label class="label" for="as-density">Density</label>
        <select class="select" id="as-density" data-key="density"><option value="comfortable">Comfortable</option><option value="compact">Compact</option></select></div>
      <div class="field"><label class="label" for="as-font">Text size: <span data-font-val></span></label>
        <input type="range" id="as-font" data-key="font_scale" min="${L.font_scale[0]}" max="${L.font_scale[1]}" step="5"></div>
      ${switchField("reduce_motion", "Reduce motion", "Turns off animations and transitions.")}
      ${switchField("show_tooltips", "Show help bubbles", "The small ? buttons that explain terms.")}
    </section>

    <section class="card" aria-labelledby="as-f"><div class="card-head"><h2 id="as-f">${icon("folder")}Files</h2></div>
      <div class="field"><label class="label" for="as-dest">Default destination for results</label>
        <select class="select" id="as-dest" data-key="default_destination"><option value="download">Download through the browser</option><option value="folder">Save to the output folder</option></select></div>
      <div class="field"><label class="label" for="as-out">Output folder ${tip("Where CIPHER saves results when you choose 'Save to the output folder'. Leave empty to use the default folder inside CIPHER's data folder.")}</label>
        <input class="input" id="as-out" data-key="output_dir" placeholder="Default: ${esc(s.effective_output_dir || "data/output")}" spellcheck="false">
        <div class="hint">Currently: <span class="break" data-eff></span></div></div>
    </section>

    <section class="card" aria-labelledby="as-p"><div class="card-head"><h2 id="as-p">${icon("clock")}Privacy and activity</h2></div>
      ${switchField("activity_log_enabled", "Keep an activity history", "Records only what was done and when: never content, file names, passwords or keys.")}
      <div class="field"><label class="label" for="as-alim">Activity entries to keep</label>
        <input class="input" type="number" id="as-alim" data-key="activity_log_limit" min="${L.activity_log_limit[0]}" max="${L.activity_log_limit[1]}"></div>
      <div class="btn-row"><a class="btn btn-ghost btn-sm" href="#/activity">${icon("clock")}Open activity history</a></div>
    </section>

    <section class="card" aria-labelledby="as-g"><div class="card-head"><h2 id="as-g">${icon("spark")}Application</h2></div>
      <div class="btn-row"><button class="btn btn-ghost" type="button" data-tour>${icon("spark")}Show the guided tour again</button>
        <button class="btn btn-danger" type="button" data-quit>${icon("power")}Quit CIPHER</button></div>
      <p class="hint">Quitting stops the engine, locks the key store and deletes temporary files.</p>
    </section>
  </div>`;

  const font = $("#as-font", root);
  bindSettings(root, { onFill: (st) => {
    $("[data-font-val]", root).textContent = `${st.font_scale}%`;
    $("[data-eff]", root).textContent = st.effective_output_dir || "unavailable: choose another folder";
  } });
  font.addEventListener("input", () => { $("[data-font-val]", root).textContent = `${font.value}%`; });
  $("[data-tour]", root).addEventListener("click", () => startOnboarding());
  $("[data-quit]", root).addEventListener("click", quitApp);
}
