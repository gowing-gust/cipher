// Binds every [data-key] control in a settings page to the backend: values are validated and stored
// by the engine (PUT /api/v1/settings); the page only shows what the engine accepted.
import { saveSettings, state } from "../state.js";
import { $$, toast } from "../ui.js";

export const switchField = (key, label, hint) => `<div class="field"><label class="switch"><input type="checkbox" data-key="${key}"><span class="track"></span><span><span class="label">${label}</span>${hint ? `<span class="hint">${hint}</span>` : ""}</span></label></div>`;

export function bindSettings(root, { onFill = () => {}, beforeSave = async () => true } = {}) {
  function fill(st) {
    $$("[data-key]", root).forEach((el) => {
      const v = st[el.dataset.key];
      if (el.type === "checkbox") el.checked = !!v; else el.value = v ?? "";
    });
    onFill(st);
  }
  async function save(el) {
    const key = el.dataset.key;
    let value = el.type === "checkbox" ? el.checked : el.type === "number" || el.type === "range" ? Number(el.value) : el.value;
    if (el.type === "number" && (el.value === "" || Number.isNaN(value))) { fill(state.settings); return; }
    if (key === "output_dir") value = value.trim();
    if (!(await beforeSave(key, value))) { fill(state.settings); return; }
    try {
      const st = await saveSettings({ [key]: value });
      fill(st);
      toast("ok", "Saved", "", 1800);
    } catch (e) {
      toast("danger", "Not saved", e.message);
      fill(state.settings);
    }
  }
  $$("[data-key]", root).forEach((el) => el.addEventListener("change", () => save(el)));
  fill(state.settings);
  return { fill };
}
