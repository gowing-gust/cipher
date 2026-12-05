// Small shared store for data several pages need (settings, status, key store state).
import { get, put } from "./api.js";

const subscribers = new Set();
export const state = { settings: null, status: null, keystore: null, about: null };

export function subscribe(fn) { subscribers.add(fn); return () => subscribers.delete(fn); }
function emit() { subscribers.forEach((fn) => { try { fn(state); } catch (e) { console.error(e); } }); }

export async function refreshStatus() {
  state.status = await get("/api/v1/status");
  state.keystore = state.status.keystore;
  emit();
  return state.status;
}
export async function refreshKeystore() {
  state.keystore = await get("/api/v1/keystore");
  emit();
  return state.keystore;
}
export async function loadSettings() {
  state.settings = await get("/api/v1/settings");
  applyAppearance(state.settings);
  emit();
  return state.settings;
}
/** Persist a settings change through the backend (validated there) and apply it. */
export async function saveSettings(patch) {
  state.settings = await put("/api/v1/settings", patch);
  applyAppearance(state.settings);
  emit();
  return state.settings;
}

const lightQuery = window.matchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;
let themeSetting = "dark";
function applyTheme() {
  const theme = themeSetting === "system" ? (lightQuery?.matches ? "light" : "dark") : themeSetting;
  document.documentElement.dataset.theme = theme;
  document.querySelector('meta[name="color-scheme"]')?.setAttribute("content", theme);
}
lightQuery?.addEventListener?.("change", () => { if (themeSetting === "system") applyTheme(); });

export function applyAppearance(s) {
  const root = document.documentElement;
  themeSetting = ["dark", "light", "system"].includes(s.theme) ? s.theme : "dark";
  applyTheme();
  root.dataset.accent = s.accent;
  root.dataset.density = s.density;
  root.dataset.reduceMotion = String(!!s.reduce_motion);
  root.style.setProperty("--font-scale", String((s.font_scale || 100) / 100));
  document.body.classList.toggle("no-tooltips", !s.show_tooltips);
}
