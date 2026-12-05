// CIPHER interface entry point: wires the shell (navigation, status, heartbeat, quit) and starts the router.
import { onConnectivity, post, startHeartbeat } from "./api.js";
import { alias, register, startRouter } from "./router.js";
import { loadSettings, refreshStatus, state, subscribe } from "./state.js";
import { $, esc, confirmDialog, toast } from "./ui.js";
import { startOnboarding } from "./onboarding.js";

const pages = {
  dashboard: () => import("./pages/dashboard.js"),
  "text-encrypt": () => import("./pages/text-encrypt.js"),
  "text-decrypt": () => import("./pages/text-decrypt.js"),
  "file-encrypt": () => import("./pages/file-encrypt.js"),
  "file-decrypt": () => import("./pages/file-decrypt.js"),
  keys: () => import("./pages/keys.js"),
  reencrypt: () => import("./pages/reencrypt.js"),
  "security-settings": () => import("./pages/security-settings.js"),
  "app-settings": () => import("./pages/app-settings.js"),
  activity: () => import("./pages/activity.js"),
  audit: () => import("./pages/audit.js"),
  "audit-findings": () => import("./pages/audit-findings.js"),
  "audit-runs": () => import("./pages/audit-runs.js"),
  "audit-frameworks": () => import("./pages/audit-frameworks.js"),
  "audit-monitor": () => import("./pages/audit-monitor.js"),
  about: () => import("./pages/about.js"),
  help: () => import("./pages/help.js"),
};
Object.entries(pages).forEach(([name, loader]) => register(name, loader));
alias("settings", "app-settings"); // CIPHER 2.0 bookmarks

/* ---------------- mobile navigation ---------------- */
const sidebar = $("#sidebar");
const scrim = $("#scrim");
const openBtn = $("#navOpen");
function setNav(open) {
  sidebar.classList.toggle("open", open);
  scrim.hidden = !open;
  openBtn.setAttribute("aria-expanded", String(open));
  if (open) sidebar.querySelector("a")?.focus();
}
openBtn.addEventListener("click", () => setNav(true));
$("#navClose").addEventListener("click", () => { setNav(false); openBtn.focus(); });
scrim.addEventListener("click", () => setNav(false));
sidebar.addEventListener("click", (e) => { if (e.target.closest("a")) setNav(false); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && sidebar.classList.contains("open")) setNav(false); });

/* ---------------- status indicators ---------------- */
function renderStatus(s) {
  const pill = $("#sideStatus");
  const st = s.status;
  if (!st) return;
  const ok = st.self_test?.passed;
  pill.className = `status-pill ${ok ? "ok" : "danger"}`;
  pill.innerHTML = `<span class="dot"></span><span>${ok ? "Engine ready · self-test passed" : "Self-test FAILED"}</span>`;
  $("#footVersion").textContent = `CIPHER ${st.version} · AES-256-GCM · ${st.engine?.kdf || ""} · offline`;
  const ks = s.keystore;
  const chip = $("#keystoreChip");
  if (ks && ks.exists) {
    chip.hidden = false;
    chip.className = `chip ${ks.unlocked ? "ok" : ""}`;
    chip.innerHTML = `<svg aria-hidden="true"><use href="#i-${ks.unlocked ? "unlock" : "lock"}"/></svg>Key store ${ks.unlocked ? "unlocked" : "locked"}`;
  } else chip.hidden = true;
}
subscribe(renderStatus);

onConnectivity((online) => {
  const banner = $("#offlineBanner");
  const pill = $("#sideStatus");
  if (!banner || !pill) return; // the interface was replaced after quitting
  banner.hidden = online;
  if (!online) {
    pill.className = "status-pill danger";
    pill.innerHTML = `<span class="dot"></span><span>Engine not responding</span>`;
  } else {
    toast("ok", "Reconnected to the CIPHER engine");
    refreshStatus().catch(() => {});
  }
});

/* ---------------- quit ---------------- */
export async function quitApp() {
  const ok = await confirmDialog({ title: "Quit CIPHER?", confirm: "Quit", danger: true,
    message: "This stops the CIPHER engine, locks the key store and deletes temporary files. You can close this tab afterwards." });
  if (!ok) return;
  try {
    await post("/api/v1/shutdown");
    document.body.innerHTML = `<main class="content"><div class="card"><h2>CIPHER has stopped</h2>
      <p class="muted">The engine was shut down, the key store was locked and temporary files were removed. You can close this tab.
      To use CIPHER again, start it from its application icon (or with <code>start.sh</code> / <code>start.bat</code> when running from source).</p></div></main>`;
  } catch (e) { toast("danger", "CIPHER did not quit", e.message); }
}
$("#quitBtn").addEventListener("click", quitApp);
$("#tourBtn").addEventListener("click", () => startOnboarding());

/* ---------------- start ---------------- */
async function boot() {
  try {
    await Promise.all([loadSettings(), refreshStatus()]);
  } catch (e) {
    $("#main").innerHTML = `<div class="card"><h2>CIPHER could not start its interface</h2><p class="muted">${esc(e.message)}</p></div>`;
    $("#offlineBanner").hidden = e.code !== "offline";
    startHeartbeat();
    return;
  }
  startRouter();
  startHeartbeat();
  if (!state.settings.onboarding_completed) startOnboarding({ firstRun: true });
}
boot();
