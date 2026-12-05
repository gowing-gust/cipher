// Hash-based router. Each page module exports { title, render(root) } and may return a cleanup function.
import { $, $$, esc, errorNotice } from "./ui.js";

const routes = new Map();
let cleanup = null;
let current = null;

const aliases = new Map();
export function register(name, loader) { routes.set(name, loader); }
/** Old route names (e.g. 2.0 bookmarks) that should open another page. */
export function alias(from, to) { aliases.set(from, to); }
export function currentRoute() { return current; }
export function navigate(name) {
  if (location.hash === `#/${name}`) render();
  else location.hash = `#/${name}`;
}

/** Ask the current page whether it is safe to leave (e.g. a file operation is running). */
let leaveGuard = null;
export function setLeaveGuard(fn) { leaveGuard = fn; }

async function render() {
  let name = (location.hash.replace(/^#\/?/, "") || "dashboard").split("?")[0];
  if (aliases.has(name)) {
    name = aliases.get(name);
    history.replaceState(null, "", `#/${name}`);
  }
  const loader = routes.get(name) || routes.get("dashboard");
  const routeName = routes.has(name) ? name : "dashboard";
  if (leaveGuard && current && current !== routeName && !leaveGuard()) {
    history.replaceState(null, "", `#/${current}`);
    return;
  }
  leaveGuard = null;
  if (typeof cleanup === "function") { try { cleanup(); } catch (e) { console.error(e); } }
  cleanup = null;
  current = routeName;
  $$(".nav a").forEach((a) => {
    if (a.dataset.route === routeName) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  const root = $("#main");
  root.innerHTML = "";
  try {
    const page = await loader();
    document.title = `${page.title} — CIPHER`;
    $("#pageTitle").textContent = page.title;
    cleanup = await page.render(root);
  } catch (e) {
    console.error(e);
    root.innerHTML = `<div class="card">${errorNotice(e)}<p class="muted small">Page: ${esc(routeName)}</p></div>`;
  }
  root.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

export function startRouter() {
  window.addEventListener("hashchange", render);
  render();
}
