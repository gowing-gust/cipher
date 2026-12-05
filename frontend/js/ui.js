// Shared interface helpers: DOM shortcuts, formatting, notices, toasts, dialogs, tooltips, error explanations.

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESC[c]);
export const icon = (id, cls = "") => `<svg class="${cls}" aria-hidden="true"><use href="#i-${id}"/></svg>`;

/** Build DOM from an HTML string (callers must escape untrusted values with esc()). */
export function html(str) {
  const t = document.createElement("template");
  t.innerHTML = str.trim();
  return t.content.childElementCount === 1 ? t.content.firstElementChild : t.content;
}

export function fmtBytes(n) {
  if (n == null || Number.isNaN(n)) return "";
  const u = ["bytes", "KB", "MB", "GB", "TB"];
  let i = 0; let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return i === 0 ? `${v} ${v === 1 ? "byte" : "bytes"}` : `${v.toFixed(v < 10 ? 2 : 1)} ${u[i]}`;
}
export const fmtNum = (n) => Number(n).toLocaleString();
export function fmtDuration(sec) {
  if (sec == null) return "";
  if (sec < 1) return `${Math.round(sec * 1000)} ms`;
  if (sec < 60) return `${sec.toFixed(1)} s`;
  return `${Math.floor(sec / 60)} min ${Math.round(sec % 60)} s`;
}
export function ago(t) {
  const s = Math.max(0, Math.floor(Date.now() / 1000 - t));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(t * 1000).toLocaleString();
}

/** Contextual help bubble. Text is plain (escaped). Hidden globally when tooltips are switched off. */
export const tip = (text) =>
  `<button type="button" class="tip" aria-label="Help: ${esc(text)}">?<span class="tip-text" role="tooltip">${esc(text)}</span></button>`;

/* ------------------------------------------------------------------ errors */
// Plain-language explanations for the backend's stable error codes.
const EXPLAIN = {
  authentication_failed: {
    title: "Decryption failed: the data could not be verified",
    tips: ["The password or key may be wrong (passwords are case-sensitive; check Caps Lock).",
      "The encrypted data may be incomplete: make sure you copied all of it, from CIPHER1. to the end.",
      "The data may have been modified or corrupted. CIPHER refuses to output anything it cannot verify."],
  },
  key_mismatch: { title: "This was encrypted with a different key",
    tips: ["Choose the key whose ID matches the one shown, or import it in the Key manager."] },
  invalid_format: { title: "This is not valid CIPHER data",
    tips: ["Encrypted text starts with CIPHER1. — copy the whole token.", "Encrypted files usually end in .cipher.",
      "The file may be damaged or truncated (for example, an interrupted download)."] },
  invalid_secret: { title: "The password or key is not usable", tips: [] },
  keystore_locked: { title: "The key store is locked",
    tips: ["Open the Key manager and unlock it with your key store password, then try again."] },
  too_many_attempts: { title: "Too many wrong attempts", tips: ["Wait a few seconds before trying again."] },
  key_not_found: { title: "That key is not in your key store", tips: ["Import the key or its backup in the Key manager."] },
  insufficient_storage: { title: "Not enough disk space", tips: ["Free some space or choose another output folder in Application settings. No output was kept."] },
  permission_denied: { title: "Permission denied", tips: ["CIPHER cannot write to that folder. Choose another output folder in Application settings."] },
  payload_too_large: { title: "Too large", tips: ["The size limit can be raised in cipher.toml (see Installation guide)."] },
  offline: { title: "The CIPHER engine is not running", tips: ["Start CIPHER again (start.sh / start.bat) and reload this page."] },
  cancelled: { title: "Cancelled", tips: ["Nothing was saved."] },
  content_not_allowed: { title: "This file cannot be opened here", tips: [] },
  upload_not_found: { title: "The uploaded file expired", tips: ["Choose the file again."] },
  job_not_found: { title: "That operation has expired", tips: ["Results are kept for a limited time. Run the operation again."] },
  invalid_request: { title: "Some information is missing or invalid", tips: [] },
  unauthorized: { title: "This browser session is not authorised", tips: ["Open the link printed in the terminal when CIPHER started."] },
  internal_error: { title: "An unexpected error occurred", tips: ["No output was produced. Details are in the CIPHER log file (see About &amp; documentation)."] },
};

export function explain(err) {
  const e = EXPLAIN[err?.code] || { title: "The operation failed", tips: [] };
  return { title: e.title, message: err?.message || "Unknown error.", tips: e.tips };
}

/** Render an inline notice. kind: info | ok | warn | danger. body may contain trusted HTML. */
export function notice(kind, title, body = "", extraClass = "") {
  const ic = { ok: "check", danger: "alert", warn: "alert", info: "info" }[kind] || "info";
  return `<div class="notice ${kind} ${extraClass}" role="${kind === "danger" ? "alert" : "status"}">${icon(ic)}
    <div class="notice-body"><strong>${esc(title)}</strong>${body ? `<div>${body}</div>` : ""}</div></div>`;
}
export function errorNotice(err) {
  const e = explain(err);
  const tips = e.tips.length ? `<ul>${e.tips.map((t) => `<li>${esc(t)}</li>`).join("")}</ul>` : "";
  return notice("danger", e.title, `${esc(e.message)}${tips}`);
}

/* ------------------------------------------------------------------ toasts */
export function toast(kind, title, message = "", ms = 5000) {
  const box = $("#toasts");
  const ic = { ok: "check", danger: "alert", warn: "alert", info: "info" }[kind] || "info";
  const el = html(`<div class="toast ${kind}" role="${kind === "danger" ? "alert" : "status"}">${icon(ic)}
    <div class="toast-body"><strong>${esc(title)}</strong>${message ? `<div class="muted">${esc(message)}</div>` : ""}</div>
    <button class="icon-btn" type="button" aria-label="Dismiss">${icon("x")}</button></div>`);
  const close = () => { el.classList.add("leaving"); setTimeout(() => el.remove(), 300); };
  el.querySelector("button").addEventListener("click", close);
  box.appendChild(el);
  // Keep the stack short: the oldest notifications make way for new ones.
  while (box.children.length > 3) box.firstElementChild.remove();
  if (ms) setTimeout(close, ms);
}

/* ------------------------------------------------------------------ dialogs */
const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Open an accessible modal dialog (focus trap, Escape to close, focus restored on close).
 * Returns { el, close }. onClose(result) is called once.
 */
export function modal({ title, body, footer = "", wide = false, dismissable = true, onClose } = {}) {
  const previous = document.activeElement;
  const id = `m${Math.random().toString(36).slice(2, 8)}`;
  const backdrop = html(`<div class="modal-backdrop"><div class="modal ${wide ? "wide" : ""}" role="dialog" aria-modal="true" aria-labelledby="${id}">
    <div class="modal-head"><h2 id="${id}">${esc(title)}</h2>${dismissable ? `<button class="icon-btn" type="button" data-close aria-label="Close">${icon("x")}</button>` : ""}</div>
    <div class="modal-body"></div><div class="modal-foot"></div></div></div>`);
  const dlg = backdrop.querySelector(".modal");
  const bodyEl = dlg.querySelector(".modal-body");
  const footEl = dlg.querySelector(".modal-foot");
  if (typeof body === "string") bodyEl.innerHTML = body; else if (body) bodyEl.appendChild(body);
  if (typeof footer === "string") footEl.innerHTML = footer; else if (footer) footEl.appendChild(footer);
  if (!footEl.childNodes.length) footEl.remove();
  let closed = false;
  const close = (result) => {
    if (closed) return; closed = true;
    document.removeEventListener("keydown", onKey, true);
    backdrop.remove();
    if (previous && previous.focus) previous.focus();
    onClose?.(result);
  };
  function onKey(e) {
    if (e.key === "Escape" && dismissable) { e.preventDefault(); close(null); return; }
    if (e.key !== "Tab") return;
    const items = $$(FOCUSABLE, dlg).filter((x) => x.offsetParent !== null);
    if (!items.length) { e.preventDefault(); return; }
    const first = items[0]; const last = items[items.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    else if (!dlg.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
  }
  document.addEventListener("keydown", onKey, true);
  backdrop.addEventListener("mousedown", (e) => { if (e.target === backdrop && dismissable) close(null); });
  dlg.querySelectorAll("[data-close]").forEach((b) => b.addEventListener("click", () => close(null)));
  document.body.appendChild(backdrop);
  const auto = dlg.querySelector("[autofocus]") || $$(FOCUSABLE, bodyEl)[0] || $$(FOCUSABLE, dlg)[0];
  auto?.focus();
  return { el: dlg, close };
}

/** Confirmation dialog. Resolves true/false. */
export function confirmDialog({ title, message, confirm = "Confirm", danger = false }) {
  return new Promise((resolve) => {
    const m = modal({
      title, body: `<p>${message}</p>`,
      footer: `<button class="btn btn-ghost" type="button" data-close>Cancel</button>
               <button class="btn ${danger ? "btn-danger" : "btn-primary"}" type="button" data-ok>${esc(confirm)}</button>`,
      onClose: (r) => resolve(r === true),
    });
    m.el.querySelector("[data-ok]").addEventListener("click", () => m.close(true));
    m.el.querySelector("[data-ok]").focus();
  });
}

/* ------------------------------------------------------------------ misc */
/** Put a button into a busy state while `fn` runs. Returns fn's result (or rethrows). */
export async function busy(button, label, fn) {
  const original = button.innerHTML;
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  button.innerHTML = `<span class="spinner" aria-hidden="true"></span>${esc(label)}`;
  try { return await fn(); } finally {
    button.disabled = false;
    button.removeAttribute("aria-busy");
    button.innerHTML = original;
  }
}

export async function copyText(text, what = "Text") {
  try {
    await navigator.clipboard.writeText(text);
    toast("ok", `${what} copied to the clipboard`, "Remember that other programs can read the clipboard.", 3500);
  } catch {
    toast("warn", "Could not copy automatically", "Select the text and press Ctrl+C (Cmd+C on macOS).");
  }
}

/** Save a small, already-public string (an encrypted token or text the user typed) as a file. */
export function saveTextFile(text, filename) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  triggerDownload(url, filename);
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
export function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  triggerDownload(url, filename);
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
/** Navigate to a download URL: the browser streams the response straight to disk. */
export function triggerDownload(url, filename = "") {
  const a = document.createElement("a");
  a.href = url;
  if (filename) a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

/** Toggle visibility of a password input from its reveal button. */
export function wireReveal(root) {
  $$(".reveal", root).forEach((btn) => {
    const input = btn.parentElement.querySelector("input");
    btn.addEventListener("click", () => {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.setAttribute("aria-pressed", String(show));
      btn.setAttribute("aria-label", show ? "Hide" : "Show");
      btn.innerHTML = icon(show ? "eye-off" : "eye");
    });
  });
}
export const passwordInput = (id, { placeholder = "", autocomplete = "new-password", label = "password" } = {}) =>
  `<div class="input-wrap"><input class="input" id="${id}" type="password" autocomplete="${autocomplete}" spellcheck="false"
     placeholder="${esc(placeholder)}" maxlength="1024">
   <button class="icon-btn reveal" type="button" aria-label="Show ${esc(label)}" aria-pressed="false" aria-controls="${id}">${icon("eye")}</button></div>`;

/** Wire an ARIA tablist: arrow keys move between tabs, onSelect(value) is called on change. */
export function wireTabs(tablist, onSelect) {
  const tabs = $$('[role="tab"]', tablist);
  const select = (tab, focus = false) => {
    tabs.forEach((t) => { const on = t === tab; t.setAttribute("aria-selected", String(on)); t.tabIndex = on ? 0 : -1; });
    if (focus) tab.focus();
    onSelect(tab.dataset.value);
  };
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => select(t));
    t.addEventListener("keydown", (e) => {
      const d = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
      if (d) { e.preventDefault(); select(tabs[(i + d + tabs.length) % tabs.length], true); }
      if (e.key === "Home") { e.preventDefault(); select(tabs[0], true); }
      if (e.key === "End") { e.preventDefault(); select(tabs[tabs.length - 1], true); }
    });
  });
  return { select: (value) => { const t = tabs.find((x) => x.dataset.value === value); if (t) select(t); } };
}
