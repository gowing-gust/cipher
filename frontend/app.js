/* CIPHER frontend — talks only to the local API on the same origin (127.0.0.1). */
"use strict";

// ------------------------------------------------------------------ helpers
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const icon = (id) => `<svg><use href="#i-${id}"/></svg>`;
const fmtBytes = (n) => {
  if (n == null) return "";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${i ? v.toFixed(v < 10 ? 2 : 1) : v} ${u[i]}`;
};
const fmtNum = (n) => Number(n).toLocaleString();
const ago = (t) => {
  const s = Math.max(0, Math.floor(Date.now() / 1000 - t));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(t * 1000).toLocaleDateString();
};

class ApiError extends Error { constructor(msg, code, status) { super(msg); this.code = code; this.status = status; } }

async function api(method, path, body, { blob = false } = {}) {
  const opts = { method, headers: { "X-Cipher-Client": "1" } };
  if (body instanceof FormData) opts.body = body;
  else if (body !== undefined) { opts.body = JSON.stringify(body); opts.headers["Content-Type"] = "application/json"; }
  let res;
  try { res = await fetch(path, opts); }
  catch { throw new ApiError("Cannot reach the CIPHER service. Is the application still running?", "offline", 0); }
  if (!res.ok) {
    let j = {}; try { j = await res.json(); } catch { /* ignore */ }
    throw new ApiError(j.message || `Request failed (${res.status}).`, j.error || "error", res.status);
  }
  if (blob) return { blob: await res.blob(), filename: dispositionName(res.headers.get("Content-Disposition")), json: null };
  return res.json();
}

// XHR upload with progress, returns {blob|json, filename}
function upload(path, form, onProgress) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("POST", path);
    x.setRequestHeader("X-Cipher-Client", "1");
    x.responseType = "blob";
    x.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
    x.upload.onload = () => onProgress(1);
    x.onerror = () => reject(new ApiError("Cannot reach the CIPHER service. Is the application still running?", "offline", 0));
    x.onload = async () => {
      const ct = x.getResponseHeader("Content-Type") || "";
      if (x.status >= 200 && x.status < 300) {
        if (ct.includes("application/json")) resolve({ json: JSON.parse(await x.response.text()) });
        else resolve({ blob: x.response, filename: dispositionName(x.getResponseHeader("Content-Disposition")) });
      } else {
        let j = {}; try { j = JSON.parse(await x.response.text()); } catch { /* ignore */ }
        reject(new ApiError(j.message || `Request failed (${x.status}).`, j.error || "error", x.status));
      }
    };
    x.send(form);
  });
}

function dispositionName(h) {
  if (!h) return "download";
  let m = /filename\*=(?:UTF-8|utf-8)''([^;]+)/.exec(h);
  if (m) { try { return decodeURIComponent(m[1]); } catch { /* fallthrough */ } }
  m = /filename="([^"]+)"/.exec(h) || /filename=([^;]+)/.exec(h);
  return m ? m[1].trim() : "download";
}

function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

function toast(msg, err = false) {
  const t = document.createElement("div");
  t.className = "toast" + (err ? " err" : "");
  t.innerHTML = icon(err ? "alert" : "check") + `<span>${esc(msg)}</span>`;
  const box = $("#toasts"); box.appendChild(t);
  while (box.children.length > 3) box.firstElementChild.remove();
  setTimeout(() => t.remove(), 3800);
}

const FRIENDLY = {
  authentication_failed: "<b>Decryption failed.</b> The password or key is incorrect, or the data has been modified or corrupted. No output was produced.",
  key_mismatch: null, invalid_format: null, keystore_locked: null,
};
function showErr(el, e) {
  el.className = "alert";
  const msg = FRIENDLY[e.code] || esc(e.message || String(e));
  el.innerHTML = icon("alert") + `<div>${msg}</div>`;
  el.hidden = false;
}
function showOk(el, html, kind = "ok") {
  el.className = "alert " + kind;
  el.innerHTML = icon(kind === "ok" ? "check" : "info") + `<div>${html}</div>`;
  el.hidden = false;
}
const hide = (...els) => els.forEach((e) => { e.hidden = true; });

async function busy(btn, fn) {
  btn.classList.add("busy"); btn.disabled = true;
  try { return await fn(); } finally { btn.classList.remove("busy"); btn.disabled = false; }
}

// clipboard with optional auto-clear
async function copyText(text, what = "Copied") {
  try { await navigator.clipboard.writeText(text); }
  catch {
    const ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select();
    document.execCommand("copy"); ta.remove();
  }
  const secs = Number(prefs.clip);
  toast(secs ? `${what} — clipboard clears in ${secs}s` : what);
  if (secs) setTimeout(async () => {
    try { const cur = await navigator.clipboard.readText(); if (cur !== text) return; } catch { /* cannot read; clear anyway */ }
    try { await navigator.clipboard.writeText(""); } catch { /* ignore */ }
  }, secs * 1000);
}

// base64url <-> bytes (encoding only — used to convert tokens to/from .cipher files)
function b64urlToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/"); s += "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s); const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64url(bytes) {
  let bin = ""; const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
const tokenToBytes = (tok) => {
  tok = tok.replace(/\s+/g, "");
  if (!tok.startsWith("CIPHER1.")) throw new Error("Not a CIPHER token.");
  return b64urlToBytes(tok.slice(8));
};
const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");

// ------------------------------------------------------------------ preferences (browser-local, no secrets)
const PREF_KEY = "cipher.prefs.v1";
const prefs = Object.assign({ clip: "60", dest: "download", confirm: true, autoHide: true },
  (() => { try { return JSON.parse(localStorage.getItem(PREF_KEY)) || {}; } catch { return {}; } })());
const savePrefs = () => localStorage.setItem(PREF_KEY, JSON.stringify(prefs));

// ------------------------------------------------------------------ modal
function modal({ title, html, ok = "OK", danger = false, validate }) {
  return new Promise((resolve) => {
    const m = $("#modal"), body = $("#modalBody"), okb = $("#modalOk"), cancel = $("#modalCancel");
    $("#modalTitle").textContent = title;
    body.innerHTML = html + `<div class="alert" id="modalErr" hidden></div>`;
    okb.textContent = ok; okb.className = "btn " + (danger ? "btn-danger" : "btn-primary");
    m.hidden = false;
    const first = body.querySelector("input"); (first || okb).focus();
    const close = (v) => { m.hidden = true; okb.onclick = cancel.onclick = null; m.onkeydown = null; body.innerHTML = ""; resolve(v); };
    okb.onclick = () => {
      try { close(validate ? validate(body) : true); }
      catch (e) { showErr($("#modalErr"), e); }
    };
    cancel.onclick = () => close(null);
    m.onkeydown = (e) => { if (e.key === "Escape") close(null); if (e.key === "Enter" && e.target.tagName === "INPUT") okb.click(); };
  });
}

// ------------------------------------------------------------------ state
const state = { status: null, keystore: { exists: false, unlocked: false }, keys: [] };

// ------------------------------------------------------------------ credential widget
function strength(pw) {
  if (!pw) return { score: 0, label: "" };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26; if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10; if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  let bits = pw.length * Math.log2(Math.max(pool, 2));
  if (/^(.)\1+$/.test(pw)) bits = Math.min(bits, 10);
  if (pw.length < 8) return { score: 0.12, label: "Too short (min. 8)", color: "var(--danger)" };
  if (bits < 45) return { score: 0.3, label: "Weak", color: "var(--danger)" };
  if (bits < 65) return { score: 0.55, label: "Fair", color: "var(--warn)" };
  if (bits < 90) return { score: 0.8, label: "Good", color: "#60a5fa" };
  return { score: 1, label: "Strong", color: "var(--ok)" };
}

const creds = {};
function makeCred(el) {
  const id = el.dataset.cred, enc = el.dataset.purpose === "encrypt";
  el.innerHTML = `
    <div class="seg" role="tablist">
      <button type="button" data-m="password" class="active">Password</button>
      <button type="button" data-m="key">Stored key</button>
      <button type="button" data-m="raw">Raw key</button>
    </div>
    <div data-pane="password">
      <div class="field"><label for="${id}-pw">Password</label>
        <div class="pw-wrap"><input id="${id}-pw" type="password" class="input" autocomplete="${enc ? "new-password" : "current-password"}" spellcheck="false" placeholder="${enc ? "At least 8 characters — longer is stronger" : "Password used to encrypt"}">
        <button type="button" class="icon-btn pw-toggle" aria-label="Show password">${icon("eye")}</button></div>
        ${enc ? `<div class="strength"><div class="strength-bar"><i></i></div><span class="strength-label"></span></div>` : ""}
      </div>
      ${enc ? `<div class="field confirm-field"><label for="${id}-pw2">Confirm password</label><input id="${id}-pw2" type="password" class="input" autocomplete="new-password"><div class="match"></div></div>` : ""}
    </div>
    <div data-pane="key" hidden>
      <div class="cred-note ks-note" hidden></div>
      <div class="field"><label for="${id}-key">Key from key store</label><select id="${id}-key" class="input"></select></div>
    </div>
    <div data-pane="raw" hidden>
      <div class="field"><label for="${id}-raw">Raw 256-bit key</label>
        <div class="inline"><input id="${id}-raw" class="input mono" autocomplete="off" spellcheck="false" placeholder="64 hex or 43 base64url characters">
        ${enc ? `<button type="button" class="btn btn-secondary gen-raw" title="Generate a random key in this browser">${icon("refresh")}New</button>` : ""}</div>
        <small class="help">${enc ? "Save this key somewhere safe — it is not stored automatically." : "Paste the exact key used for encryption."}</small>
      </div>
    </div>`;
  let mode = "password";
  const pw = $(`#${id}-pw`, el), pw2 = $(`#${id}-pw2`, el), sel = $(`#${id}-key`, el), raw = $(`#${id}-raw`, el);
  const setMode = (m) => {
    mode = m;
    $$(".seg button", el).forEach((b) => b.classList.toggle("active", b.dataset.m === m));
    $$("[data-pane]", el).forEach((p) => { p.hidden = p.dataset.pane !== m; });
  };
  $$(".seg button", el).forEach((b) => b.addEventListener("click", () => setMode(b.dataset.m)));
  $(".pw-toggle", el).addEventListener("click", () => {
    const t = pw.type === "password" ? "text" : "password"; pw.type = t; if (pw2) pw2.type = t;
  });
  if (enc) {
    const bar = $(".strength-bar i", el), lab = $(".strength-label", el), match = $(".match", el);
    const upd = () => {
      const s = strength(pw.value); bar.style.width = `${s.score * 100}%`; bar.style.background = s.color || "transparent"; lab.textContent = s.label;
      if (pw2.value) { const okm = pw2.value === pw.value; match.textContent = okm ? "Passwords match" : "Passwords do not match"; match.className = "match " + (okm ? "ok" : "bad"); }
      else match.textContent = "";
    };
    pw.addEventListener("input", upd); pw2.addEventListener("input", upd);
    $(".gen-raw", el).addEventListener("click", () => { raw.value = hex(crypto.getRandomValues(new Uint8Array(32))); toast("New random key generated — copy and store it safely"); });
  }
  const api_ = {
    get() {
      if (mode === "password") {
        if (!pw.value) throw new Error("Please enter a password.");
        if (enc) {
          if (pw.value.length < 8) throw new Error("Use a password of at least 8 characters.");
          if (prefs.confirm && pw2.value !== pw.value) throw new Error("The two passwords do not match.");
        }
        return { mode, password: pw.value };
      }
      if (mode === "key") {
        if (!state.keystore.unlocked) throw new Error("Unlock the key store in the Key Manager to use stored keys.");
        if (!sel.value) throw new Error("Select a key, or generate one in the Key Manager.");
        return { mode, key_id: sel.value };
      }
      if (!raw.value.trim()) throw new Error("Please enter a raw key.");
      return { mode, raw_key: raw.value.trim() };
    },
    setMode,
    selectKey(kid) { if ([...sel.options].some((o) => o.value === kid)) sel.value = kid; },
    hasKey: (kid) => state.keys.some((k) => k.id === kid),
    renderKeys() {
      const note = $(".ks-note", el);
      if (!state.keystore.unlocked) {
        note.innerHTML = `${state.keystore.exists ? "The key store is locked." : "No key store yet."} <a href="#/keys">Open the Key Manager</a> to ${state.keystore.exists ? "unlock it" : "create one"}.`;
        note.hidden = false; sel.innerHTML = ""; sel.disabled = true; return;
      }
      note.hidden = state.keys.length > 0;
      note.innerHTML = `Your key store is empty. <a href="#/keys">Generate a key</a> first.`;
      const cur = sel.value; sel.disabled = !state.keys.length;
      sel.innerHTML = state.keys.map((k) => `<option value="${esc(k.id)}">${esc(k.label)} — ${esc(k.id)}</option>`).join("");
      if (cur) api_.selectKey(cur);
    },
    applyPrefs() { const f = $(".confirm-field", el); if (f) f.hidden = !prefs.confirm; },
    clearSecrets() { pw.value = ""; if (pw2) pw2.value = ""; raw.value = ""; pw.dispatchEvent(new Event("input")); },
  };
  api_.applyPrefs();
  return api_;
}
const renderAllCredKeys = () => Object.values(creds).forEach((c) => c.renderKeys());

// ------------------------------------------------------------------ status / keystore
async function loadStatus() {
  try {
    const s = await api("GET", "/api/status");
    state.status = s; state.keystore = s.keystore;
    const pill = $("#sideStatus"), passed = s.self_test.passed;
    pill.className = "status-pill " + (passed ? "ok" : "bad");
    pill.lastElementChild.textContent = passed ? "Engine verified · ready" : "Engine self-test FAILED";
    $("#stSelf").textContent = passed ? "Passed" : "Failed";
    $("#stSelf").className = "stat-value " + (passed ? "ok" : "bad");
    $("#stSelfSub").textContent = `${Object.keys(s.self_test.checks).length} checks · NIST GCM vectors`;
    $("#stKdf").textContent = `PBKDF2-SHA256 · ${fmtNum(s.engine.iterations)} iterations`;
    $$("#feFolder, #fdFolder").forEach((e) => { e.textContent = s.output_dir; });
    renderKsIndicators();
  } catch (e) {
    const pill = $("#sideStatus"); pill.className = "status-pill bad"; pill.lastElementChild.textContent = "Service unreachable";
  }
}

function renderKsIndicators() {
  const ks = state.keystore, chip = $("#ksChip");
  chip.classList.toggle("unlocked", !!ks.unlocked);
  chip.innerHTML = icon(ks.unlocked ? "unlock" : "lock") + `<span>${ks.unlocked ? "Keys unlocked" : ks.exists ? "Keys locked" : "No key store"}</span>`;
  $("#stKs").textContent = ks.unlocked ? "Unlocked" : ks.exists ? "Locked" : "Not created";
  $("#stKs").className = "stat-value " + (ks.unlocked ? "ok" : ks.exists ? "" : "warn");
  $("#stKsSub").textContent = ks.unlocked ? `${ks.key_count} key${ks.key_count === 1 ? "" : "s"} · auto-lock ${ks.autolock_minutes} min` : ks.exists ? "Unlock to use stored keys" : "Create one in Key Manager";
}

async function refreshKeystore() {
  state.keystore = await api("GET", "/api/keystore");
  state.keys = state.keystore.unlocked ? (await api("GET", "/api/keys")).keys : [];
  renderKsIndicators(); renderAllCredKeys(); renderKeysPage();
}

// ------------------------------------------------------------------ activity
const OPS = {
  text_encrypt: ["Text encrypted", "lock"], text_decrypt: ["Text decrypted", "unlock"],
  file_encrypt: ["File encrypted", "file-lock"], file_decrypt: ["File decrypted", "file-open"],
  file_verify: ["Integrity verified", "shield"], keystore_create: ["Key store created", "key"],
  keystore_unlock: ["Key store unlocked", "unlock"], keystore_password: ["Key store password changed", "key"],
  key_generate: ["Key generated", "key"], key_import: ["Key imported", "upload"], key_export: ["Key exported", "download"],
  key_delete: ["Key deleted", "trash"],
};
const MODES = { password: "password", key: "stored key", raw: "raw key" };
async function loadActivity() {
  const ul = $("#activityList");
  try {
    const { entries, enabled } = await api("GET", "/api/activity");
    if (!entries.length) { ul.innerHTML = `<li class="empty">${enabled ? "No activity yet." : "Activity logging is disabled in Settings."}</li>`; return; }
    ul.innerHTML = entries.slice(0, 8).map((e) => {
      const [label, ic] = OPS[e.op] || [e.op, "info"]; const failed = e.status !== "ok";
      const sub = [failed ? "Failed" : null, e.mode ? MODES[e.mode] : null, e.bytes != null ? fmtBytes(e.bytes) : null, e.key_id ? `key ${e.key_id}` : null].filter(Boolean).join(" · ");
      return `<li><span class="a-ic ${failed ? "failed" : "ok"}">${icon(failed ? "alert" : ic)}</span><span class="a-main">${esc(label)}${failed ? " — failed" : ""}<div class="a-sub">${esc(sub)}</div></span><span class="a-time">${esc(ago(e.time))}</span></li>`;
    }).join("");
  } catch { ul.innerHTML = `<li class="empty">Activity unavailable.</li>`; }
}

// ------------------------------------------------------------------ router
const routes = ["dashboard", "text-encrypt", "text-decrypt", "file-encrypt", "file-decrypt", "keys", "settings"];
let currentRoute = null;
function route() {
  let r = (location.hash.replace(/^#\/?/, "") || "dashboard");
  if (!routes.includes(r)) r = "dashboard";
  if (currentRoute === "text-decrypt" && r !== currentRoute && prefs.autoHide) clearTextDecrypt(true);
  currentRoute = r;
  $$(".page").forEach((p) => p.classList.toggle("active", p.id === `page-${r}`));
  $$(".nav a").forEach((a) => a.classList.toggle("active", a.dataset.route === r));
  const page = $(`#page-${r}`); $("#pageTitle").textContent = page.dataset.title; document.title = `${page.dataset.title} · CIPHER`;
  closeNav(); window.scrollTo(0, 0);
  if (r === "dashboard") { loadStatus(); loadActivity(); }
  if (r === "keys" || r.includes("encrypt") || r.includes("decrypt")) refreshKeystore().catch(() => {});
  if (r === "settings") loadSettings();
}
const closeNav = () => { $("#sidebar").classList.remove("open"); $("#scrim").classList.remove("open"); };
$("#navOpen").addEventListener("click", () => { $("#sidebar").classList.add("open"); $("#scrim").classList.add("open"); });
$("#navClose").addEventListener("click", closeNav);
$("#scrim").addEventListener("click", closeNav);
$("#ksChip").addEventListener("click", () => { location.hash = "#/keys"; });

// ------------------------------------------------------------------ text encryption
(function textEncrypt() {
  const input = $("#teInput"), out = $("#teOutput"), err = $("#teErr"), btns = ["#teCopy", "#teExport", "#teExportTxt"].map((s) => $(s));
  const setOut = (v) => { out.value = v; btns.forEach((b) => { b.disabled = !v; }); $("#teBadge").hidden = !v; };
  input.addEventListener("input", () => { $("#teCount").textContent = `${fmtNum(input.value.length)} characters`; });
  $("#teBtn").addEventListener("click", (ev) => busy(ev.currentTarget, async () => {
    hide(err);
    try {
      const credential = creds.te.get();
      const r = await api("POST", "/api/text/encrypt", { text: input.value, credential });
      setOut(r.token);
      toast(`Encrypted ${fmtNum(input.value.length)} characters`);
    } catch (e) { setOut(""); showErr(err, e); }
  }));
  $("#teClear").addEventListener("click", () => { input.value = ""; setOut(""); hide(err); creds.te.clearSecrets(); input.dispatchEvent(new Event("input")); });
  $("#teCopy").addEventListener("click", () => copyText(out.value, "Encrypted text copied"));
  $("#teExport").addEventListener("click", () => saveBlob(new Blob([tokenToBytes(out.value)], { type: "application/octet-stream" }), "message.cipher"));
  $("#teExportTxt").addEventListener("click", () => saveBlob(new Blob([out.value + "\n"], { type: "text/plain" }), "message.cipher.txt"));
})();

// ------------------------------------------------------------------ text decryption
function clearTextDecrypt(onlyOutput = false) {
  $("#tdOutput").value = ""; $("#tdBadge").hidden = true;
  ["#tdCopy", "#tdSave", "#tdHide"].forEach((s) => { $(s).disabled = true; });
  if (!onlyOutput) { $("#tdInput").value = ""; $("#tdMeta").hidden = true; hide($("#tdErr")); creds.td.clearSecrets(); }
}
(function textDecrypt() {
  const input = $("#tdInput"), out = $("#tdOutput"), err = $("#tdErr"), meta = $("#tdMeta");
  let timer;
  const inspect = async () => {
    const v = input.value.trim();
    if (!v) { meta.hidden = true; return; }
    try {
      const i = await api("POST", "/api/text/inspect", { token: v });
      meta.textContent = describeHeader(i); meta.hidden = false; autoMode(creds.td, i);
    } catch (e) { meta.textContent = "⚠ " + e.message; meta.hidden = false; }
  };
  input.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(inspect, 300); });
  $("#tdFile").addEventListener("change", async (ev) => {
    const f = ev.target.files[0]; ev.target.value = ""; if (!f) return;
    if (f.size > 16 * 1024 * 1024) { showErr(err, new Error("That file is too large for text decryption. Use Decrypt File instead.")); return; }
    const bytes = new Uint8Array(await f.arrayBuffer());
    const isBin = bytes.length >= 6 && String.fromCharCode(...bytes.subarray(0, 6)) === "CIPHER";
    input.value = isBin ? "CIPHER1." + bytesToB64url(bytes) : new TextDecoder().decode(bytes).trim();
    hide(err); inspect(); toast(`Imported ${f.name}`);
  });
  $("#tdBtn").addEventListener("click", (ev) => busy(ev.currentTarget, async () => {
    hide(err); clearTextDecrypt(true);
    try {
      if (!input.value.trim()) throw new Error("Paste encrypted text or import a .cipher file first.");
      const credential = creds.td.get();
      const r = await api("POST", "/api/text/decrypt", { token: input.value, credential });
      out.value = r.text; $("#tdBadge").hidden = false;
      ["#tdCopy", "#tdSave", "#tdHide"].forEach((s) => { $(s).disabled = false; });
      toast("Decrypted and verified");
    } catch (e) { showErr(err, e); }
  }));
  $("#tdClear").addEventListener("click", () => clearTextDecrypt(false));
  $("#tdCopy").addEventListener("click", () => copyText(out.value, "Decrypted text copied"));
  $("#tdSave").addEventListener("click", () => saveBlob(new Blob([out.value], { type: "text/plain;charset=utf-8" }), "decrypted.txt"));
  $("#tdHide").addEventListener("click", () => clearTextDecrypt(true));
})();

function describeHeader(i) {
  const how = i.kdf === "PBKDF2-HMAC-SHA256" ? `password-protected (PBKDF2, ${fmtNum(i.iterations)} iterations)` : `raw key · Key ID ${i.key_id}`;
  return `CIPHER v${i.version} · ${i.algorithm} · ${how} · content: ${i.content}`;
}
function autoMode(cred, info) {
  if (info.kdf === "PBKDF2-HMAC-SHA256") cred.setMode("password");
  else if (cred.hasKey(info.key_id)) { cred.setMode("key"); cred.selectKey(info.key_id); }
  else cred.setMode("raw");
}

// ------------------------------------------------------------------ files
function dropZone(zone, inputEl, onFile) {
  inputEl.addEventListener("change", () => { if (inputEl.files[0]) onFile(inputEl.files[0]); });
  ["dragenter", "dragover"].forEach((t) => zone.addEventListener(t, (e) => { e.preventDefault(); zone.classList.add("over"); }));
  ["dragleave", "drop"].forEach((t) => zone.addEventListener(t, (e) => { e.preventDefault(); zone.classList.remove("over"); }));
  zone.addEventListener("drop", (e) => { const f = e.dataTransfer.files[0]; if (f) onFile(f); });
}
function progress(el, frac, label) {
  el.hidden = false; el.classList.toggle("indeterminate", frac == null);
  $(".bar", el).style.width = frac == null ? "" : `${Math.round(frac * 100)}%`;
  $(".progress-label", el).textContent = label;
}
function showResult(el, r, verb) {
  if (r.json) {
    el.innerHTML = `<div class="r-title">${icon("check")}${esc(verb)} and saved</div><p class="r-sub">${esc(r.json.filename)} · ${fmtBytes(r.json.bytes)}<br>${esc(r.json.directory)}</p>`;
  } else {
    const url = URL.createObjectURL(r.blob);
    el.innerHTML = `<div class="r-title">${icon("check")}${esc(verb)} successfully</div><p class="r-sub">${esc(r.filename)} · ${fmtBytes(r.blob.size)}</p><div class="actions"><a class="btn btn-secondary btn-small" href="${url}" download="${esc(r.filename)}">${icon("download")}Download again</a></div>`;
    saveBlob(r.blob, r.filename);
  }
  el.hidden = false;
}
function credForm(form, c) { Object.entries(c).forEach(([k, v]) => form.append(k, v)); }

(function fileEncrypt() {
  let file = null;
  const btn = $("#feBtn"), err = $("#feErr"), prog = $("#feProg"), res = $("#feResult");
  dropZone($("#feDrop"), $("#feFile"), (f) => {
    file = f; btn.disabled = false; $("#feDrop").classList.add("has");
    $("#feFileInfo").textContent = `${f.name} · ${fmtBytes(f.size)}`; hide(err, res);
  });
  btn.addEventListener("click", () => busy(btn, async () => {
    hide(err, res);
    try {
      const c = creds.fe.get();
      const form = new FormData(); form.append("file", file); credForm(form, c);
      form.append("destination", $("input[name=feDest]:checked").value);
      progress(prog, 0, "Uploading to local engine…");
      const r = await upload("/api/file/encrypt", form, (p) => p < 1 ? progress(prog, p, `Reading file… ${Math.round(p * 100)}%`) : progress(prog, null, "Encrypting with AES-256-GCM…"));
      prog.hidden = true; showResult(res, r, "Encrypted");
    } catch (e) { prog.hidden = true; showErr(err, e); }
  }));
})();

(function fileDecrypt() {
  let file = null;
  const btn = $("#fdBtn"), vbtn = $("#fdVerify"), err = $("#fdErr"), prog = $("#fdProg"), res = $("#fdResult"), meta = $("#fdMeta");
  dropZone($("#fdDrop"), $("#fdFile"), async (f) => {
    file = f; $("#fdDrop").classList.add("has"); hide(err, res, meta);
    $("#fdFileInfo").textContent = `${f.name} · ${fmtBytes(f.size)}`;
    const form = new FormData(); form.append("file", f.slice(0, 8192), f.name);
    try {
      const i = await api("POST", "/api/file/inspect", form);
      meta.innerHTML = [["Format", `CIPHER v${i.version}`], ["Algorithm", i.algorithm], ["Key derivation", i.kdf],
        i.iterations ? ["Iterations", fmtNum(i.iterations)] : ["Key ID", i.key_id], ["Content", i.content], ["Chunk size", fmtBytes(i.chunk_size)]]
        .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
      meta.hidden = false; autoMode(creds.fd, i); btn.disabled = vbtn.disabled = false;
      if (i.kdf !== "PBKDF2-HMAC-SHA256" && !creds.fd.hasKey(i.key_id))
        showOk(err, `This file needs the raw key with ID <code>${esc(i.key_id)}</code>. Unlock the key store or paste the key.`, "info");
    } catch (e) { btn.disabled = vbtn.disabled = true; showErr(err, e); }
  });
  const run = (verify) => async () => {
    hide(err, res);
    try {
      const c = creds.fd.get();
      const form = new FormData(); form.append("file", file); credForm(form, c);
      if (!verify) form.append("destination", $("input[name=fdDest]:checked").value);
      progress(prog, 0, "Uploading to local engine…");
      const r = await upload(verify ? "/api/file/verify" : "/api/file/decrypt", form,
        (p) => p < 1 ? progress(prog, p, `Reading file… ${Math.round(p * 100)}%`) : progress(prog, null, verify ? "Authenticating every chunk…" : "Authenticating & decrypting…"));
      prog.hidden = true;
      if (verify) showOk(err, `<b>Integrity verified.</b> ${esc(r.json.message)}`);
      else showResult(res, r, "Decrypted & verified");
    } catch (e) { prog.hidden = true; showErr(err, e); }
  };
  btn.addEventListener("click", () => busy(btn, run(false)));
  vbtn.addEventListener("click", () => busy(vbtn, run(true)));
})();

// ------------------------------------------------------------------ key manager
function renderKeysPage() {
  const ks = state.keystore, panel = $("#ksPanel");
  $("#ksTools").hidden = $("#ksKeysCard").hidden = !ks.unlocked;
  $("#rkStore").hidden = !ks.unlocked;
  if (!ks.exists) {
    panel.innerHTML = `<div class="ks-ic">${icon("key")}</div><div class="ks-text"><h2>Create your key store</h2><p>Stored keys are kept in an encrypted file protected by this password. It cannot be recovered if forgotten.</p></div>
      <div class="ks-form"><input type="password" class="input" id="ksPw" placeholder="Key store password (min. 8)" autocomplete="new-password"><input type="password" class="input" id="ksPw2" placeholder="Confirm password" autocomplete="new-password"><button class="btn btn-primary" id="ksCreate">${icon("plus")}Create</button></div>`;
    $("#ksCreate").onclick = (ev) => busy(ev.currentTarget, async () => {
      const a = $("#ksPw").value, b = $("#ksPw2").value;
      if (a.length < 8) return toast("Use at least 8 characters", true);
      if (a !== b) return toast("Passwords do not match", true);
      try { await api("POST", "/api/keystore/create", { password: a }); toast("Key store created and unlocked"); await refreshKeystore(); } catch (e) { toast(e.message, true); }
    });
  } else if (!ks.unlocked) {
    panel.innerHTML = `<div class="ks-ic">${icon("lock")}</div><div class="ks-text"><h2>Key store locked</h2><p>Enter the key store password to use, export or manage your keys.</p></div>
      <div class="ks-form"><input type="password" class="input" id="ksPw" placeholder="Key store password" autocomplete="current-password"><button class="btn btn-primary" id="ksUnlock">${icon("unlock")}Unlock</button></div>`;
    const go = (ev) => busy($("#ksUnlock"), async () => {
      try { await api("POST", "/api/keystore/unlock", { password: $("#ksPw").value }); toast("Key store unlocked"); await refreshKeystore(); }
      catch (e) { toast(e.code === "authentication_failed" ? "Incorrect key store password" : e.message, true); }
    });
    $("#ksUnlock").onclick = go; $("#ksPw").onkeydown = (e) => { if (e.key === "Enter") go(); };
  } else {
    panel.innerHTML = `<div class="ks-ic on">${icon("unlock")}</div><div class="ks-text"><h2>Key store unlocked</h2><p>${ks.key_count} key${ks.key_count === 1 ? "" : "s"} available · locks automatically after ${ks.autolock_minutes} minutes of inactivity.</p></div>
      <div class="ks-form"><button class="btn btn-secondary" id="ksLock">${icon("lock")}Lock now</button></div>`;
    $("#ksLock").onclick = async () => { await api("POST", "/api/keystore/lock"); toast("Key store locked"); refreshKeystore(); };
  }
  const body = $("#keysBody");
  $("#ksCount").textContent = ks.unlocked ? `${state.keys.length} total` : "";
  body.innerHTML = state.keys.length ? state.keys.map((k) => `<tr>
      <td><span class="kid">${esc(k.id)}</span></td><td>${esc(k.label)}</td><td class="muted">${esc(new Date(k.created * 1000).toLocaleString())}</td>
      <td class="right"><button class="btn btn-small btn-ghost" data-act="export" data-id="${esc(k.id)}">${icon("download")}Export</button>
      <button class="icon-btn" data-act="rename" data-id="${esc(k.id)}" title="Rename">${icon("text")}</button>
      <button class="icon-btn danger" data-act="delete" data-id="${esc(k.id)}" title="Delete">${icon("trash")}</button></td></tr>`).join("")
    : `<tr><td colspan="4" class="muted">No keys yet — generate or import one above.</td></tr>`;
}

$("#keysBody").addEventListener("click", async (ev) => {
  const b = ev.target.closest("button[data-act]"); if (!b) return;
  const id = b.dataset.id, key = state.keys.find((k) => k.id === id);
  try {
    if (b.dataset.act === "export") {
      const pw = await modal({ title: "Export key backup", ok: "Export",
        html: `<p>The backup file is encrypted with AES-256-GCM using this password. Keep the file and the password in different places.</p>
          <div class="field"><label>Backup password</label><input type="password" class="input" id="mx1" autocomplete="new-password"></div>
          <div class="field"><label>Confirm</label><input type="password" class="input" id="mx2" autocomplete="new-password"></div>`,
        validate: (m) => { const a = $("#mx1", m).value; if (a.length < 8) throw new Error("Use at least 8 characters."); if (a !== $("#mx2", m).value) throw new Error("Passwords do not match."); return a; } });
      if (!pw) return;
      const r = await api("POST", `/api/keys/${encodeURIComponent(id)}/export`, { password: pw }, { blob: true });
      saveBlob(r.blob, r.filename); toast("Key backup exported");
    } else if (b.dataset.act === "rename") {
      const label = await modal({ title: "Rename key", ok: "Save", html: `<div class="field"><label>Label</label><input class="input" id="mx1" maxlength="80" value="${esc(key.label)}"></div>`, validate: (m) => $("#mx1", m).value });
      if (label == null) return;
      await api("PATCH", `/api/keys/${encodeURIComponent(id)}`, { label }); toast("Key renamed"); refreshKeystore();
    } else if (b.dataset.act === "delete") {
      const ok = await modal({ title: "Delete key?", ok: "Delete permanently", danger: true,
        html: `<p>Anything encrypted with <span class="kid">${esc(id)}</span> (“${esc(key.label)}”) can never be decrypted again unless you have a backup of this key.</p>` });
      if (!ok) return;
      await api("DELETE", `/api/keys/${encodeURIComponent(id)}`); toast("Key deleted"); refreshKeystore();
    }
  } catch (e) { toast(e.message, true); }
});

$("#kgBtn").addEventListener("click", (ev) => busy(ev.currentTarget, async () => {
  try { const k = await api("POST", "/api/keys/generate", { label: $("#kgLabel").value }); $("#kgLabel").value = ""; toast(`Key ${k.id} generated`); await refreshKeystore(); }
  catch (e) { toast(e.message, true); }
}));
let importMode = "raw", importFile = null;
$$("#kiSeg button").forEach((b) => b.addEventListener("click", () => {
  importMode = b.dataset.v; $$("#kiSeg button").forEach((x) => x.classList.toggle("active", x === b));
  $("#kiRaw").hidden = importMode !== "raw"; $("#kiFileBox").hidden = importMode !== "file";
}));
$("#kiFile").addEventListener("change", (e) => { importFile = e.target.files[0] || null; $("#kiFileName").textContent = importFile ? importFile.name : "Choose file…"; });
$("#kiBtn").addEventListener("click", (ev) => busy(ev.currentTarget, async () => {
  try {
    let k;
    if (importMode === "raw") {
      if (!$("#kiKey").value.trim()) throw new Error("Paste a key to import.");
      k = await api("POST", "/api/keys/import", { key: $("#kiKey").value, label: $("#kiLabel").value || null });
    } else {
      if (!importFile) throw new Error("Choose a .cipherkey backup file.");
      const f = new FormData(); f.append("file", importFile); f.append("password", $("#kiPw").value);
      if ($("#kiLabel").value) f.append("label", $("#kiLabel").value);
      k = await api("POST", "/api/keys/import-file", f);
    }
    $("#kiKey").value = $("#kiPw").value = $("#kiLabel").value = ""; toast(`Key ${k.id} imported`); await refreshKeystore();
  } catch (e) { toast(e.code === "authentication_failed" ? "Wrong backup password or damaged backup file" : e.message, true); }
}));

// one-time raw key (generated in the browser by the Web Crypto CSPRNG)
let rawKey = null;
async function webKeyId(bytes) {
  const k = await crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode("CIPHER key identifier v1")));
  return hex(sig.subarray(0, 8));
}
$("#rkGen").addEventListener("click", async () => {
  const b = crypto.getRandomValues(new Uint8Array(32)); rawKey = hex(b);
  $("#rkOut").textContent = rawKey; $("#rkCopy").disabled = $("#rkStore").disabled = false;
  $("#rkId").textContent = `Key ID ${await webKeyId(b)} · 256 bits · not stored`;
});
$("#rkCopy").addEventListener("click", () => rawKey && copyText(rawKey, "Raw key copied"));
$("#rkStore").addEventListener("click", async () => {
  try { const k = await api("POST", "/api/keys/import", { key: rawKey, label: "One-time key" }); toast(`Key ${k.id} added to key store`); refreshKeystore(); }
  catch (e) { toast(e.message, true); }
});

// ------------------------------------------------------------------ settings
async function loadSettings() {
  try {
    const s = await api("GET", "/api/settings");
    $("#sIter").value = s.pbkdf2_iterations; $("#sChunk").value = String(s.chunk_size_kib);
    $("#sAutolock").value = s.keystore_autolock_minutes; $("#sOut").value = s.output_dir;
    $("#sOutEff").textContent = `Currently: ${s.effective_output_dir}`;
    $("#sLog").checked = s.activity_log_enabled; $("#sLogLimit").value = s.activity_log_limit;
    const st = state.status || await api("GET", "/api/status");
    $("#sInfo").innerHTML = [["Version", st.version], ["Self-test", st.self_test.passed ? "passed" : "FAILED"], ["Data folder", st.data_dir], ["Listening on", location.host]]
      .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
  } catch (e) { toast(e.message, true); }
  $("#pClip").value = prefs.clip; $("#pDest").value = prefs.dest; $("#pConfirm").checked = prefs.confirm; $("#pAutoHide").checked = prefs.autoHide;
  loadFiles();
}
async function loadFiles() {
  const ul = $("#sFiles");
  try {
    const { files } = await api("GET", "/api/storage");
    ul.innerHTML = files.length ? files.map((f) => `<li><svg><use href="#i-file-lock"/></svg><span class="f-name" title="${esc(f.name)}">${esc(f.name)}</span><span class="f-size">${fmtBytes(f.bytes)}</span>
      <button class="icon-btn" data-dl="${esc(f.name)}" title="Download">${icon("download")}</button><button class="icon-btn danger" data-rm="${esc(f.name)}" title="Delete">${icon("trash")}</button></li>`).join("")
      : `<li class="empty">No files in the output folder.</li>`;
  } catch (e) { ul.innerHTML = `<li class="empty">${esc(e.message)}</li>`; }
}
$("#sFiles").addEventListener("click", async (ev) => {
  const dl = ev.target.closest("[data-dl]"), rm = ev.target.closest("[data-rm]");
  try {
    if (dl) { const r = await api("GET", `/api/storage/files/${encodeURIComponent(dl.dataset.dl)}`, undefined, { blob: true }); saveBlob(r.blob, r.filename); }
    if (rm) {
      if (!await modal({ title: "Delete file?", ok: "Delete", danger: true, html: `<p>Permanently delete <b>${esc(rm.dataset.rm)}</b> from the output folder?</p>` })) return;
      await api("DELETE", `/api/storage/files/${encodeURIComponent(rm.dataset.rm)}`); toast("File deleted"); loadFiles();
    }
  } catch (e) { toast(e.message, true); }
});
$("#sRefresh").addEventListener("click", loadFiles);
$("#sSaveCrypto").addEventListener("click", (ev) => busy(ev.currentTarget, async () => {
  try {
    await api("PUT", "/api/settings", { pbkdf2_iterations: Number($("#sIter").value), chunk_size_kib: Number($("#sChunk").value), keystore_autolock_minutes: Number($("#sAutolock").value) });
    toast("Encryption settings saved"); state.status = null; loadStatus(); loadSettings();
  } catch (e) { toast(e.message, true); }
}));
$("#sSaveStorage").addEventListener("click", (ev) => busy(ev.currentTarget, async () => {
  try {
    await api("PUT", "/api/settings", { output_dir: $("#sOut").value, activity_log_enabled: $("#sLog").checked, activity_log_limit: Number($("#sLogLimit").value) });
    toast("Storage settings saved"); state.status = null; await loadStatus(); loadSettings();
  } catch (e) { toast(e.message, true); }
}));
$("#sClearLog").addEventListener("click", async () => {
  if (!await modal({ title: "Clear activity log?", ok: "Clear", danger: true, html: "<p>This removes all recorded activity entries.</p>" })) return;
  await api("DELETE", "/api/activity"); toast("Activity cleared");
});
$("#pSave").addEventListener("click", () => {
  prefs.clip = $("#pClip").value; prefs.dest = $("#pDest").value; prefs.confirm = $("#pConfirm").checked; prefs.autoHide = $("#pAutoHide").checked;
  savePrefs(); applyPrefs(); toast("Preferences saved");
});
$("#cpBtn").addEventListener("click", (ev) => busy(ev.currentTarget, async () => {
  try {
    await api("POST", "/api/keystore/password", { current_password: $("#cpOld").value, new_password: $("#cpNew").value });
    $("#cpOld").value = $("#cpNew").value = ""; toast("Key store password changed");
  } catch (e) { toast(e.code === "authentication_failed" ? "Current password is incorrect" : e.message, true); }
}));
function applyPrefs() {
  Object.values(creds).forEach((c) => c.applyPrefs());
  $$(`input[name=feDest][value=${prefs.dest}], input[name=fdDest][value=${prefs.dest}]`).forEach((r) => { r.checked = true; });
}

// ------------------------------------------------------------------ boot
$$(".cred").forEach((el) => { creds[el.dataset.cred] = makeCred(el); });
applyPrefs();
window.addEventListener("hashchange", route);
loadStatus().then(() => refreshKeystore().catch(() => {}));
route();
setInterval(() => { if (document.visibilityState === "visible") api("GET", "/api/keystore").then((k) => { if (k.unlocked !== state.keystore.unlocked) refreshKeystore(); }).catch(() => {}); }, 30_000);
