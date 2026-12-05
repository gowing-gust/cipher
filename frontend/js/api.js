// Thin client for the local CIPHER API (/api/v1). It performs NO cryptography itself:
// every encryption, decryption and key operation is done by the verified Python backend.

export class ApiError extends Error {
  constructor(message, code, status) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

const OFFLINE = "Cannot reach the CIPHER engine. It may have been closed. Start CIPHER again and reload this page.";
const HEADERS = { "X-Cipher-Client": "1" };
const listeners = new Set();
let online = true;

/** Subscribe to connectivity changes: fn(isOnline). */
export function onConnectivity(fn) { listeners.add(fn); return () => listeners.delete(fn); }
function setOnline(v) {
  if (v !== online) { online = v; listeners.forEach((fn) => fn(v)); }
}

function parseEnvelope(status, text) {
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  if (body && body.ok === true) return body.data;
  const err = body && body.ok === false && body.error ? body.error : null;
  if (status === 401) throw new ApiError(err?.message || "This browser session is not authorised. Open the link printed when CIPHER started.", err?.code || "unauthorized", 401);
  throw new ApiError(err?.message || `The request failed (HTTP ${status}).`, err?.code || "http_error", status);
}

/** JSON request. Resolves with the envelope's `data`, rejects with ApiError. Never resolves on failure. */
export async function request(method, path, body, { signal } = {}) {
  const opts = { method, headers: { ...HEADERS }, signal, credentials: "same-origin", cache: "no-store" };
  if (body instanceof FormData) opts.body = body;
  else if (body !== undefined) { opts.body = JSON.stringify(body); opts.headers["Content-Type"] = "application/json"; }
  let res;
  try { res = await fetch(path, opts); } catch (e) {
    if (e?.name === "AbortError") throw new ApiError("The request was cancelled.", "aborted", 0);
    setOnline(false);
    throw new ApiError(OFFLINE, "offline", 0);
  }
  setOnline(true);
  return parseEnvelope(res.status, await res.text());
}

export const get = (p, o) => request("GET", p, undefined, o);
export const post = (p, b, o) => request("POST", p, b ?? {}, o);
export const put = (p, b) => request("PUT", p, b);
export const patch = (p, b) => request("PATCH", p, b);
export const del = (p) => request("DELETE", p);

/** POST that returns a binary attachment (used only for small key backups). */
export async function postForBlob(path, body) {
  let res;
  try {
    res = await fetch(path, { method: "POST", headers: { ...HEADERS, "Content-Type": "application/json" },
      body: JSON.stringify(body), credentials: "same-origin", cache: "no-store" });
  } catch { setOnline(false); throw new ApiError(OFFLINE, "offline", 0); }
  if (!res.ok) parseEnvelope(res.status, await res.text());
  const cd = res.headers.get("Content-Disposition") || "";
  const m = /filename="([^"]+)"/.exec(cd);
  return { blob: await res.blob(), filename: m ? m[1] : "download.bin" };
}

/**
 * Stream a File to the backend's private upload area with progress.
 * Returns { promise, abort }. The file is sent as the raw request body (no multipart),
 * so even multi-gigabyte files are never held in memory by the browser or the server.
 */
export function uploadFile(file, onProgress) {
  const xhr = new XMLHttpRequest();
  const promise = new Promise((resolve, reject) => {
    xhr.open("POST", `/api/v1/uploads?name=${encodeURIComponent(file.name || "file")}`);
    xhr.setRequestHeader("X-Cipher-Client", "1");
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = (e) => { if (e.lengthComputable) onProgress?.(e.loaded, e.total); };
    xhr.onerror = () => { setOnline(false); reject(new ApiError(OFFLINE, "offline", 0)); };
    xhr.onabort = () => reject(new ApiError("The upload was cancelled. Nothing was kept.", "aborted", 0));
    xhr.onload = () => {
      setOnline(true);
      try { resolve(parseEnvelope(xhr.status, xhr.responseText)); } catch (e) { reject(e); }
    };
    xhr.send(file);
  });
  return { promise, abort: () => xhr.abort() };
}

/** Heartbeat: polls /status and notifies connectivity listeners. */
export function startHeartbeat(intervalMs = 5000) {
  const beat = async () => {
    try { await get("/api/v1/status"); } catch { /* setOnline already handled */ }
  };
  return setInterval(beat, intervalMs);
}

export function isOnline() { return online; }

/** GET that returns an attachment (audit JSON/PDF reports). */
export async function getBlob(path) {
  let res;
  try { res = await fetch(path, { headers: { ...HEADERS }, credentials: "same-origin", cache: "no-store" }); } catch { setOnline(false); throw new ApiError(OFFLINE, "offline", 0); }
  if (!res.ok) parseEnvelope(res.status, await res.text());
  const m = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "");
  return { blob: await res.blob(), filename: m ? m[1] : "download.bin" };
}
