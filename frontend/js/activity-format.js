// Human-readable labels for activity-log entries (shared by the Home page and the Activity history page).
// Entries contain only metadata: operation, status, mode, size, duration, key ID. Never content, names or secrets.
import { esc, ago, fmtBytes } from "./ui.js";

export const OPS = {
  text_encrypt: "Encrypted text", text_decrypt: "Decrypted text", file_encrypt: "Encrypted a file", file_decrypt: "Decrypted a file",
  file_verify: "Verified a file", file_reencrypt: "Re-encrypted a file", key_generate: "Generated a stored key",
  key_generate_onetime: "Generated a one-time key", key_import: "Imported a key", key_export: "Exported a key backup",
  key_delete: "Deleted a key", key_rotate: "Rotated a key", keystore_create: "Created the key store",
  keystore_unlock: "Unlocked the key store", keystore_password: "Changed the key store password",
  keystore_backup: "Backed up all keys", keystore_restore: "Restored keys from a backup",
};
const MODES = { password: "password", key: "stored key", raw: "raw key" };

export const opCategory = (op) => (op.startsWith("text_") ? "text" : op.startsWith("file_") ? "file" : "keys");
export const modeLabel = (m) => (m || "").split("->").map((x) => MODES[x] || x).join(" → ");

export function entryHtml(e, { full = false } = {}) {
  const sub = [ago(e.time)];
  if (full) sub[0] = `${new Date(e.time * 1000).toLocaleString()} (${ago(e.time)})`;
  if (e.mode) sub.push(modeLabel(e.mode));
  if (e.bytes != null) sub.push(fmtBytes(e.bytes));
  if (e.duration_ms != null) sub.push(`${e.duration_ms} ms`);
  if (full && e.key_id) sub.push(`key ${e.key_id}`);
  if (full && e.detail) sub.push(e.detail);
  return `<li><span class="dot ${e.status === "ok" ? "ok" : "danger"}"></span>
    <div class="li-body"><div class="li-title">${esc(OPS[e.op] || e.op)}${e.status === "ok" ? "" : ` (${esc(e.status)})`}</div>
    <div class="li-sub">${sub.map(esc).join(" · ")}</div></div></li>`;
}
