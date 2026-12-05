import { icon } from "../ui.js";
import { startOnboarding } from "../onboarding.js";

export const title = "Help & glossary";

const TERMS = [
  ["Encryption", "Scrambling data so that it can only be read with the right password or key. Without it, encrypted data looks like random characters."],
  ["Decryption", "Turning encrypted data back into the original, using the same password or key that encrypted it."],
  ["Password", "Something you choose and remember. CIPHER turns it into an encryption key using Argon2id. Longer passwords are much harder to guess."],
  ["Key", "A random 256-bit secret (shown as 64 characters). It cannot be guessed, but it cannot be remembered either, so it must be stored safely."],
  ["Key store", "CIPHER's encrypted file that keeps your keys, protected by one password. Unlock it to use stored keys."],
  ["Key ID", "A short, non-secret fingerprint (16 characters) that tells you which key was used. It does not reveal the key."],
  ["Backup (.cipherkey)", "A file containing one key, or all keys, encrypted with a backup password. Use it to restore keys on another computer."],
  ["AES-256-GCM", "The encryption method CIPHER uses. It is a widely used standard that also detects any change to the encrypted data."],
  ["Authentication", "The check that proves encrypted data has not been changed and that the password or key is right. CIPHER shows nothing if it fails."],
  ["Argon2id", "The method CIPHER uses to turn a password into a key. Each guess needs a lot of time and memory (64 MiB by default), which makes guessing many passwords very slow, even on specialised hardware."],
  ["PBKDF2", "An older password method used by CIPHER 2.0. Files made with it still open. It can be chosen in Security settings for compatibility with CIPHER 2.0."],
  ["Key rotation", "Replacing a key with a new one. The old key is kept as \"retired\": it can still decrypt old files but is not used for new ones. Re-encrypt files to move them to the new key."],
  ["Salt and nonce", "Random values created for every encryption. They make each result unique, even for the same text and password."],
  ["CIPHER1. token", "The text form of encrypted data. Everything from CIPHER1. to the last character is needed to decrypt it."],
];

const FAQ = [
  ["I forgot my password. Can it be recovered?", "No. CIPHER has no back door and no recovery service; the password is the only way to decrypt the data. This is what keeps your data safe from others, but it also means a lost password means lost data."],
  ["Decryption says it failed. What can I do?", "Check that the password is exactly right (Caps Lock, keyboard layout), that you copied all of the encrypted text, and that the file was not damaged or only partly downloaded. If the data was modified, CIPHER deliberately refuses to decrypt it."],
  ["Should I use a password or a key?", "Use a password for things you need to open anywhere from memory. Use a key (from the key store) when you want maximum strength and can keep a backup of the key file safely."],
  ["Is my original file deleted when I encrypt it?", "No. CIPHER never modifies or deletes the original. After you have checked that the encrypted copy decrypts correctly, you can delete the original yourself (your system's normal deletion may leave recoverable traces on disk)."],
  ["Where do my files go?", "Either your browser's downloads location, or CIPHER's output folder (see Application settings). The dashboard lists files in the output folder."],
  ["Does CIPHER send anything over the internet?", "No. It runs only on this computer, listens only on 127.0.0.1 and makes no network connections."],
  ["The page says the engine is not responding.", "The CIPHER program was closed or stopped. Start it again with start.sh (macOS/Linux) or start.bat (Windows), then open the link it prints."],
  ["How do I move my keys to another computer?", "In Key management, choose Back up all keys, copy the .cipherkey file, and use Restore backup on the other computer."],
];

export function render(root) {
  root.innerHTML = `
  <div class="stack">
    <section class="card" aria-labelledby="h-start"><div class="card-head"><h2 id="h-start">${icon("spark")}Getting started</h2>
      <button class="btn btn-primary btn-sm" type="button" data-tour>Start the guided tour</button></div>
      <ol class="small">
        <li><strong>Encrypt text:</strong> open <a href="#/text-encrypt">Encrypt text</a>, type a message, choose a password, select <em>Encrypt text</em>, then copy the result.</li>
        <li><strong>Decrypt text:</strong> open <a href="#/text-decrypt">Decrypt text</a>, paste the <code>CIPHER1.</code> text, enter the same password.</li>
        <li><strong>Encrypt a file:</strong> open <a href="#/file-encrypt">Encrypt files</a>, drop a file, choose a password or key, select <em>Encrypt file</em>, then download it.</li>
        <li><strong>Back up keys:</strong> in <a href="#/keys">Key management</a>, choose <em>Back up all keys</em> and keep the file somewhere safe.</li>
      </ol></section>

    <section aria-labelledby="h-gl"><h2 id="h-gl" class="sr-only">Glossary</h2>
      <div class="glossary">${TERMS.map(([t, d]) => `<div><h3>${t}</h3><p>${d}</p></div>`).join("")}</div></section>

    <div class="protect">
      <section class="card" aria-labelledby="h-yes"><div class="card-head"><h2 id="h-yes">${icon("shield")}What CIPHER protects against</h2></div>
        <ul class="small"><li>Someone who obtains your encrypted files or text (a lost USB drive, a stolen backup, a cloud folder) but not your password or key.</li>
          <li>Undetected changes: modified or corrupted encrypted data is refused instead of silently producing wrong output.</li>
          <li>Password guessing, slowed down by Argon2id — as long as the password is long and not reused.</li>
          <li>Other websites in your browser using CIPHER, and (with the session token) other user accounts on this computer.</li></ul></section>
      <section class="card" aria-labelledby="h-no"><div class="card-head"><h2 id="h-no">${icon("alert")}What it cannot protect against</h2></div>
        <ul class="small"><li>Anyone who can use this computer while CIPHER or your files are unlocked, or who sees decrypted content.</li>
          <li>Malware, keyloggers or an attacker who already controls your computer or account.</li>
          <li>Weak, reused or written-down passwords, and lost passwords or keys (nothing can be recovered).</li>
          <li>Unencrypted copies: the original file, temporary copies other programs made, the clipboard, or deleted-file remnants on disk.</li>
          <li>Information visible from outside, such as the approximate size of encrypted data and when it was created.</li></ul>
        <p class="small muted">CIPHER is not "unbreakable" and has not been independently audited. See <code>documentation/SECURITY.md</code>.</p></section>
    </div>

    <section class="card" aria-labelledby="h-faq"><div class="card-head"><h2 id="h-faq">${icon("help")}Questions and troubleshooting</h2></div>
      ${FAQ.map(([q, a]) => `<details class="faq"><summary>${q}</summary><div>${a}</div></details>`).join("")}</section>
  </div>`;
  root.querySelector("[data-tour]").addEventListener("click", () => startOnboarding());
}
