import { get } from "../api.js";
import { renderMarkdown } from "../markdown.js";
import { $, esc, icon, errorNotice } from "../ui.js";

export const title = "About & documentation";

export function render(root) {
  const params = new URLSearchParams((location.hash.split("?")[1] || "").split("#")[0]);
  root.innerHTML = `
  <div class="grid grid-docs">
    <div class="stack">
      <section class="card" aria-labelledby="ab-h"><div class="card-head"><h2 id="ab-h">${icon("info")}About CIPHER</h2></div>
        <div data-about><div class="empty">Loading…</div></div>
        <div class="btn-row"><a class="btn btn-ghost btn-sm" href="#/help">${icon("help")}Help &amp; glossary</a>
          <a class="btn btn-ghost btn-sm" href="/api/docs" target="_blank" rel="noopener">Interactive API reference</a></div>
      </section>
      <nav class="card" aria-labelledby="ab-d"><div class="card-head"><h2 id="ab-d">${icon("text")}Documentation</h2></div>
        <ul class="doc-list" data-docs><li class="hint">Loading…</li></ul>
        <p class="hint">These documents are bundled with this copy of CIPHER and shown without any network access.</p>
      </nav>
    </div>
    <article class="card doc" aria-live="polite" data-doc-view><div class="empty">Choose a document.</div></article>
  </div>`;
  const view = $("[data-doc-view]", root);
  const list = $("[data-docs]", root);
  let docs = [];

  let current = null;
  const resolve = (href) => {
    const [file, anchor] = href.split("#");
    const name = file.split("/").pop();
    if (!name) return anchor ? { slug: current, anchor } : null;
    const d = docs.find((x) => x.file === name && x.available);
    return d ? { slug: d.slug, anchor } : null;
  };

  async function open(slug, anchor) {
    current = slug;
    list.querySelectorAll("a[data-slug]").forEach((a) => {
      if (a.dataset.slug === slug) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    view.innerHTML = `<div class="empty">Loading…</div>`;
    try {
      const page = await get(`/api/v1/docs/page/${encodeURIComponent(slug)}`);
      view.innerHTML = `<div class="md">${renderMarkdown(page.markdown, resolve)}</div>`;
      view.querySelectorAll("a[data-doc]").forEach((a) => a.addEventListener("click", (e) => {
        e.preventDefault();
        const href = a.getAttribute("href");
        const anc = decodeURIComponent(href.split("#")[2] || "");
        history.replaceState(null, "", href);
        if (a.dataset.doc === current) {
          if (anc) view.querySelector(`#${CSS.escape(anc)}`)?.scrollIntoView();
        } else open(a.dataset.doc, anc);
      }));
      if (anchor) view.querySelector(`#${CSS.escape(anchor)}`)?.scrollIntoView();
      else view.scrollIntoView({ block: "nearest" });
    } catch (e) { view.innerHTML = errorNotice(e); }
  }

  (async () => {
    try {
      docs = (await get("/api/v1/docs/index")).docs;
      list.innerHTML = docs.map((d) => d.available ?
        `<li><a href="#/about?doc=${esc(d.slug)}" data-slug="${esc(d.slug)}">${esc(d.title)}</a></li>` :
        `<li class="hint">${esc(d.title)} (not included in this build)</li>`).join("");
      list.querySelectorAll("a[data-slug]").forEach((a) => a.addEventListener("click", (e) => {
        e.preventDefault();
        history.replaceState(null, "", a.getAttribute("href"));
        open(a.dataset.slug);
      }));
      const first = params.get("doc") || "user-guide";
      const start = docs.find((d) => d.slug === first && d.available) || docs.find((d) => d.available);
      if (start) open(start.slug); else view.innerHTML = `<div class="empty">No documentation is bundled with this build.</div>`;
    } catch (e) { list.innerHTML = `<li>${errorNotice(e)}</li>`; }
  })();

  (async () => {
    const box = $("[data-about]", root);
    try {
      const a = await get("/api/v1/about");
      const deps = Object.entries(a.dependencies).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v ? esc(v) : "<span class='chip danger'>missing</span>"}</dd>`).join("");
      box.innerHTML = `<dl class="kv"><dt>Version</dt><dd>CIPHER ${esc(a.version)} (${esc(a.license)} licence)</dd>
        <dt>Build</dt><dd>${a.frozen ? "Packaged application" : "Running from source"}</dd>
        <dt>Python</dt><dd>${esc(a.python)}</dd><dt>Platform</dt><dd>${esc(a.platform)}</dd><dt>OpenSSL</dt><dd>${esc(a.openssl)}</dd>
        <dt>Data folder</dt><dd class="break">${esc(a.paths.data)}</dd><dt>Log file</dt><dd class="break">${esc(a.paths.log_file || "disabled")}</dd>${deps}</dl>
        <p class="hint">CIPHER is a standalone application. It uses the open-source libraries listed above, runs entirely on this computer and makes no network connections. It has not been independently audited.</p>`;
    } catch (e) { box.innerHTML = errorNotice(e); }
  })();
}
