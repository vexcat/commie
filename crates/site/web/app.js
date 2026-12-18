// Search, over static index files (see crates/site/src/lib.rs). Pages themselves come from the worker.
import { esc, normGuid, reader, renderResults, urlOf } from './common.js';

const { file, required, meta, entity, byName, byGuid } = reader(path => fetch('/data/' + path));

function toHex(s) { return [...new TextEncoder().encode(s)].map(b => b.toString(16).padStart(2, '0')).join(''); }

async function catalog(nid) {
  const m = await meta();
  const chunk = await required(`c/${Math.floor(nid / m.catalog_chunk)}.json.gz`);
  return chunk[nid % m.catalog_chunk];
}

async function postings(tri) {
  const shard = await file(`t/${toHex([...tri].slice(0, 2).join(''))}.json.gz`) || {};
  if (!Object.hasOwn(shard, tri)) return [];
  let acc = 0;
  return shard[tri].map(x => (acc += x));
}

const GUID_RE = /^\{?[0-9a-f]{8}(-[0-9a-f]{0,4}){0,4}[0-9a-f-]*\}?$/i;
async function search(q) {
  q = q.trim();
  if (!q) return [];
  if (GUID_RE.test(q) && q.replace(/[^0-9a-f]/gi, '').length >= 8) {
    const out = [];
    for (const [g, ids] of await byGuid(normGuid(q))) for (const id of ids) {
      const e = await entity(id);
      out.push({ name: e.name, kind: e.kind, url: `/g/${g}` });
    }
    return out;
  }
  const lc = q.toLowerCase();
  const chars = [...lc];
  if (chars.length < 3) {
    const ids = await byName(q);
    return Promise.all(ids.map(async id => { const e = await entity(id); return { name: e.name, kind: e.kind, url: urlOf(e) }; }));
  }
  const tris = new Set();
  for (let i = 0; i + 3 <= chars.length; i++) tris.add(chars.slice(i, i + 3).join(''));
  const lists = await Promise.all([...tris].map(postings));
  lists.sort((a, b) => a.length - b.length);
  let cand = lists[0] || [];
  for (const l of lists.slice(1)) {
    const s = new Set(l);
    cand = cand.filter(x => s.has(x));
    if (!cand.length) break;
  }
  // Name ids are ordered by (length, name), so earlier = shorter = better.
  const out = [];
  for (let i = 0; i < cand.length && out.length < 200; i += 64) {
    const rows = await Promise.all(cand.slice(i, i + 64).map(catalog));
    for (const [name, kind, url] of rows) if (name.toLowerCase().includes(lc)) out.push({ name, kind, url });
  }
  const rank = r => { const n = r.name.toLowerCase(); return n === lc ? 0 : n.startsWith(lc) ? 1 : n.includes('::' + lc) || n.endsWith('.' + lc) ? 2 : 3; };
  return out.map((r, i) => [rank(r), i, r]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(x => x[2]).slice(0, 100);
}

// ---------------------------------------------------------------- page

const main = document.getElementById('main');
const box = document.getElementById('q');
const param = () => new URLSearchParams(location.search).get('q') || '';
// What to show results for. (The worker's "not found" pages name something to search for.)
const query = () => param() || main.dataset.search || '';

// The page as the worker sent it, for when the search is cleared. (On /?q= that is the home page.)
const page = { url: param() ? '/' : location.pathname, title: document.title, html: main.innerHTML };
let shown = '';

async function show() {
  const q = query();
  if (q === shown) return;
  shown = q;
  let html = page.html;
  if (q) {
    try {
      html = renderResults(await search(q), q);
    } catch (err) {
      html = `<p class="err">${esc(err.message)}</p>`;
    }
    // Something else was asked for meanwhile.
    if (q !== shown) return;
  }
  document.title = q ? `Search: ${q}` : page.title;
  main.innerHTML = html;
  main.hidden = false;
}

let timer;
box.addEventListener('input', () => {
  clearTimeout(timer);
  timer = setTimeout(() => {
    const q = box.value.trim();
    // One history entry for the whole search, after the page it was started from.
    history[param() ? 'replaceState' : 'pushState'](null, '', q ? `/?q=${encodeURIComponent(q)}` : page.url);
    show();
  }, 150);
});
// execCommand rather than navigator.clipboard, which needs a secure context and isn't everywhere.
function copy(text) {
  const t = document.createElement('textarea');
  t.value = text;
  t.setAttribute('readonly', '');  // No on-screen keyboard on phones.
  t.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;';
  const focused = document.activeElement;
  document.body.appendChild(t);
  t.select();
  t.setSelectionRange(0, text.length);  // iOS
  let ok = false;
  try { ok = document.execCommand('copy'); } catch {}
  t.remove();
  if (focused) focused.focus();
  return ok;
}
let copiedTimer;
document.addEventListener('click', ev => {
  const c = ev.target.closest('[data-copy]');
  if (!c) return;
  const ok = copy(c.dataset.copy);
  const status = c.parentElement.querySelector('.copied');
  if (!status) return;
  status.textContent = ok ? 'Copied' : 'Couldn\u2019t copy';
  clearTimeout(copiedTimer);
  copiedTimer = setTimeout(() => { status.textContent = ''; }, 1500);
});
window.addEventListener('popstate', () => { box.value = param(); show(); });
if (query()) box.value = query();
show();
