// Search as you type, and copy buttons. Pages, and the first results of /?q=, come from the worker.
import { esc, reader, renderResults } from './common.js';

// Where searching happens: 'worker' asks it (/search.json); 'local' runs search.js here, over the index
// files in /data/, which the worker keeps serving.
const SEARCH = 'worker';

let local;
async function search(q) {
  if (SEARCH === 'local') {
    local ||= import('./search.js').then(({ searcher }) => searcher(reader(path => fetch('/data/' + path))));
    return (await local)(q);
  }
  const r = await fetch('/search.json?q=' + encodeURIComponent(q));
  if (!r.ok) throw new Error(`Search failed (${r.status}).`);
  return r.json();
}

// ---------------------------------------------------------------- page

const main = document.getElementById('main');
const box = document.getElementById('q');
const param = () => (new URLSearchParams(location.search).get('q') || '').trim();
// What to show results for. (The worker's "not found" pages name something to search for.)
const query = () => param() || main.dataset.search || '';

// The page, for when the search is cleared. When the worker sent results, it is under them (on /?q=, the
// home page).
const under = document.getElementById('page');
const page = { url: param() ? '/' : location.pathname, title: under ? under.dataset.title : document.title,
  html: under ? under.innerHTML : main.innerHTML };
// What the worker sent results for.
let shown = main.dataset.search || '';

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
// The results are already there as you type; without this script, the form asks the worker.
box.form.addEventListener('submit', ev => ev.preventDefault());
window.addEventListener('popstate', () => { box.value = param(); show(); });
if (query()) box.value = query();
show();
