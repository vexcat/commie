// What the worker's pages and search (worker/, search.js) and the browser (app.js) share: reading data
// files, looking items up, and listing them. Data layout: see crates/site/src/lib.rs.

export function esc(s) { return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function fnv1a(s) {
  let h = 0x811c9dc5;
  for (const b of new TextEncoder().encode(s)) { h ^= b; h = Math.imul(h, 0x01000193) >>> 0; }
  return h;
}

const shard = s => (fnv1a(s) & 0xff).toString(16).padStart(2, '0');

// Lookups over data files. fetchFile(path) gives the Response for a path under /data/.
// Files read with file() are kept for as long as the returned object is.
export function reader(fetchFile) {
  const cache = new Map();

  // A data file as it is stored (usually gzip'd); null if there is no such file. Any other failure throws.
  async function load(path) {
    const r = await fetchFile(path);
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    return new Uint8Array(await r.arrayBuffer());
  }

  // The JSON of what load() gave.
  async function parse(buf) {
    if (buf === null) return null;
    // Assets are stored gzip'd; a server may already have decoded them.
    if (buf[0] === 0x1f && buf[1] === 0x8b) {
      const s = new Blob([buf]).stream().pipeThrough(new DecompressionStream('gzip'));
      buf = new Uint8Array(await new Response(s).arrayBuffer());
    }
    return JSON.parse(new TextDecoder().decode(buf));
  }

  // A data file's JSON; null if there is no such file. Any other failure throws.
  function file(path) {
    if (cache.has(path)) return cache.get(path);
    const p = load(path).then(parse);
    cache.set(path, p);
    p.catch(() => cache.delete(path));
    return p;
  }

  async function required(path) {
    const v = await file(path);
    if (v === null) throw new Error(`${path} is missing`);
    return v;
  }

  const meta = () => required('meta.json');

  async function entity(id) {
    const starts = (await meta()).batch_starts;
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= id) lo = mid; else hi = mid - 1; }
    return (await required(`e/${lo}.json.gz`))[id - starts[lo]];
  }

  // Ids of the items with this name or alias, in any case.
  async function byName(name) {
    const lc = name.toLowerCase();
    const m = await file(`n/${shard(lc)}.json.gz`) || {};
    return Object.hasOwn(m, lc) ? m[lc] : [];
  }

  // [GUID, ids] of every GUID starting with g (normalized, at least two digits).
  async function byGuid(g) {
    const m = await file(`g/${g.slice(0, 2)}.json.gz`) || {};
    return Object.entries(m).filter(([k]) => k.startsWith(g));
  }

  // Id of an implementation: a class of a file (component/version/path), by the last part of its URL.
  async function byPlace(path, key) {
    const m = await file(`i/${shard(path)}.json.gz`) || {};
    return Object.hasOwn(m, path) && Object.hasOwn(m[path], key) ? m[path][key] : null;
  }

  return { load, parse, file, required, meta, entity, byName, byGuid, byPlace };
}

// GUIDs as the data has them: lowercase, no braces.
export const normGuid = g => g.toLowerCase().replace(/[{}]/g, '');

// Canonical page URL of an item (mirrors href() in src/lib.rs and url_escape() in src/output.rs).
export const urlOf = e => e.guid ? `/g/${e.guid}`
  : `/winrt/${encodeURIComponent(e.name).replace(/%3A/g, ':').replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase())}`;

// A list of { name, kind, url }.
export function renderResults(rs, q) {
  if (!rs.length) return `<p>No results for <b>${esc(q)}</b>.</p>`;
  // GUIDs first, in a column of their own; WinRT types without one leave it empty.
  const guid = r => (r.url.match(/^\/g\/([0-9a-f-]{36})/) || [])[1] || '';
  return `<ul class="results">${rs.map(r =>
    `<li><code>${guid(r)}</code><span><a href="${esc(r.url)}">${esc(r.name)}</a> <span class="k">${esc(r.kind)}</span></span></li>`).join('')}</ul>`;
}
