// COM interface / GUID browser. Data layout: see crates/site/src/lib.rs; records: pages.rs.
const DATA = '/data/';
const cache = new Map();

async function getJson(path) {
  if (cache.has(path)) return cache.get(path);
  const p = (async () => {
    const r = await fetch(DATA + path);
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    let buf = new Uint8Array(await r.arrayBuffer());
    // Assets are stored gzip'd; a server may already have decoded them.
    if (buf[0] === 0x1f && buf[1] === 0x8b) {
      const s = new Blob([buf]).stream().pipeThrough(new DecompressionStream('gzip'));
      buf = new Uint8Array(await new Response(s).arrayBuffer());
    }
    return JSON.parse(new TextDecoder().decode(buf));
  })();
  cache.set(path, p);
  p.catch(() => cache.delete(path));
  return p;
}

const meta = () => getJson('meta.json');

function hex(n) { return '0x' + n.toString(16).toUpperCase(); }
function fnv1a(s) {
  let h = 0x811c9dc5;
  for (const b of new TextEncoder().encode(s)) { h ^= b; h = Math.imul(h, 0x01000193) >>> 0; }
  return h;
}
function esc(s) { return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function toHex(s) { return [...new TextEncoder().encode(s)].map(b => b.toString(16).padStart(2, '0')).join(''); }

async function entity(id) {
  const m = await meta();
  const starts = m.batch_starts;
  let lo = 0, hi = starts.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= id) lo = mid; else hi = mid - 1; }
  const batch = await getJson(`e/${lo}.json.gz`);
  return batch[id - starts[lo]];
}

async function byName(name) {
  const lc = name.toLowerCase();
  const shard = (fnv1a(lc) & 0xff).toString(16).padStart(2, '0');
  const m = await getJson(`n/${shard}.json.gz`).catch(() => ({}));
  return m[lc] || [];
}

async function byGuid(g) {
  g = g.toLowerCase().replace(/[{}]/g, '');
  const m = await getJson(`g/${g.slice(0, 2)}.json.gz`).catch(() => ({}));
  return Object.entries(m).filter(([k]) => k.startsWith(g));
}

async function catalog(nid) {
  const m = await meta();
  const chunk = await getJson(`c/${Math.floor(nid / m.catalog_chunk)}.json.gz`);
  return chunk[nid % m.catalog_chunk];
}

async function postings(tri) {
  const shard = await getJson(`t/${toHex([...tri].slice(0, 2).join(''))}.json.gz`).catch(() => ({}));
  const d = shard[tri];
  if (!d) return [];
  let acc = 0;
  return d.map(x => (acc += x));
}

const GUID_RE = /^\{?[0-9a-f]{8}(-[0-9a-f]{0,4}){0,4}[0-9a-f-]*\}?$/i;
const normGuid = g => g.toLowerCase().replace(/[{}]/g, '');
// Canonical page URL of an entity (mirrors href() in src/lib.rs).
const urlOf = e => e.guid ? `/g/${e.guid}` : `/winrt/${encodeURIComponent(e.name)}`;

async function search(q) {
  q = q.trim();
  if (!q) return [];
  if (GUID_RE.test(q) && q.replace(/[^0-9a-f]/gi, '').length >= 8) {
    const out = [];
    for (const [g, ids] of await byGuid(q)) for (const id of ids) {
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

// ---------------------------------------------------------------- rendering

const $main = () => document.getElementById('main');
// Link a referenced name to its page when it has one (e.links maps name -> URL).
const nameLink = (n, e) => (e.links && e.links[n]) ? `<a href="${e.links[n]}">${esc(n)}</a>` : esc(n);

// Escape a type string, linking qualified names found in e.links. Mirrors type_refs() in
// crates/merge/src/link.rs: an exact generic instantiation links as a whole; otherwise the generic name and
// its arguments link separately.
function typeHtml(t, e) {
  const links = e.links || {};
  const isStart = c => /[A-Za-z_]/.test(c);
  const isId = c => /[A-Za-z0-9_]/.test(c);
  let out = '', i = 0, plain = 0;
  // (An interface nothing names is its IID.)
  const flush = upto => { out += esc(t.slice(plain, upto)).replace(/\{([0-9a-f-]{36})\}/g, '<a href="/g/$1">{$1}</a>'); };
  while (i < t.length) {
    if (!isStart(t[i]) || (i > 0 && isId(t[i - 1]))) { i++; continue; }
    const start = i;
    for (;;) {
      while (i < t.length && isId(t[i])) i++;
      if (t.startsWith('::', i) && isStart(t[i + 2] || '')) i += 2;
      else if (t[i] === '.' && isStart(t[i + 1] || '')) i += 1;
      else break;
    }
    const tok = t.slice(start, i);
    if (t[i] === '<') {
      let depth = 0, j = i;
      for (; j < t.length; j++) {
        if (t[j] === '<') depth++;
        else if (t[j] === '>' && --depth === 0) break;
      }
      const inst = t.slice(start, j + 1);
      if (j < t.length && links[inst]) {
        flush(start); out += `<a href="${links[inst]}">${esc(inst)}</a>`; plain = i = j + 1; continue;
      }
    }
    if (links[tok]) { flush(start); out += `<a href="${links[tok]}">${esc(tok)}</a>`; plain = i; }
  }
  flush(t.length);
  return out;
}

const attrTag = a => (a && a.length) ? `<span class="at">[${a.map(esc).join(', ')}]</span> ` : '';
const dispidText = d => (d < 0 || d >= 0x10000) ? `${d} <span class="hx">(${hex(d >>> 0)})</span>` : String(d);

const paramHtml = (p, e) => `${attrTag(p.attrs)}${typeHtml(p.type, e)}${p.name ? ` <i>${esc(p.name)}</i>` : ''}`;
const signature = (m, name, e) => m.ret == null ? '<span class="un">unknown</span>'
  : `${typeHtml(m.ret, e)} ${esc(name)}(${(m.params || []).map(p => paramHtml(p, e)).join(', ')})`;

// What a method's name and types rest on, when nothing declares it.
function evidence(m) {
  const out = [];
  if (m.named === 'call_as') out.push('Named by its [call_as] local proxy');
  else if (m.named && m.named.votes) out.push(`Named by ${m.named.votes.votes} of ${m.named.votes.of} implementing functions`);
  if (m.typed === 'implementation') out.push("the implementation's C++ types");
  else if (m.typed === 'ndr') out.push('wire (NDR) types');
  return out.join('; ');
}

function shapeNote(e) {
  const s = e.shape;
  if (!s || s.by === 'declared') return '';
  const n = s.slots;
  const from = `${s.vftables} implementing vftable${s.vftables === 1 ? '' : 's'}`;
  const length = { exact: `${n} methods, as the proxy counts them`, likely: `${n} methods (likely exact: some class has it alone at an offset of its own)`,
    at_most: `at most ${n} methods (the shortest implementing vftable; some may be the class's own)`, unknown: 'how many methods it has is unknown' }[s.extent];
  return `<p class="note">Not declared anywhere. Reconstructed from ${s.by === 'proxy' ? `its proxy/stub${s.vftables ? ` and ${from}` : ''}` : s.vftables ? from : 'its use as a base'}: ${length}. Hover over a method to see what its name and types rest on.</p>`;
}

function renderVtable(e) {
  const vt = e.vtable || [];
  if (!vt.length) return shapeNote(e);
  // Member IDs are DISPIDs only on IDispatch-derived (dual) interfaces.
  const dispids = vt.some(m => m.dispid != null) && vt.some(m => m.name === 'Invoke' && m.slot === 6);
  const rows = vt.map(m => {
    const own = !m.from && !m.inherited;
    const title = [m.doc, evidence(m)].filter(x => x).join(' \u2014 ');
    return `<tr class="${own ? 'own' : 'inh'}"${own && m.name ? ` id="m-${esc(m.name)}"` : ''}${title ? ` title="${esc(title)}"` : ''}><td>${m.slot}</td><td>${hex(m.slot * 8)}</td><td>${hex(m.slot * 4)}</td>`
      + (dispids ? `<td class="d">${m.dispid != null ? dispidText(m.dispid) : ''}</td>` : '')
      + `<td class="m">${m.name ? esc(m.name) : '<span class="un">unnamed</span>'}</td><td class="sig">${signature(m, m.projected || m.name || '', e)}</td><td>${m.from ? nameLink(m.from, e) : m.inherited ? nameLink((e.bases || [''])[0], e) : ''}</td></tr>`;
  }).join('');
  return `<h3>Vtable</h3>${shapeNote(e)}<table class="vt"><thead><tr><th>Slot</th><th>x64</th><th>x86</th>${dispids ? '<th>DISPID</th>' : ''}<th>Method</th><th>Signature</th><th>From</th></tr></thead><tbody>${rows}</tbody></table>`;
}

// Type library member tables.
function renderDispatch(e) {
  const ds = e.dispatch;
  if (!ds || !ds.length) return '';
  const rows = ds.map(d => {
    const sig = d.kind === 'property' ? `${typeHtml(d.type, e)} ${esc(d.name)}` : signature({ ...d, ret: d.type }, d.name, e);
    return `<tr class="own" id="m-${esc(d.name)}"><td>${dispidText(d.dispid)}</td><td>${esc(d.kind)}</td><td class="m">${esc(d.name)}</td><td class="sig">${sig}</td><td>${esc(d.doc || '')}</td></tr>`;
  }).join('');
  return `<h3>Dispatch members</h3><table class="vt dsp"><thead><tr><th>DISPID</th><th>Kind</th><th>Name</th><th>Signature</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table>`;
}
function renderMembers(e) {
  let h = '';
  if (e.members && e.members.length) {
    const isEnum = e.members.some(m => m.value != null);
    h += `<h3>${isEnum ? 'Values' : 'Fields'}</h3><table class="vt mem"><thead><tr><th>Name</th><th>${isEnum ? 'Value' : 'Type'}</th><th>Description</th></tr></thead><tbody>${e.members.map(m =>
      `<tr class="own" id="m-${esc(m.name)}"><td class="m">${esc(m.name)}</td><td class="sig">${m.value != null ? esc(m.value) : typeHtml(m.type, e)}</td><td>${esc(m.doc || '')}</td></tr>`).join('')}</tbody></table>`;
  }
  if (e.functions && e.functions.length) {
    h += `<h3>Functions</h3><table class="vt mem"><thead><tr><th>Name</th><th>Signature</th><th>Description</th></tr></thead><tbody>${e.functions.map(f =>
      `<tr class="own"><td class="m">${esc(f.name)}</td><td class="sig">${signature({ ...f, ret: f.type }, f.name, e)}</td><td>${esc(f.doc || '')}</td></tr>`).join('')}</tbody></table>`;
  }
  return h;
}
function renderTypelib(e) {
  let h = '';
  const l = e.library;
  if (l) {
    h += `<p>${l.files.map(([f, v]) => `<code>${esc(f)}</code> version ${esc(v)}`).join(', ')}${l.lcid ? `; LCID ${l.lcid}` : ''}</p>`;
    const groups = new Map();
    for (const [k, n] of l.types) { if (!groups.has(k)) groups.set(k, []); groups.get(k).push(n); }
    for (const [k, ns] of groups) h += list(`${k} (${ns.length})`, ns, e);
  }
  if (e.implements && e.implements.length) {
    h += `<h4>Implements</h4><ul>${e.implements.map(i => `<li>${attrTag(i.attrs)}${nameLink(i.name, e)}</li>`).join('')}</ul>`;
  }
  return h;
}

// A GUID, by the name of what it identifies (if that is known).
function guidHtml(g, e) {
  const n = e.gnames && e.gnames[g];
  const code = `<code>{${esc(g.toUpperCase())}}</code>`;
  return n ? `<a href="/g/${g}">${esc(n)}</a> ${code}` : g === e.guid ? code : `<a href="/g/${g}">${code}</a>`;
}
function componentHtml(c) {
  let h = `<code>${esc(c.name)}</code>`;
  for (const f of c.features || []) {
    const what = f.kind === 'feature' ? 'Optional feature' : f.kind === 'capability' ? 'Capability' : 'FOD package';
    h += `<br>${what}: ${f.display ? `${esc(f.display)} <span class="hx">(${esc(f.name)})</span>` : esc(f.name)}`;
  }
  if (c.fod) h += '<br><span class="hx">Feature on Demand</span>';
  if (c.editions) h += `<br><span class="hx">Only in ${c.editions.map(esc).join(', ')}</span>`;
  return h;
}

// Registrations: the keys as component manifests have them. Keys below the row's first one
// are shown relative to it.
const ANY_GUID = /\{([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\}/gi;
function regData(v, e) {
  if (/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(v.data)) return guidHtml(v.data.toLowerCase(), e);
  const names = new Set();
  const h = esc(v.data).replace(ANY_GUID, (s, g) => {
    const n = e.gnames && e.gnames[g.toLowerCase()];
    if (n) names.add(n);
    return g.toLowerCase() === e.guid ? s : `<a href="/g/${g.toLowerCase()}">${s}</a>`;
  });
  return `<code class="${v.type === 'REG_BINARY' ? 'bin' : ''}">${h}</code>${names.size ? ` ${esc([...names].join(', '))}` : ''}`;
}
function renderRegistrations(e) {
  const rs = e.registrations;
  if (!rs || !rs.length) return '';
  const rows = rs.map(r => {
    const root = r.keys[0].path.replace(/\\+$/, '');
    const keys = r.keys.map((k, i) => {
      const path = k.path.replace(/\\+$/, '');
      const below = i && path.toLowerCase().startsWith(root.toLowerCase() + '\\');
      const values = (k.values || []).map(v =>
        `<div class="val"><span class="at"${v.type !== 'REG_SZ' ? ` title="${esc(v.type)}"` : ''}>${v.name ? esc(v.name) : '(default)'}</span> ${regData(v, e)}</div>`).join('');
      return `<div class="key${below ? ' sub' : ''}"><code>${esc(below ? path.slice(root.length + 1) : path)}</code>${values}</div>`;
    }).join('');
    return `<tr class="own"><td class="b">${r.views.join(', ')}-bit</td><td class="rv">${keys}</td><td class="rc">${r.components.map(componentHtml).join('<br>')}</td></tr>`;
  }).join('');
  return `<h3>Registry</h3><table class="vt reg"><thead><tr><th>View</th><th>Keys</th><th>Component</th></tr></thead><tbody>${rows}</tbody></table>`;
}
function renderProxies(e) {
  if (!e.proxies) return '';
  return `<h3>Proxy/stub</h3><table class="vt reg"><thead><tr><th>File</th><th>IDL</th><th>Methods</th><th>Component</th></tr></thead><tbody>${e.proxies.map(p =>
    `<tr class="own"><td><code>${esc(p.file)}</code></td><td>${p.idl ? `<code>${esc(p.idl)}</code>` : ''}</td><td>${p.methods}</td><td class="rc">${componentHtml(p.component)}</td></tr>`).join('')}</tbody></table>`;
}

// Implementing classes: a coclass's, with everything they answer; an interface's, as a list.
const ANSWERS = { simple: '', aggregate: 'aggregate', blind_aggregate: 'blind aggregate', tear_off: 'tear-off',
  cached_tear_off: 'cached tear-off', break: 'break', no_interface: 'no interface', func: 'function' };
const FOUND = { com_map: 'ATL COM map', qi_search: 'QITAB', code: 'QueryInterface code' };
function renderClasses(e) {
  let h = '';
  for (const c of e.classes || []) {
    const rows = c.interfaces.map(i => {
      const what = [ANSWERS[i.kind] ?? i.kind, i.handler ? `<code>${esc(i.handler)}</code>` : '', i.via ? `via <code>${esc(i.via)}</code>` : ''].filter(x => x).join(' ');
      const fs = i.functions || [];
      const impl = fs.length
        ? `<details><summary>${fs.length} method${fs.length > 1 ? 's' : ''}</summary><ol start="3" class="impl">${fs.map(f => `<li>${f ? `<code>${esc(f)}</code>` : '<span class="un">unknown</span>'}</li>`).join('')}</ol></details>` : '';
      return `<tr class="own"><td>${i.iid ? guidHtml(i.iid, e) : '<span class="un">any</span>'}</td><td>${what}</td><td>${i.offset != null ? hex(i.offset) : ''}</td><td>${impl}</td></tr>`;
    }).join('');
    h += `<h3>Implementation</h3><p><code>${esc(c.class)}</code> in <code>${esc(c.file)}</code> (${FOUND[c.found]}) &middot; ${componentHtml(c.component)}</p>`
      + `<table class="vt atl"><thead><tr><th>Interface</th><th>Entry</th><th>Offset</th><th>Implementation</th></tr></thead><tbody>${rows}</tbody></table>`;
  }
  const ib = e.implementers;
  if (ib) {
    const more = e.implementers_count > ib.length ? ` (first ${ib.length} of ${e.implementers_count})` : '';
    h += `<h3>Implementations${more}</h3><table class="vt"><thead><tr><th>Class</th><th>CLSID</th><th>File</th><th>Entry</th><th>Found in</th></tr></thead><tbody>${ib.map(r =>
      `<tr class="own"><td><code>${esc(r.class)}</code></td><td>${r.clsid ? guidHtml(r.clsid, e) : ''}</td><td><code>${esc(r.file)}</code></td><td>${esc(ANSWERS[r.kind] ?? r.kind)}</td><td>${esc(FOUND[r.found])}</td></tr>`).join('')}</tbody></table>`;
  }
  return h;
}

function list(title, items, e) {
  if (!items || !items.length) return '';
  return `<h4>${title}</h4><ul>${items.map(n => `<li>${nameLink(n, e)}</li>`).join('')}</ul>`;
}

// Body of one entity (no GUID heading: GUID pages may hold several entities).
function entityBody(e) {
  let h = '';
  if (e.pid !== undefined) h += `<p>Property ID ${e.pid}</p>`;
  if (e.aliases) h += `<p class="aliases">Also: ${e.aliases.map(a => `<code>${esc(a)}</code>`).join(' ')}</p>`;
  if (e.headers) h += `<p class="src">Defined in ${e.headers.map(([f, l]) => `<code>${esc(f)}</code>${l ? `:${l}` : ''}`).join(', ')}</p>`;
  if (e.doc) h += `<p class="doc">${esc(e.doc)}</p>`;
  if (e.attrs && e.attrs.length) h += `<p class="attrs">${attrTag(e.attrs)}</p>`;
  if (e.typelib) h += `<p>Type library ${nameLink(e.typelib, e)}</p>`;
  if (e.alias_of) h += `<p>Alias of <code>${typeHtml(e.alias_of, e)}</code></p>`;
  if (e.bases && e.bases.length) h += `<p>Inherits ${e.bases.map(b => nameLink(b, e)).join(', ')}</p>`;
  const w = e.winrt;
  if (w) {
    if (w.exclusive_to) h += `<p>Exclusive to ${nameLink(w.exclusive_to, e)}</p>`;
    h += list('Requires', w.requires, e);
    if (e.kind === 'runtimeclass') {
      if (w.extends) h += `<p>Extends ${nameLink(w.extends, e)}</p>`;
      if (w.default_interface) h += `<p>Default interface ${nameLink(w.default_interface, e)}</p>`;
      h += `<p>${w.activatable ? 'Activatable' : 'Not directly activatable'}</p>`;
      h += list('Interfaces', w.interfaces, e) + list('Static interfaces', w.statics, e) + list('Factories', w.factories, e);
    }
  }
  h += list('Default interface of', e.default_for, e);
  h += renderTypelib(e);
  h += list('Implemented by', e.implemented_by, e);
  h += renderVtable(e) + renderDispatch(e) + renderMembers(e);
  h += renderRegistrations(e) + renderProxies(e) + renderClasses(e);
  if (e.proxy_for && e.proxy_for.length) {
    const more = e.proxy_for_count > e.proxy_for.length ? ` (first ${e.proxy_for.length})` : '';
    h += `<h4>Proxy/stub for ${e.proxy_for_count} interface${e.proxy_for_count === 1 ? '' : 's'}${more}</h4><ul class="cols">${e.proxy_for.map(g => `<li>${guidHtml(g, e)}</li>`).join('')}</ul>`;
  }
  if (e.name_from) {
    const f = e.name_from;
    h += `<p class="sources">Name from ${f.rule === 'symbol' ? 'the IID’s own symbol' : `implementers’ or callers’ symbols (${esc(f.rule)})`}, ${f.votes} of ${f.of} occurrences.</p>`;
  }
  if (e.sources && e.sources.length) h += `<p class="sources">Sources: ${e.sources.map(esc).join(', ')}</p>`;
  return h;
}

const guidLine = g => `<p class="guid"><code>{${esc(g)}}</code> <button data-copy="${esc(g)}">copy</button></p>`;

function renderSingle(e) {
  document.title = `${e.name} — commie`;
  $main().innerHTML = `<div class="kind">${esc(e.kind)}</div><h1>${esc(e.name)}</h1>${e.guid ? guidLine(e.guid) : ''}${entityBody(e)}`;
}

// Every entity sharing a GUID. Simple records (GUID constants, property keys, coclasses)
// go in one table; anything with a vtable or WinRT data gets its own section.
function renderGuidPage(g, es) {
  if (es.length === 1) return renderSingle(es[0]);
  document.title = `{${g}} — commie`;
  const isRich = e => e.vtable || e.winrt || e.dispatch || e.members || e.implements || e.library || e.alias_of || e.doc || e.registrations || e.proxy_for || e.proxies || e.classes || e.implementers;
  const rich = es.filter(isRich);
  const simple = es.filter(e => !isRich(e)).sort((a, b) => (a.pid ?? -1) - (b.pid ?? -1) || a.name.localeCompare(b.name));
  let h = `<div class="kind">${es.length} items share this GUID</div><h1 class="g">{${esc(g)}}</h1>${guidLine(g)}`;
  if (simple.length) {
    h += `<table class="vt"><thead><tr><th>Name</th><th>Kind</th><th>PID</th><th>Defined in</th></tr></thead><tbody>${simple.map(e =>
      `<tr><td class="m">${esc(e.name)}</td><td>${esc(e.kind)}</td><td>${e.pid ?? ''}</td><td>${e.headers ? `<code>${esc(e.headers[0][0])}</code>` : ''}</td></tr>`).join('')}</tbody></table>`;
  }
  for (const e of rich) h += `<section class="ent"><div class="kind">${esc(e.kind)}</div><h2>${esc(e.name)}</h2>${entityBody(e)}</section>`;
  $main().innerHTML = h;
}

function renderResults(rs, q) {
  if (!rs.length) return `<p>No results for <b>${esc(q)}</b>.</p>`;
  // GUIDs first, in a column of their own; WinRT types without one leave it empty.
  const guid = r => (r.url.match(/^\/g\/([0-9a-f-]{36})/) || [])[1] || '';
  return `<ul class="results">${rs.map(r =>
    `<li><code>${guid(r)}</code><span><a href="${esc(r.url)}">${esc(r.name)}</a> <span class="k">${esc(r.kind)}</span></span></li>`).join('')}</ul>`;
}

function scrollToHash() {
  if (!location.hash) return;
  const el = document.getElementById(decodeURIComponent(location.hash.slice(1)));
  if (el) { el.scrollIntoView({ block: 'center' }); el.classList.add('hit'); }
}

async function route() {
  const path = decodeURIComponent(location.pathname);
  const q = new URLSearchParams(location.search).get('q') || '';
  const box = document.getElementById('q');
  if (document.activeElement !== box) box.value = q;
  try {
    let m;
    if ((m = path.match(/^\/g\/(.+)/))) {
      const g = normGuid(m[1]);
      const hit = (await byGuid(g)).find(([k]) => k === g);
      if (hit) { renderGuidPage(g, await Promise.all(hit[1].map(entity))); scrollToHash(); return; }
      $main().innerHTML = renderResults(await search(g), g);
      return;
    }
    if ((m = path.match(/^\/winrt\/(.+)/))) {
      const es = await Promise.all((await byName(m[1])).map(entity));
      const exact = es.filter(e => e.name === m[1] || (e.aliases || []).includes(m[1]));
      const pick = exact.length ? exact : es;
      // A WinRT type that has a GUID lives at its GUID URL.
      if (pick.length === 1 && pick[0].guid) {
        history.replaceState(null, '', urlOf(pick[0]) + location.hash);
        return route();
      }
      if (pick.length === 1) { renderSingle(pick[0]); scrollToHash(); return; }
      $main().innerHTML = renderResults(pick.length ? pick.map(e => ({ name: e.name, kind: e.kind, url: urlOf(e) })) : await search(m[1]), m[1]);
      return;
    }
    if (q) { $main().innerHTML = renderResults(await search(q), q); return; }
    const mt = await meta();
    document.title = 'commie';
    $main().innerHTML = `<p>Windows SDK ${esc(mt.sdk)}, Windows build ${esc(mt.windows)}: ${Object.entries(mt.counts).map(([k, v]) => `${v.toLocaleString()} ${esc(k)}`).join(', ')}.</p>
      <p>Search by name (3+ characters; <code>IFoo::Method</code> works) or paste a GUID.</p>`;
  } catch (err) {
    $main().innerHTML = `<p class="err">${esc(err.message)}</p>`;
  }
}

let timer;
document.addEventListener('input', ev => {
  if (ev.target.id !== 'q') return;
  clearTimeout(timer);
  timer = setTimeout(() => {
    const q = ev.target.value;
    history.replaceState(null, '', q ? `/?q=${encodeURIComponent(q)}` : '/');
    route();
  }, 150);
});
document.addEventListener('click', ev => {
  const c = ev.target.closest('[data-copy]');
  if (c) { navigator.clipboard.writeText(c.dataset.copy); return; }
  const a = ev.target.closest('a');
  if (!a || a.origin !== location.origin || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.button) return;
  ev.preventDefault();
  history.pushState(null, '', a.href);
  window.scrollTo(0, 0);
  route();
});
window.addEventListener('popstate', route);
route();
