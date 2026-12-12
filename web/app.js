// COM interface / GUID browser. Data layout: see src/site.rs.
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
// Canonical page URL of an entity (mirrors href() in src/site.rs).
const urlOf = e => e.guid ? `/g/${e.guid}` : `/winrt/${encodeURIComponent(e.name)}`;

async function search(q) {
  q = q.trim();
  if (!q) return [];
  if (GUID_RE.test(q) && q.replace(/[^0-9a-f]/gi, '').length >= 8) {
    const out = [];
    for (const [g, ids] of await byGuid(q)) for (const id of ids) {
      const e = await entity(id);
      out.push({ name: e.name, kind: e.kind, url: `/g/${g}`, guid: g });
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
// src/site.rs: an exact generic instantiation links as a whole; otherwise the generic name and
// its arguments link separately.
function typeHtml(t, e) {
  const links = e.links || {};
  const isStart = c => /[A-Za-z_]/.test(c);
  const isId = c => /[A-Za-z0-9_]/.test(c);
  let out = '', i = 0, plain = 0;
  const flush = upto => { out += esc(t.slice(plain, upto)); };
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

function renderVtable(e) {
  const vt = e.vtable || [];
  if (!vt.length) return '';
  const wr = new Map(((e.winrt && e.winrt.methods) || []).map(m => [m.offset, m]));
  // Member IDs are DISPIDs only on IDispatch-derived (dual) interfaces.
  const dispids = vt.some(m => m.tlb) && vt.some(m => m.name === 'Invoke' && m.offset === 48);
  const rows = vt.map(m => {
    const own = m.from === e.name || (e.aliases || []).includes(m.from);
    const w = wr.get(m.offset);
    const t = m.tlb;
    const sig = w
      ? `${typeHtml(w.ret, e)} ${esc(w.projected || m.name)}(${w.params.map(p => `${p.out ? 'out ' : ''}${typeHtml(p.type, e)} <i>${esc(p.name)}</i>`).join(', ')})`
      : t
      ? `${typeHtml(m.ret, e)} ${esc(m.name)}(${(m.params || []).map((p, k) => `${attrTag(t.params[k].attrs)}${typeHtml(p, e)} <i>${esc(t.params[k].name)}</i>`).join(', ')})`
      : m.ndr
      ? `${typeHtml(m.ret, e)} ${m.name ? esc(m.name) : ''}(${(m.params || []).map((p, k) => `${attrTag(m.ndr[k])}${typeHtml(p, e)}`).join(', ')})`
      : `${typeHtml(m.ret, e)} ${esc(m.name)}(${(m.params || []).map(p => typeHtml(p, e)).join(', ')})`;
    const anchor = own && m.name ? ` id="m-${esc(m.name)}"` : '';
    const named = m.named === 'call_as' ? 'Named by its [call_as] local proxy in the PDB'
      : m.named ? `Named by ${m.named.votes} of ${m.named.of} implementing vftable${m.named.of > 1 ? 's' : ''} in PDBs` : '';
    const title = t && t.doc ? ` title="${esc(t.doc)}"` : named ? ` title="${esc(named)}"` : '';
    return `<tr class="${own ? 'own' : 'inh'}"${anchor}${title}><td>${m.offset / 8}</td><td>${hex(m.offset)}</td><td>${hex(m.offset / 2)}</td>`
      + (dispids ? `<td class="d">${t ? dispidText(t.dispid) : ''}</td>` : '')
      + `<td class="m">${m.name ? esc(m.name) : '<span class="un">unnamed</span>'}</td><td class="sig">${sig}</td><td>${own ? '' : nameLink(m.from, e)}</td></tr>`;
  }).join('');
  const mc = e.method_count;
  const note = e.vtable_from === 'impl'
    ? `<p class="note">Reconstructed from ${mc.vftables} implementing vftable${mc.vftables > 1 ? 's' : ''}: ${mc.exact
      ? `${mc.count} methods (likely exact: some class has it alone at a non-zero offset)`
      : `at most ${mc.count} methods (an upper bound: the shortest implementing vftable)`}. Method names and C++ types come from the implementing functions' PDB symbols where at least two thirds agree.</p>`
    : e.vtable_from === 'proxy'
    ? '<p class="note">Reconstructed from the proxy/stub. Method names come from PDB symbols (vftables of implementing classes, <code>[call_as]</code> proxies) where those exist; parameter types are the implementation\'s C++ types for such methods, and NDR wire types otherwise.</p>' : '';
  return `<h3>Vtable</h3>${note}<table class="vt"><thead><tr><th>Slot</th><th>x64</th><th>x86</th>${dispids ? '<th>DISPID</th>' : ''}<th>Method</th><th>Signature</th><th>From</th></tr></thead><tbody>${rows}</tbody></table>`;
}

// Type library member tables.
const tlbParams = (ps, e) => (ps || []).map(p => `${attrTag(p.attrs)}${typeHtml(p.type, e)} <i>${esc(p.name)}</i>`).join(', ');
function renderDispatch(e) {
  const ds = e.dispatch;
  if (!ds || !ds.length) return '';
  const rows = ds.map(d => {
    const sig = d.kind === 'property' ? `${typeHtml(d.ret, e)} ${esc(d.name)}` : `${typeHtml(d.ret, e)} ${esc(d.name)}(${tlbParams(d.params, e)})`;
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
      `<tr class="own"><td class="m">${esc(f.name)}</td><td class="sig">${typeHtml(f.ret, e)} ${esc(f.name)}(${tlbParams(f.params, e)})</td><td>${esc(f.doc || '')}</td></tr>`).join('')}</tbody></table>`;
  }
  return h;
}
function renderTypelib(e) {
  let h = '';
  if (e.kind === 'typelib') {
    h += `<p>${(e.files || []).map(f => `<code>${esc(f.file)}</code> version ${esc(f.version)}`).join(', ')}${e.lcid ? `; LCID ${e.lcid}` : ''}</p>`;
    const groups = new Map();
    for (const [k, n] of e.types || []) { if (!groups.has(k)) groups.set(k, []); groups.get(k).push(n); }
    for (const [k, ns] of groups) h += list(`${k} (${ns.length})`, ns, e);
  }
  if (e.implements && e.implements.length) {
    h += `<h4>Implements</h4><ul>${e.implements.map(i => `<li>${attrTag(i.attrs)}${nameLink(i.name, e)}</li>`).join('')}</ul>`;
  }
  return h;
}

// Windows registrations (commie win-reg): one row per distinct registration.
const REG_LABELS = {
  name: 'Name', proxy_stub: 'ProxyStubClsid32', proxy_stub16: 'ProxyStubClsid', num_methods: 'NumMethods',
  typelib: 'TypeLib', typelib_version: 'TypeLib version', base: 'BaseInterface', async_iid: 'AsynchronousInterface',
  sync_iid: 'SynchronousInterface', inproc: 'InprocServer32', threading: 'ThreadingModel', local: 'LocalServer32',
  handler: 'InprocHandler32', progid: 'ProgID', vi_progid: 'VersionIndependentProgID', appid: 'AppID', treat_as: 'TreatAs',
  categories: 'Implemented Categories', version: 'Version', flags: 'FLAGS', helpdir: 'HELPDIR', files: 'Files',
  local_service: 'LocalService', service_parameters: 'ServiceParameters', dll_surrogate: 'DllSurrogate', run_as: 'RunAs',
  exes: 'Executables', dll: 'DllPath', activation: 'ActivationType', trust: 'TrustLevel', server: 'Server', exe: 'ExePath',
};
const ACT_LABELS = { ...REG_LABELS, threading: 'Threading' };
const PROXY_LABELS = { file: 'File', idl: 'IDL', methods: 'Methods' };
const FULL_GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function regValue(v, e) {
  if (Array.isArray(v)) return v.map(x => regValue(x, e)).join('<br>');
  const s = String(v);
  if (FULL_GUID.test(s)) {
    const g = `<code>{${esc(s.toUpperCase())}}</code>`;
    const n = e.gnames && e.gnames[s];
    return e.links && e.links[s] ? `<a href="${e.links[s]}">${n ? esc(n) : g}</a>${n ? ' ' + g : ''}` : g;
  }
  return /[\\%]/.test(s) ? `<code>${esc(s)}</code>` : esc(s);
}
function regComponent(r) {
  let h = `<code>${esc(r.component)}</code>`;
  for (const f of r.features || []) {
    const what = f.kind === 'feature' ? 'Optional feature' : f.kind === 'capability' ? 'Capability' : 'FOD package';
    h += `<br>${what}: ${f.display ? `${esc(f.display)} <span class="hx">(${esc(f.name)})</span>` : esc(f.name)}`;
  }
  if (r.fod) h += '<br><span class="hx">Feature on Demand</span>';
  if (r.editions) h += `<br><span class="hx">Only in ${r.editions.map(esc).join(', ')}</span>`;
  return h;
}
function renderRegistry(e, rows, title, labels) {
  if (!rows || !rows.length) return '';
  const skip = new Set(['component', 'features', 'editions', 'fod', 'bits']);
  const body = rows.map(r => {
    const vals = Object.keys(labels).filter(k => r[k] != null && !skip.has(k) && !(k === 'name' && r[k] === e.name)).map(k => {
      const v = k === 'files' ? r.files.map(([lcid, plat, path]) => `${plat} ${path}${lcid !== '0' ? ` (LCID ${lcid})` : ''}`) : r[k];
      return `<div><span class="at">${esc(labels[k])}</span> ${regValue(v, e)}</div>`;
    }).join('');
    return `<tr class="own">${r.bits ? `<td class="b">${r.bits.join(', ')}-bit</td>` : ''}<td class="rv">${vals}</td><td class="rc">${regComponent(r)}</td></tr>`;
  }).join('');
  const bits = rows.some(r => r.bits);
  return `<h3>${title}</h3><table class="vt reg"><thead><tr>${bits ? '<th>View</th>' : ''}<th>Values</th><th>Component</th></tr></thead><tbody>${body}</tbody></table>`;
}

// ATL classes: a coclass's implementations (COM maps), an interface's implementers.
const ATL_KINDS = { simple: '', aggregate: 'aggregate', blind_aggregate: 'blind aggregate', tear_off: 'tear-off',
  cached_tear_off: 'cached tear-off', break: 'break', no_interface: 'no interface', func: 'function', unknown: '?' };
// Where a class's interfaces were read from.
const HOW = { 'COM map': 'ATL COM map', QISearch: 'QITAB', code: 'QueryInterface code' };
function renderAtl(e) {
  let h = '';
  for (const r of e.atl || []) {
    const rows = r.interfaces.map(i => {
      const what = [ATL_KINDS[i.kind] ?? i.kind, i.handler ? `<code>${esc(i.handler)}</code>` : '', i.via ? `via <code>${esc(i.via)}</code>` : ''].filter(x => x).join(' ');
      const impl = i.impl && i.impl.length
        ? `<details><summary>${i.impl.length} method${i.impl.length > 1 ? 's' : ''}</summary><ol start="3" class="impl">${i.impl.map(f => `<li>${f ? `<code>${esc(f)}</code>` : '<span class="un">unknown</span>'}</li>`).join('')}</ol></details>` : '';
      return `<tr class="own"><td>${i.iid ? regValue(i.iid, e) : '<span class="un">any</span>'}</td><td>${what}</td><td>${i.offset != null ? hex(i.offset) : ''}</td><td>${impl}</td></tr>`;
    }).join('');
    h += `<h3>ATL implementation</h3><p><code>${esc(r.class)}</code> in <code>${esc(r.file)}</code> &middot; ${regComponent(r)}</p>`
      + `<table class="vt atl"><thead><tr><th>COM map interface</th><th>Entry</th><th>Offset</th><th>Implementation</th></tr></thead><tbody>${rows}</tbody></table>`;
  }
  const ib = e.implementers;
  if (ib && ib.length) {
    const more = e.implementers_count > ib.length ? ` (first ${ib.length} of ${e.implementers_count})` : '';
    h += `<h3>Implementations${more}</h3><table class="vt"><thead><tr><th>Class</th><th>CLSID</th><th>File</th><th>Entry</th><th>Found in</th></tr></thead><tbody>${ib.map(r =>
      `<tr class="own"><td><code>${esc(r.class)}</code></td><td>${r.clsid ? regValue(r.clsid, e) : ''}</td><td><code>${esc(r.file)}</code></td><td>${esc(ATL_KINDS[r.kind] ?? r.kind)}</td><td>${esc(HOW[r.how] ?? r.how)}</td></tr>`).join('')}</tbody></table>`;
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
  if (e.header) h += `<p class="src">Defined in <code>${esc(e.header)}</code>${e.line ? `:${e.line}` : ''}</p>`;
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
  h += renderRegistry(e, e.registry, 'Registry', REG_LABELS) + renderRegistry(e, e.activation, 'Activation', ACT_LABELS)
    + renderRegistry(e, e.proxy, 'Proxy/stub', PROXY_LABELS) + renderAtl(e);
  if (e.proxy_for && e.proxy_for.length) {
    const more = e.proxy_for_count > e.proxy_for.length ? ` (first ${e.proxy_for.length})` : '';
    h += `<h4>Proxy/stub for ${e.proxy_for_count} interface${e.proxy_for_count === 1 ? '' : 's'}${more}</h4><ul class="cols">${e.proxy_for.map(g => `<li>${regValue(g, e)}</li>`).join('')}</ul>`;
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
  const isRich = e => e.vtable || e.winrt || e.dispatch || e.members || e.implements || e.types || e.alias_of || e.doc || e.registry || e.activation || e.proxy_for || e.proxy || e.atl || e.implementers;
  const rich = es.filter(isRich);
  const simple = es.filter(e => !isRich(e)).sort((a, b) => (a.pid ?? -1) - (b.pid ?? -1) || a.name.localeCompare(b.name));
  let h = `<div class="kind">${es.length} items share this GUID</div><h1 class="g">{${esc(g)}}</h1>${guidLine(g)}`;
  if (simple.length) {
    h += `<table class="vt"><thead><tr><th>Name</th><th>Kind</th><th>PID</th><th>Defined in</th></tr></thead><tbody>${simple.map(e =>
      `<tr><td class="m">${esc(e.name)}</td><td>${esc(e.kind)}</td><td>${e.pid ?? ''}</td><td>${e.header ? `<code>${esc(e.header)}</code>` : ''}</td></tr>`).join('')}</tbody></table>`;
  }
  for (const e of rich) h += `<section class="ent"><div class="kind">${esc(e.kind)}</div><h2>${esc(e.name)}</h2>${entityBody(e)}</section>`;
  $main().innerHTML = h;
}

function renderResults(rs, q) {
  if (!rs.length) return `<p>No results for <b>${esc(q)}</b>.</p>`;
  return `<ul class="results">${rs.map(r =>
    `<li><a href="${esc(r.url)}">${esc(r.name)}</a> <span class="k">${esc(r.kind)}</span>${r.guid ? ` <code>${r.guid}</code>` : ''}</li>`).join('')}</ul>`;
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
    $main().innerHTML = `<p>Windows SDK ${esc(mt.sdk)}: ${Object.entries(mt.counts).map(([k, v]) => `${v.toLocaleString()} ${esc(k)}`).join(', ')}.</p>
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
