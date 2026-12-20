// HTML of the pages: one item's, a shared GUID's, an implementation's, the home page. Records: see ../src/pages.rs.
import { esc, renderResults, urlOf } from '../web/common.js';
import { declarable } from './headers.js';

function hex(n) { return '0x' + n.toString(16).toUpperCase(); }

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
const FOUND = { com_map: 'ATL COM map', qi_search: 'QITAB', code: 'QueryInterface code', object: 'the object its class factory creates' };
const classHtml = (name, url) => url ? `<a href="${esc(url)}"><code>${esc(name)}</code></a>` : `<code>${esc(name)}</code>`;

// What a class's QueryInterface answers.
function answersTable(c, e) {
  const functions = c.interfaces.some(i => i.functions);
  const rows = c.interfaces.map(i => {
    const what = [ANSWERS[i.kind] ?? i.kind, i.handler ? `<code>${esc(i.handler)}</code>` : '', i.via ? `via <code>${esc(i.via)}</code>` : ''].filter(x => x).join(' ');
    const fs = i.functions || [];
    const impl = fs.length
      ? `<details><summary>${fs.length} method${fs.length > 1 ? 's' : ''}</summary><ol start="3" class="impl">${fs.map(f => `<li>${f ? `<code>${esc(f)}</code>` : '<span class="un">unknown</span>'}</li>`).join('')}</ol></details>` : '';
    const offset = i.offset != null ? hex(i.offset) : i.kind === 'simple' ? '<span class="un">unknown</span>' : '';
    return `<tr class="own"><td>${i.iid ? guidHtml(i.iid, e) : '<span class="un">any</span>'}</td><td>${what}</td><td>${offset}</td>${functions ? `<td>${impl}</td>` : ''}</tr>`;
  }).join('');
  return (c.partial ? '<p class="note">Its QueryInterface could not be followed everywhere: it may answer more than this.</p>' : '')
    + `<table class="vt atl"><thead><tr><th>Interface</th><th>Entry</th><th>Offset</th>${functions ? '<th>Implementation</th>' : ''}</tr></thead><tbody>${rows}</tbody></table>`;
}

// The first few of some GUIDs.
function guidList(gs, e, max = 3) {
  return (gs || []).slice(0, max).map(g => guidHtml(g, e)).join(', ') + ((gs || []).length > max ? `, \u2026 (${gs.length})` : '');
}

function renderClasses(e) {
  let h = '';
  for (const c of e.classes || []) {
    h += `<h3>Implementation</h3><p>${classHtml(c.class, c.url)} in <code>${esc(c.file)}</code> (${FOUND[c.found]}) &middot; ${componentHtml(c.component)}</p>`
      + answersTable(c, e);
  }
  const ib = e.implementers;
  if (ib) {
    const more = e.implementers_count > ib.length ? ` (first ${ib.length} of ${e.implementers_count})` : '';
    h += `<h3>Implementations${more}</h3><table class="vt"><thead><tr><th>Class</th><th>CLSID</th><th>File</th><th>Entry</th><th>Found in</th></tr></thead><tbody>${ib.map(r =>
      `<tr class="own"><td>${classHtml(r.class, r.url)}</td><td>${guidList(r.clsids, e)}</td><td><code>${esc(r.file)}</code></td><td>${esc(ANSWERS[r.kind] ?? r.kind)}</td><td>${esc(FOUND[r.found])}</td></tr>`).join('')}</tbody></table>`;
  }
  return h;
}

function list(title, items, e) {
  if (!items || !items.length) return '';
  return `<h4>${title}</h4><ul>${items.map(n => `<li>${nameLink(n, e)}</li>`).join('')}</ul>`;
}

// Body of one entity (no GUID heading: GUID pages may hold several entities).
// Where the name comes from, under it; nothing if a declaration gives it.
function nameFrom(e) {
  const f = e.name_from;
  if (!f) return '';
  return f.rule === 'iid' ? '<p class="named">Name proven by the IID, a hash of the generic definition and the type arguments.</p>'
    : f.rule === 'manual' ? `<p class="named">Named manually. ${esc(f.note || '')}</p>`
    : `<p class="named">${namedBy(f)}</p>`;
}

// Kinds of symbols that give names, one and several, and what they have to do with the IID.
const NAMED_BY = {
  symbol: ['symbol', 'symbols', '', ''],
  vftable: ['vftable', 'vftables', ', which its class’s QueryInterface returns for this IID', ', which their classes’ QueryInterface methods return for this IID'],
  function: ['function', 'functions', ', whose code uses this IID', ', whose code uses this IID'],
  class: ['XAML class', 'XAML classes', ', whose QueryInterface answers this IID with the object itself, as only it and its descendants do',
    ', whose QueryInterface answers this IID with the object itself, as only they and their descendants do'],
};

// "symbol IID_IFoo in foo.dll and bar.dll; and vftables …"
function namedSymbols(hs) {
  const files = h => {
    const fs = h.files.map(x => `<code>${esc(x)}</code>`);
    const more = h.count - h.files.length;
    if (more > 0) fs.push(`${more} other binar${more === 1 ? 'y' : 'ies'}`);
    return fs.length > 1 ? `${fs.slice(0, -1).join(', ')} and ${fs[fs.length - 1]}` : fs[0];
  };
  const kinds = [...new Set(hs.map(h => h.kind))];
  return kinds.map(k => {
    const of = hs.filter(h => h.kind === k), many = of.length > 1;
    const [one, several, why, whyMany] = NAMED_BY[k] || [esc(k), esc(k), '', ''];
    return `${many ? several : one} ${of.map(h => `<code>${esc(h.symbol)}</code> in ${files(h)}`).join('; ')}${many ? whyMany : why}`;
  }).join('; and ');
}

// "Name from symbol IID_IFoo in foo.dll", and the symbols that disagree.
function namedBy(f) {
  if (!f.hints || !f.hints.length) return 'Name from symbols.';
  let h = `Name from ${namedSymbols(f.hints)}.`;
  if (f.against && f.against.length) h += ` Other names come from ${namedSymbols(f.against)}.`;
  return h;
}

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
  if (e.sources && e.sources.length) h += `<p class="sources">Sources: ${e.sources.map(esc).join(', ')}</p>`;
  return h;
}

// The GUID as plain text, which selects cleanly, and buttons that copy it as source code would spell it.
// name: what to call it in declarations; an identifier is made from it.
const PREFIXES = { interface: 'IID_', coclass: 'CLSID_', typelib: 'LIBID_' };
function guidLine(g, e) {
  const G = g.toUpperCase();
  let id = e ? e.name.replace(/[^A-Za-z0-9_]+/g, '_').replace(/^(?=[0-9])/, '_') : '';
  if (!/[A-Za-z0-9]/.test(id)) id = 'name';
  else if (PREFIXES[e.kind] && !id.startsWith(PREFIXES[e.kind])) id = PREFIXES[e.kind] + id;
  const h = G.replace(/-/g, '');
  const bytes = h.slice(16).match(/../g).map(b => '0x' + b);
  const fields = `0x${h.slice(0, 8)}, 0x${h.slice(8, 12)}, 0x${h.slice(12, 16)}`;
  // As it lies in memory: Data1, Data2 and Data3 are little-endian.
  const le = h.slice(0, 8).match(/../g).reverse().concat(h.slice(8, 12).match(/../g).reverse(), h.slice(12, 16).match(/../g).reverse(), h.slice(16).match(/../g));
  const formats = [
    ['plain', G],
    ['{\u2026}', `{${G}}`],
    ['DEFINE_GUID', `DEFINE_GUID(${id}, ${fields}, ${bytes.join(', ')});`],
    ['__declspec(uuid)', `__declspec(uuid("${G}"))`],
    ['const GUID', `const GUID ${id} = { ${fields}, { ${bytes.join(', ')} } };`],
    ['[uuid]', `[uuid(${G})]`],
    ['C# [Guid]', `[Guid("${G}")]`],
    ['Rust', `GUID::from_u128(0x${G.slice(0, 8)}_${G.slice(9, 13)}_${G.slice(14, 18)}_${G.slice(19, 23)}_${G.slice(24)})`],
    ['bytes', le.join(' ')],
  ];
  return `<p class="guid"><code>${esc(G)}</code></p><p class="copyas"><span class="k">Copy as</span> ${formats.map(([label, text]) =>
    `<button type="button" data-copy="${esc(text)}" title="${esc(text)}">${esc(label)}</button>`).join(' ')} <span class="copied" aria-live="polite"></span></p>`;
}

// Links to headers declaring the page's interfaces (see headers.js).
const headerLinks = () => '<p class="copyas"><span class="k">Header</span> <a class="btn" href="?header=c" title="Structs of function pointers, for C and Ghidra">C</a> '
  + '<a class="btn" href="?header=cpp" title="Virtual methods, for MSVC">C++</a></p>';

// ---------------------------------------------------------------- pages
// A page is { title, description, path, main }; path is its canonical URL's. The document around it: shell().

const KINDS = { interface: ['interface', 'IID'], coclass: ['class', 'CLSID'], runtimeclass: ['runtime class', ''], typelib: ['type library', 'LIBID'],
  appid: ['application', 'AppID'], propertykey: ['property key', 'format ID'], guid: ['GUID', 'value'] };

// One or two sentences for search engines.
function describe(e) {
  const [kind, id] = KINDS[e.kind] || [e.kind, 'GUID'];
  const out = [`${e.winrt ? 'WinRT' : 'Windows'} ${kind} ${e.name}${e.guid && !e.name.includes(e.guid) ? `, ${id} {${e.guid.toUpperCase()}}` : ''}${e.pid !== undefined ? `, property ID ${e.pid}` : ''}.`];
  if (e.doc) out.push(e.doc);
  if (e.headers) out.push(`Defined in ${e.headers[0][0]}.`);
  if (e.bases && e.bases.length) out.push(`Inherits ${e.bases.join(', ')}.`);
  const own = (e.vtable || []).filter(m => !m.from && !m.inherited && m.name).map(m => m.name);
  if (own.length) out.push(`Methods: ${own.join(', ')}.`);
  return clip(out.join(' '));
}
const clip = s => s.length <= 300 ? s : s.slice(0, 300).replace(/[\s,]+\S*$/, '') + '\u2026';

// namesakes: other items to point to, because they have the same name.
export function itemPage(e, namesakes = []) {
  return {
    title: e.guid && !e.name.includes(e.guid) ? `${e.name} {${e.guid}}` : e.name,
    description: describe(e),
    path: urlOf(e),
    main: `<div class="kind">${esc(e.kind)}</div><h1>${esc(e.name)}</h1>${nameFrom(e)}${e.guid ? guidLine(e.guid, e) : ''}${e.guid && declarable(e) ? headerLinks() : ''}${sameName(namesakes)}${entityBody(e)}`,
  };
}

const sameName = es => es.length ? `<p>Same name: ${es.map(n => `<a href="${esc(urlOf(n))}">${esc(n.kind)}${n.guid ? ` <code>{${esc(n.guid.toUpperCase())}}</code>` : ''}</a>`).join(', ')}</p>` : '';

// WinRT types without a GUID, by their name. Unrelated ones can share it (WinUI 2's and 3's
// Microsoft.UI.Xaml.Controls.NavigationView): all are here.
export function winrtPage(es, namesakes) {
  if (es.length === 1) return itemPage(es[0], namesakes);
  const name = es[0].name;
  return {
    title: name,
    description: clip(`${es.length} different WinRT types called ${name}.`),
    path: urlOf(es[0]),
    main: `<div class="kind">${es.length} types share this name</div><h1>${esc(name)}</h1>${sameName(namesakes)}`
      + es.map(e => `<section class="ent"><div class="kind">${esc(e.kind)}</div><h2>${esc(e.name)}</h2>${nameFrom(e)}${entityBody(e)}</section>`).join(''),
  };
}

// Every item sharing a GUID. Simple records (GUID constants, property keys, coclasses)
// go in one table; anything with a vtable or WinRT data gets its own section.
export function guidPage(g, es) {
  if (es.length === 1) return itemPage(es[0]);
  const isRich = e => e.vtable || e.winrt || e.dispatch || e.members || e.implements || e.library || e.alias_of || e.doc || e.registrations || e.proxy_for || e.proxies || e.classes || e.implementers;
  const rich = es.filter(isRich);
  const simple = es.filter(e => !isRich(e)).sort((a, b) => (a.pid ?? -1) - (b.pid ?? -1) || a.name.localeCompare(b.name));
  let h = `<div class="kind">${es.length} items share this GUID</div><h1 class="g">{${esc(g)}}</h1>${guidLine(g)}${es.some(declarable) ? headerLinks() : ''}`;
  if (simple.length) {
    h += `<table class="vt"><thead><tr><th>Name</th><th>Kind</th><th>PID</th><th>Defined in</th></tr></thead><tbody>${simple.map(e =>
      `<tr><td class="m">${esc(e.name)}</td><td>${esc(e.kind)}</td><td>${e.pid ?? ''}</td><td>${e.headers ? `<code>${esc(e.headers[0][0])}</code>` : ''}</td></tr>`).join('')}</tbody></table>`;
  }
  for (const e of rich) h += `<section class="ent"><div class="kind">${esc(e.kind)}</div><h2>${esc(e.name)}</h2>${nameFrom(e)}${entityBody(e)}</section>`;
  const names = [...new Set(es.map(e => e.name))];
  return {
    title: clip(`{${g}} ${names.slice(0, 3).join(', ')}${names.length > 3 ? ', \u2026' : ''}`),
    description: clip(`Windows GUID {${g.toUpperCase()}}, shared by ${es.length} items: ${names.join(', ')}.`),
    path: `/g/${g}`,
    main: h,
  };
}

// A class, by where it is. Not for search engines: there are about as many as of everything else, and
// their URLs change with every build.
export function implementationPage(e) {
  const file = e.file.split('\\').pop();
  let h = `<div class="kind">implementation</div><h1>${esc(e.name)}</h1>
<table class="vt place"><tbody><tr><th>Component</th><td>${componentHtml(e.component)}</td></tr><tr><th>Version</th><td>${esc(e.version)}</td></tr>`
    + `<tr><th>File</th><td>${esc(e.file)}</td></tr><tr><th>Main vtable</th><td>${e.rva != null ? `RVA ${hex(e.rva)}` : '<span class="un">unknown</span>'}</td></tr></tbody></table>`;
  if (e.folded.length) {
    const more = e.folded_count > e.folded.length ? `, \u2026 (${e.folded_count})` : '';
    h += `<p class="note">The linker folds identical vtables. ${e.folded_count === 1 ? 'Another class has' : 'Other classes have'} the same: ${e.folded.map(([n, url]) => classHtml(n, url)).join(', ')}${more}</p>`;
  }
  h += `<h3>Interfaces</h3>${e.interfaces.some(i => i.iid) ? headerLinks() : ''}${e.clsids.length ? `<p>Implements ${guidList(e.clsids, e, 50)}</p>` : ''}<p class="src">Found in ${FOUND[e.found]}</p>${answersTable(e, e)}`;
  return {
    title: clip(`${e.name} (${file})`),
    noindex: true,
    main: h,
  };
}

// What the home page suggests searching for: [what, note, searches]. (Each finds something in build 26300.)
const EXAMPLES = [
  ['Interfaces', 'Methods, signatures and vtable offsets, and who implements them.',
    ['IShellItem2', 'ITaskbarList3', 'IAudioClient', 'ID3D12Device']],
  ['Undocumented interfaces', 'Not declared in the SDK; reconstructed from the binaries of Windows.',
    ['IVirtualDesktopManagerInternal', 'IPolicyConfig']],
  ['Methods', 'As Interface::Method, or any part of that.',
    ['IShellItem::GetDisplayName', 'IDispatch::Invoke', 'IVirtualDesktopManagerInternal::SwitchDesktop']],
  ['Classes', 'By name or ProgID, with how they are registered.',
    ['FileOpenDialog', 'ShellWindows', 'Scripting.FileSystemObject', 'WScript.Shell']],
  ['WinRT types', 'By full name or part of it, generic instantiations too.',
    ['Windows.Storage.StorageFile', 'Windows.UI.Notifications.ToastNotification', 'IVector<String>']],
  ['GUIDs', 'IID, CLSID or any other, with or without braces. The first 8 digits are enough.',
    ['{9BA05972-F6A8-11CF-A442-00A0C90A8F39}', '000214e6']],
  ['Property keys and named GUIDs', 'Constants from the SDK headers.',
    ['PKEY_Title', 'PKEY_Device_FriendlyName', 'KSCATEGORY_AUDIO', 'GUID_DEVINTERFACE_DISK']],
  ['Type libraries', 'By name or description, with the types they define.',
    ['UIAutomationClient', 'Microsoft Scripting Runtime']],
];

// Plurals of the kinds in meta.json's counts, where adding an s isn't enough.
const PLURALS = { alias: 'aliases', coclass: 'coclasses', appid: 'AppIDs', guid: 'other GUIDs', propertykey: 'property keys', devpropkey: 'device property keys',
  runtimeclass: 'runtime classes', typelib: 'type libraries', vclass: 'C++ classes' };

export function homePage(m) {
  const counts = Object.entries(m.counts).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${v.toLocaleString('en-US')} ${esc(PLURALS[k] || `${k}s`)}`);
  const searches = qs => qs.map(q => `<li><a href="/?q=${encodeURIComponent(q)}">${esc(q)}</a></li>`).join('');
  return {
    title: 'COM/WinRT Interface Index',
    description: `Searchable database of Windows COM and WinRT interfaces, their methods and vtable offsets, classes, registrations and GUIDs. Windows SDK ${m.sdk}, Windows build ${m.windows}.`,
    path: '/',
    main: `<h1>COM/WinRT Interface Index</h1>
<p>The COM and WinRT interfaces, classes, registrations and GUIDs of Windows build ${esc(m.windows)} and Windows SDK ${esc(m.sdk)}. Search by name (3 or more characters, any part of it) or GUID.</p>
<h2 class="home">Things to search for</h2>
<dl class="examples">${EXAMPLES.map(([what, note, qs]) => `
<div><dt>${esc(what)}</dt><dd>${esc(note)}<ul>${searches(qs)}</ul></dd></div>`).join('')}
</dl>
<p class="sources">Indexed: ${counts.join(', ')}.<br>Built with <a href="https://github.com/vexcat/commie">commie</a>.</p>`,
  };
}

// Several items that a name could mean.
export const choicePage = (name, es) => ({ title: name, noindex: true, main: renderResults(es.map(e => ({ name: e.name, kind: e.kind, url: urlOf(e) })), name) });

// search: what to show results for instead, if anything (see withResults() in index.js).
export const missingPage = search => ({ status: 404, title: 'Not found', noindex: true, search, main: '<h1>Not found</h1>' });

// The whole document. origin ("https://host") is where the site is published, if known.
export function shell(p, origin) {
  const head = [
    p.description && `<meta name="description" content="${esc(p.description)}">`,
    p.noindex && '<meta name="robots" content="noindex">',
    origin && p.path && !p.noindex && `<link rel="canonical" href="${esc(origin + p.path)}">`,
  ].filter(x => x).map(x => x + '\n').join('');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(p.title)}</title>
${head}<link rel="icon" href="/static/favicon.ico" sizes="32x32">
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/app.css">
<script type="module" src="/static/app.js"></script>
</head><body>
<header><form action="/" role="search"><input id="q" name="q" type="search" placeholder="Interface, class, method or GUID" autocomplete="off" autofocus${p.search ? ` value="${esc(p.search)}"` : ''}></form></header>
<main id="main"${p.search ? ` data-search="${esc(p.search)}"` : ''}>${p.main}</main>
${p.under ? `<template id="page" data-title="${esc(p.under.title)}">${p.under.main}</template>\n` : ''}
</body></html>
`;
}
