// C and C++ headers that declare COM interfaces, made from their records (see ../src/pages.rs): those
// of a GUID, or every interface an implementation answers. WinRT interfaces are left out.
//
// The C is meant for Ghidra's parser as much as for compilers: for each interface, a struct of function
// pointers (IFooVtbl) with every method, inherited or not, and a struct with only the pointer to it (IFoo).
// The C++ is for MSVC: pure virtual methods, with bases, which come along if they aren't in <windows.h>.
// Both put each declaration inside the include guards MIDL uses, so they go along with the SDK's headers.
//
// Types are spelled as the records have them (as clang or a demangler prints C++). What C can't say
// (references, namespaces, templates) is turned into what it can, or into void pointers.

// Interfaces the C++ includes (and Ghidra knows) -> the header: IUnknown, IDispatch, IInspectable.
const INCLUDED = new Map([['00000000-0000-0000-c000-000000000046', ''], ['00020400-0000-0000-c000-000000000046', ''],
  ['af86e2e0-b12d-4c6a-9c5a-d7aa65101e90', 'inspectable.h']]);
// <windows.h> includes these, and they have no include guards around their interfaces.
const UNGUARDED = new Set(['um/commdlg.h']);
// Types of other headers than <windows.h>.
const INCLUDES = { HSTRING: 'inspectable.h', HSTRING__: 'inspectable.h', IInspectable: 'inspectable.h', EventRegistrationToken: 'eventtoken.h' };
// WinRT's names of fundamental types, in signatures of interfaces that aren't WinRT's: as the ABI has them.
const WINRT = { Boolean: ['boolean', ''], String: ['HSTRING', ''], Object: ['IInspectable', '*'], Guid: ['GUID', ''], Char16: ['WCHAR', ''],
  Int8: ['INT8', ''], UInt8: ['BYTE', ''], Int16: ['INT16', ''], UInt16: ['UINT16', ''], Int32: ['INT32', ''], UInt32: ['UINT32', ''],
  Int64: ['INT64', ''], UInt64: ['UINT64', ''], Single: ['FLOAT', ''], Double: ['DOUBLE', ''] };

function fnv1a(s) {
  let h = 0x811c9dc5;
  for (const b of new TextEncoder().encode(s)) { h ^= b; h = Math.imul(h, 0x01000193) >>> 0; }
  return h.toString(16).padStart(8, '0');
}

// Can't be names: keywords of C and C++, and macros of the Windows headers.
const RESERVED = new Set(`auto break case char const continue default do double else enum extern float for goto if inline int
  long register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while bool catch
  class const_cast delete dynamic_cast explicit export false friend mutable namespace new operator private protected public
  reinterpret_cast static_cast template this throw true try typeid typename using virtual wchar_t alignas alignof char8_t
  char16_t char32_t concept consteval constexpr constinit co_await co_return co_yield decltype noexcept nullptr requires
  static_assert thread_local and and_eq bitand bitor compl not not_eq or or_eq xor xor_eq _Nullable _Nonnull interface small hyper near far pascal This IN OUT OPTIONAL CONST lpVtbl`.split(/\s+/));

const ident = (s, fallback) => {
  const id = s.replace(/[^A-Za-z0-9_]+/g, '_').replace(/^(?=[0-9])/, '_');
  return !/[A-Za-z0-9]/.test(id) ? fallback : RESERVED.has(id) ? id + '_' : id;
};

// "a, b<c, d>" -> ["a", "b<c, d>"]
function splitTop(s) {
  const out = [];
  let depth = 0, start = 0;
  for (let i = 0; i < s.length; i++) {
    if ('<(['.includes(s[i])) depth++;
    else if ('>)]'.includes(s[i])) depth--;
    else if (s[i] === ',' && !depth) { out.push(s.slice(start, i).trim()); start = i + 1; }
  }
  out.push(s.slice(start).trim());
  return out.filter(x => x);
}

// An interface's name as parts: namespaces, then its own. WinRT-style dotted names are in ABI:: (as the
// SDK's headers have the interop interfaces); one that only an IID names gets one from it.
function nameParts(name) {
  name = name.replace(/\s*\(.*\)$/, '');  // "IUnknown (kernel, punknown.h)"
  const g = name.match(/^(?:IID\s*)?\{([0-9A-Fa-f-]{36})\}$/);
  if (g) return { parts: ['I' + g[1].toUpperCase().replace(/-/g, '_')], abi: false };
  const abi = !name.includes('::') && name.includes('.');
  return { parts: name.split(abi ? '.' : '::').map(p => ident(p, '_')), abi };
}
// How C calls it (as MIDL does, for ABI: __x_ABI_CWindows_CFoo_CIBar).
const cName = ({ parts, abi }) => abi ? `__x_ABI_C${parts.join('_C')}` : parts.join('_');
const cppName = ({ parts, abi }) => (abi ? ['ABI', ...parts] : parts).join('::');
// From inside a namespace, Foo::IBar could be in it.
const absolute = id => id.includes('::') ? '::' + id : id;

// A type as records spell it: { base, konst, tag, ptrs ("*", "&" from the inside out), fn, odd }.
function parse(t) {
  t = t.trim();
  let m = t.match(/^(.*?)\s*\((?:__\w+\s*)?(\*+)\)\s*\((.*)\)\s*(\**)$/);
  if (m) return { fn: { ret: m[1], args: splitTop(m[3]), depth: m[2].length + m[4].length } };
  const q = { base: '', konst: false, tag: '', ptrs: '', odd: false };
  for (;;) {
    if ((m = t.match(/^(.*?)\s*([*&])$/s))) { q.ptrs = m[2] + q.ptrs; t = m[1]; continue; }
    if ((m = t.match(/^(.*?)\s*\b(const|volatile)$/s)) && m[1]) {
      t = m[1];
      // It qualifies what is left of it: a pointer (which doesn't matter here) or the base.
      if (!/[*&]$/.test(t.trim()) && m[2] === 'const') q.konst = true;
      continue;
    }
    break;
  }
  for (;;) {
    if ((m = t.match(/^(const|volatile)\s+(.*)$/s))) { if (m[1] === 'const') q.konst = true; t = m[2]; continue; }
    if ((m = t.match(/^(struct|enum|union|class)\s+(.*)$/s))) { q.tag = m[1] === 'class' ? 'struct' : m[1]; t = m[2]; continue; }
    break;
  }
  if ((m = t.match(/^(.*?)\s*\[[^\]]*\]$/))) { t = m[1]; q.ptrs = '*' + q.ptrs; q.odd = true; }   // WinRT arrays
  if (/^SAFEARRAY\s*\(.*\)$/.test(t)) { t = 'SAFEARRAY'; q.ptrs = '*' + q.ptrs; q.odd = true; }  // type library spelling
  if (t === '<unnamed-tag>' || t === 'enum') { t = 'int'; q.odd = true; }                      // anonymous enums
  q.base = t.trim();
  return q;
}

// What C calls a type that C++ calls by its tag: the Windows headers' typedef (tagRECT, _GUID,
// _tagpropertykey; a handle, HWND__ *). And bool, which C (before C23) doesn't have.
function cTypedef(base, ptrs) {
  if (base === 'bool') return ['BOOLEAN', ptrs];
  if (/^[A-Z][A-Z0-9_]*__$/.test(base) && ptrs.startsWith('*')) return [base.slice(0, -2), ptrs.slice(1)];
  const m = base.match(/^(?:_tag|tag|_)([A-Za-z][A-Za-z0-9_]*)$/);
  if (!m) return [base, ptrs];
  return [/^[a-z0-9_]+$/.test(m[1]) ? m[1].toUpperCase() : m[1], ptrs];
}

// Per header: what it needs declared before its interfaces.
class Context {
  constructor(lang) {
    this.lang = lang;
    this.interfaces = new Set();  // names that are interfaces (as types spell them)
    this.fwd = new Map();         // C: name -> comment;  C++: qualified name -> namespaces, struct
    this.includes = new Set();    // headers besides <windows.h> that its types are in
  }

  // A type: text before the name, text after it, and the original spelling if it had to change.
  type(t, noFn = false) {
    const q = parse(t);
    const c = this.lang === 'c';
    if (q.fn) {
      if (noFn) return { pre: 'void *', post: '', note: t };
      const ret = this.type(q.fn.ret, true);
      const args = q.fn.args.map(a => a === '...' ? a : this.decl(a, ''));
      return { pre: `${ret.pre}(${'*'.repeat(q.fn.depth)}`, post: `)(${args.join(', ') || 'void'})`, note: ret.note && t };
    }
    let base = q.base, note = q.odd;
    // C has pointers where C++ has references; C++ has no pointers to references.
    let ptrs = c ? q.ptrs.replace(/&/g, '*') : q.ptrs.replace(/&(?=.)/g, '*');
    const winrt = WINRT[base];
    if (winrt) [base, ptrs] = [winrt[0], winrt[1] + ptrs];
    const kind = /^[A-Za-z_]\w*(\s+[A-Za-z_]\w*)*$/.test(base) && !/^(struct|union)$/.test(base) ? 'plain'
      : /^\{[0-9a-fA-F-]{36}\}$/.test(base) ? 'iid'
      : /^[A-Za-z_]\w*((::|\.)[A-Za-z_]\w*)+$/.test(base) ? 'qualified'
      : 'opaque';  // templates, NDR's anonymous structs, type libraries' references to what they don't have
    // What can't be declared: by pointer, a void pointer; by value, a struct of its own (never defined).
    const opaque = () => {
      note = true;
      q.konst = false;
      if (ptrs) return ptrs = ptrs.replace(/&/g, '*'), 'void';
      let id = base.replace(/[^A-Za-z0-9_]+/g, '_').replace(/^_+|_+$/g, '');
      if (id.length > 60 || !/^[A-Za-z]/.test(id)) id = `Type_${fnv1a(base)}`;
      if (!this.fwd.has(id)) this.fwd.set(id, c ? '' : [[], id]);
      return id;
    };
    if (kind === 'opaque') base = opaque();
    else if (kind === 'iid' || this.interfaces.has(base)) base = this.interface(base);
    else if (kind === 'qualified') base = this.interface(base, t) ?? opaque();
    else if (c) [base, ptrs] = cTypedef(base, ptrs);
    else if (base === 'tag_inner_PROPVARIANT') base = 'PROPVARIANT';  // in C++, inside tagPROPVARIANT
    if (INCLUDES[base]) this.includes.add(INCLUDES[base]);
    const head = `${q.konst ? 'const ' : ''}${q.tag && kind === 'plain' ? q.tag + ' ' : ''}${base}`;
    return { pre: `${head} ${ptrs}`, post: '', note: note && t };
  }

  // A declaration of a name (or of none) of type t.
  decl(t, name) {
    const x = this.type(t);
    return `${(x.pre + name + x.post).replace(/ $/, '')}${x.note ? ` /* ${x.note.replace(/\*\//g, '* /')} */` : ''}`;
  }

  // An interface (or another type, given its spelling as other) that types refer to, declared before
  // the interfaces: its name there. null: C++ can't declare it (it is in a class, not a namespace).
  interface(name, other = false) {
    const n = nameParts(name);
    if (this.lang === 'c') {
      const id = cName(n);
      if (!this.fwd.has(id)) this.fwd.set(id, other || '');
      return id;
    }
    const id = cppName(n);
    const outer = n.parts.slice(0, -1);
    // A part named like an interface or class is probably one.
    if (other && outer.some(p => this.interfaces.has(p) || /^[IC][A-Z]/.test(p))) return null;
    if (!this.fwd.has(id)) this.fwd.set(id, [n.abi ? ['ABI', ...outer] : outer, n.parts.at(-1)]);
    return absolute(id);
  }

  // Forward declarations (those declared in the header too, which may come after what refers to them).
  forwards() {
    const out = [];
    for (const [id, v] of this.fwd) {
      if (this.lang === 'c') {
        out.push(`#ifndef __${id}_FWD_DEFINED__`, `#define __${id}_FWD_DEFINED__`, `typedef struct ${id} ${id};${v ? ` /* ${v} */` : ''}`, '#endif');
      } else {
        const [ns, own] = v;
        out.push(ns.length ? `${ns.map(p => `namespace ${p} { `).join('')}struct ${own}; ${'}'.repeat(ns.length)}` : `struct ${own};`);
      }
    }
    return out;
  }
}

// Parameters' declarations, with names that can be names and differ (from each other and from those of taken).
function params(m, ctx, taken = []) {
  // Not the names of types either.
  const used = new Set([...taken, ...[m.ret, ...(m.params || []).map(p => p.type)].flatMap(t => (t || '').match(/[A-Za-z_]\w*/g) || [])]);
  return (m.params || []).map((p, i) => {
    let n = p.name ? ident(p.name, `p${i}`) : `p${i}`;
    while (used.has(n)) n += '_';
    used.add(n);
    return ctx.decl(p.type, n);
  });
}

// Comments on what an interface's methods rest on.
function about(e) {
  const g = `{${e.guid.toUpperCase()}}`;
  if (e.headers) return [`${e.name} ${g}, declared in ${e.headers[0][0]}`];
  const s = e.shape || {};
  const from = s.by === 'proxy' ? 'its proxy/stub' : s.by === 'implementations' ? `${s.vftables} implementing vftable${s.vftables === 1 ? '' : 's'}` : 'its use as a base';
  const count = { exact: `${s.slots} methods, as the proxy counts them`, likely: `likely all ${s.slots} methods`,
    at_most: `at most ${s.slots} methods: the last may be the classes' own`, unknown: 'some of its methods' }[s.extent] || '';
  const out = [`${e.name} ${g}`, `Not declared anywhere; reconstructed from ${from}: ${count}.`];
  if (e.vtable.some(m => m.typed && m.typed !== 'declared')) out.push('Types from implementations or the wire (NDR) can be wrong.');
  return out;
}

// The vtable with every slot, ones it doesn't know filled in.
function slots(vt, from = 0) {
  const out = [];
  for (const m of vt) {
    for (let s = out.length ? out.at(-1).slot + 1 : from; s < m.slot; s++) out.push({ slot: s });
    out.push(m);
  }
  return out;
}

const guard = (e, id) => `__${id}_${e.kind === 'dispinterface' ? 'DISPINTERFACE' : 'INTERFACE'}_DEFINED__`;

function cInterface(e, id, ctx) {
  const out = [`#ifndef ${guard(e, id)}`, `#define ${guard(e, id)}`, '', ...about(e).map(l => `/* ${l} */`), `typedef struct ${id}Vtbl {`];
  const used = new Set();
  let group;
  for (const m of slots(e.vtable)) {
    const from = m.from || (m.inherited && e.bases ? e.bases[0] : '') || e.name;
    if (from !== group) out.push(`${group === undefined ? '' : '\n'}    /* ${from} */`), group = from;
    let name = m.name ? ident(m.name.startsWith('~') ? 'Destructor' : m.name, `Slot${m.slot}`) : `Slot${m.slot}`;
    if (used.has(name)) name += `_${m.slot}`;
    used.add(name);
    if (m.ret == null) { out.push(`    void *${name}; /* signature unknown */`); continue; }
    // A struct comes back through a pointer to where it goes, which it returns.
    const ret = ctx.type(m.returns_struct ? m.ret + '*' : m.ret, true);
    const ps = [`${id} *This`, ...m.returns_struct ? [ctx.decl(m.ret + '*', 'RetVal')] : [], ...params(m, ctx, ['This', 'RetVal'])];
    out.push(`    ${ret.pre}(__stdcall *${name})(${ps.join(', ')});${ret.note ? ` /* returns ${ret.note} */` : ''}`);
  }
  out.push(`} ${id}Vtbl;`, '', `struct ${id} {`, `    struct ${id}Vtbl *lpVtbl;`, '};', '', '#endif');
  return out;
}

// base: what to write as its base (null for none); its methods are then the base's.
function cppInterface(e, n, base, ctx) {
  const ns = (n.abi ? ['ABI', ...n.parts] : n.parts).slice(0, -1);
  const id = n.parts.at(-1);
  const g = guard(e, cName(n));
  const out = [`#ifndef ${g}`, `#define ${g}`, '', ...about(e).map(l => `// ${l}`)];
  if (base === undefined) out.push(`// Its base, ${e.bases[0]}, isn't known here: the methods it has from it are declared with its own.`);
  if (ns.length) out.push(ns.map(p => `namespace ${p} {`).join(' '));
  out.push(`struct __declspec(uuid("${e.guid.toUpperCase()}")) __declspec(novtable) ${id}${base ? ` : public ${base}` : ''}`, '{');
  const inherited = m => m.from || m.inherited;
  const vt = base ? e.vtable.filter(m => !inherited(m)) : e.vtable;
  // The same name twice would override a base's method or be an overload, which MSVC puts next to
  // the first in reverse order of declaration. Only names next to each other with different
  // parameters are left as overloads (declared in reverse); any other is given its slot.
  const used = new Set([id, ...(base ? e.vtable.filter(inherited).map(m => ident(m.name || '', '')) : [])]);
  const rows = slots(vt, vt.length ? vt[0].slot : 0).map(m => {
    let name = m.name ? ident(m.name, `Slot${m.slot}`) : `Slot${m.slot}`;
    const dtor = m.name && m.name.startsWith('~');
    if (dtor) name = m.name.slice(1) === id && !used.has('~') ? '~' : 'Destructor';
    const sig = m.ret == null ? null : (m.params || []).map(p => ctx.type(p.type).pre).join(',');
    return { m, name, sig };
  });
  const runs = [];
  for (const r of rows) {
    if (runs.length && runs.at(-1)[0].name === r.name && r.name !== '~') runs.at(-1).push(r);
    else runs.push([r]);
  }
  for (const run of runs) {
    const sigs = run.map(r => r.sig);
    const overloads = run.length > 1 && !used.has(run[0].name) && sigs.every(s => s !== null) && new Set(sigs).size === sigs.length;
    if (overloads) {
      used.add(run[0].name);
      run.reverse();
    } else {
      for (const r of run) {
        if (used.has(r.name)) r.name = r.name === '~' ? 'Destructor' : r.name;
        while (used.has(r.name)) r.name += `_${r.m.slot}`;
        used.add(r.name);
      }
    }
    for (const { m, name } of run) {
      if (name === '~') { out.push(`    virtual ~${id}() {}`); continue; }
      if (m.ret == null) { out.push(`    virtual void STDMETHODCALLTYPE ${name}() = 0; // signature unknown`); continue; }
      const ret = ctx.type(m.ret, true);
      out.push(`    virtual ${ret.pre}STDMETHODCALLTYPE ${name}(${params(m, ctx).join(', ')}) = 0;${ret.note ? ` // returns ${ret.note}` : ''}`);
    }
  }
  out.push('};');
  if (ns.length) out.push('}'.repeat(ns.length));
  out.push('', '#endif');
  return out;
}

export const declarable = e => e && (e.kind === 'interface' || e.kind === 'dispinterface') && !e.winrt && !e.name.includes('<') && (e.vtable || []).length > 0;

// The interface record of an IID, if one can be declared; else why not.
// (Some share one: IDWriteFont3 has IDWriteFont2's. name tells them apart.)
async function byIid(g, data, name) {
  const hit = (await data.byGuid(g)).find(([k]) => k === g);
  const es = hit ? await Promise.all(hit[1].map(data.entity)) : [];
  const e = es.find(x => declarable(x) && x.name === name) || es.find(declarable);
  if (e) return { e };
  const any = es.find(x => x.kind === 'interface' || x.kind === 'dispinterface');
  return { why: !any ? `{${g.toUpperCase()}} (unknown)` : any.winrt ? `${any.name} (WinRT)` : `${any.name} (methods unknown)` };
}

// es: the interfaces to declare, in order. title: comment lines on what the header is of.
// Returns { name: a file name, text }.
export async function makeHeader(lang, title, es, data, notes = []) {
  const ctx = new Context(lang);
  const m = await data.meta();
  const c = lang === 'c';
  const blocks = [];
  const names = new Map();  // record -> name in this header
  // Unique names, in the order declared.
  const nameOf = e => {
    if (names.has(e.id)) return names.get(e.id);
    const n = nameParts(e.name);
    const taken = () => [...names.values()].some(x => (c ? cName(x) : cppName(x)) === (c ? cName(n) : cppName(n)));
    if (taken()) n.parts[n.parts.length - 1] += '_' + e.guid.slice(0, 8).toUpperCase();
    names.set(e.id, n);
    const id = c ? cName(n) : cppName(n);
    ctx.fwd.delete(id);
    ctx.fwd.set(id, c ? '' : [(n.abi ? ['ABI', ...n.parts] : n.parts).slice(0, -1), n.parts.at(-1)]);
    return n;
  };
  for (const e of es) for (const n of [e.name, ...e.interface_refs || []]) ctx.interfaces.add(n);
  const done = new Set();
  // The header that declares an interface, if the C++ includes it ('' for <windows.h>).
  const included = e => INCLUDED.has(e.guid) ? INCLUDED.get(e.guid) : e.headers && UNGUARDED.has(e.headers[0][0].toLowerCase()) ? '' : null;
  // C++ needs bases first.
  async function declare(e) {
    if (done.has(e.id)) return;
    done.add(e.id);
    for (const n of e.interface_refs || []) ctx.interfaces.add(n);
    if (c) { blocks.push(cInterface(e, cName(nameOf(e)), ctx)); return; }
    const inc = included(e);
    if (inc !== null) {
      if (inc) ctx.includes.add(inc);
      if (es.includes(e)) blocks.push([`// ${e.name} {${e.guid.toUpperCase()}} is declared in <${inc || 'windows.h'}>.`]);
      return;
    }
    let base = null;
    if (e.bases && e.bases.length) {
      const g = ((e.links || {})[e.bases[0]] || '').match(/^\/g\/([0-9a-f-]{36})$/);
      const b = g ? (await byIid(g[1], data, e.bases[0])).e : null;
      if (b && b !== e && b.id !== e.id && b.vtable.length === e.vtable.filter(x => x.from || x.inherited).length) {
        await declare(b);
        base = included(b) !== null ? b.name.replace(/\s*\(.*\)$/, '') : absolute(cppName(nameOf(b)));
      } else {
        base = undefined;
      }
    }
    blocks.push(cppInterface(e, nameOf(e), base, ctx));
  }
  for (const e of es) if (c || included(e) === null) nameOf(e);
  for (const e of es) await declare(e);
  const from = `Windows build ${m.windows}, Windows SDK ${m.sdk}`;
  const head = c
    ? ['/*', ...title.map(l => ` * ${l}`), ` * ${from}.`, ...notes.map(l => ` * ${l}`),
      ` * HRESULT, GUID and the other Windows types are those of <windows.h>${[...ctx.includes].sort().map(h => `, <${h}>`).join('')} (or of a Ghidra data type archive).`, ' */']
    : [...title.map(l => `// ${l}`), `// ${from}.`, ...notes.map(l => `// ${l}`), '#pragma once', '#include <windows.h>',
      ...[...ctx.includes].sort().map(h => `#include <${h}>`)];
  const fwd = ctx.forwards();
  const text = [head, fwd.length ? fwd : null, ...blocks].filter(x => x).map(b => b.join('\n')).join('\n\n') + '\n';
  const file = ident(es.length === 1 ? cName(nameParts(es[0].name)) : title[0].split(' ')[0], 'interfaces');
  return { name: `${file}.${c ? 'h' : 'hpp'}`, text };
}

// What an implementation answers: the interfaces to declare, and lines on those that aren't.
export async function implementationInterfaces(e, data) {
  const es = [], left = [];
  const seen = new Set();
  for (const i of e.interfaces) {
    if (!i.iid || seen.has(i.iid)) continue;
    seen.add(i.iid);
    if (INCLUDED.has(i.iid)) continue;
    const r = await byIid(i.iid, data);
    if (r.e) es.push(r.e);
    else left.push(r.why);
  }
  return { es, notes: left.length ? [`Also answers, not declared here: ${left.join(', ')}.`] : [] };
}
