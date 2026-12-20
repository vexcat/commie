// Search over the index files (see crates/site/src/index.rs): trigrams over a sorted name catalog,
// exact names, GUIDs. It needs only a reader (common.js), so it runs wherever the data files can be read:
// the worker runs it for /?q= and /search.json, and the browser could again, over /data/.
import { normGuid, urlOf } from './common.js';

const toHex = s => [...new TextEncoder().encode(s)].map(b => b.toString(16).padStart(2, '0')).join('');
const GUID_RE = /^\{?[0-9a-f]{8}(-[0-9a-f]{0,4}){0,4}[0-9a-f-]*\}?$/i;

// The most results a search gives.
export const LIMIT = 100;

// Trigrams intersected: enough to leave few candidates, which are then checked against the catalog.
const ENOUGH = 256, MOST_TRIGRAMS = 8;

// search(q): up to LIMIT of { name, kind, url }, best first.
//
// Trigram shards and catalog chunks (up to 1 MB of JSON, 3.5 MB parsed) are parsed one at a time and not
// kept, so that a search fits in a worker's 128 MB however many it reads. The next few are fetched
// meanwhile (up to 270 KB each, compressed): one after another, fetching would take seconds.
export function searcher({ load, parse, meta, entity, byName, byGuid }) {
  // The JSON of each of paths (null if missing), in order, fetching `ahead` of them at a time.
  async function* inOrder(paths, ahead = 8) {
    const pending = [];
    let next = 0;
    while (pending.length || next < paths.length) {
      while (next < paths.length && pending.length < ahead) {
        const p = load(paths[next++]);
        p.catch(() => {});  // If the search stops before it gets to it.
        pending.push(p);
      }
      yield await parse(await pending.shift());
    }
  }

  // A trigram's name ids, from its shard.
  function postings(shard, tri) {
    if (!shard || !Object.hasOwn(shard, tri)) return [];
    let acc = 0;
    return shard[tri].map(x => (acc += x));
  }

  return async function search(q) {
    q = q.trim();
    if (!q) return [];
    if (GUID_RE.test(q) && q.replace(/[^0-9a-f]/gi, '').length >= 8) {
      const out = [];
      for (const [g, ids] of await byGuid(normGuid(q))) for (const id of ids) {
        const e = await entity(id);
        out.push({ name: e.name, kind: e.kind, url: `/g/${g}` });
      }
      return out.slice(0, LIMIT);
    }
    const lc = q.toLowerCase();
    const chars = [...lc];
    if (chars.length < 3) {
      const ids = await byName(q);
      return Promise.all(ids.slice(0, LIMIT).map(async id => { const e = await entity(id); return { name: e.name, kind: e.kind, url: urlOf(e) }; }));
    }
    // Those that don't overlap first, so the first few cover the whole query.
    const tris = new Set();
    for (const step of [3, 1]) for (let i = 0; i + 3 <= chars.length; i += step) tris.add(chars.slice(i, i + 3).join(''));
    const use = [...tris].slice(0, MOST_TRIGRAMS);
    let cand = null, i = 0;
    for await (const shard of inOrder(use.map(t => `t/${toHex([...t].slice(0, 2).join(''))}.json.gz`))) {
      const l = postings(shard, use[i++]);
      if (cand === null) cand = l;
      else { const s = new Set(l); cand = cand.filter(x => s.has(x)); }
      if (!cand.length || cand.length <= ENOUGH) break;
    }
    // Name ids are ordered by (length, name), so earlier = shorter = better. One catalog chunk at a time:
    // they are about 1 MB each, and the candidates of a rare query can be spread over all of them.
    const size = (await meta()).catalog_chunk;
    const chunks = [...new Set(cand.map(x => Math.floor(x / size)))];
    const out = [];
    let j = 0;
    for await (const chunk of inOrder(chunks.map(n => `c/${n}.json.gz`))) {
      if (!chunk) throw new Error('A catalog chunk is missing.');
      for (const n = Math.floor(cand[j] / size); j < cand.length && Math.floor(cand[j] / size) === n; j++) {
        const [name, kind, url] = chunk[cand[j] % size];
        if (name.toLowerCase().includes(lc)) out.push({ name, kind, url });
      }
      if (out.length >= 2 * LIMIT) break;
    }
    const rank = r => { const n = r.name.toLowerCase(); return n === lc ? 0 : n.startsWith(lc) ? 1 : n.includes('::' + lc) || n.endsWith('.' + lc) ? 2 : 3; };
    return out.map((r, i) => [rank(r), i, r]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(x => x[2]).slice(0, LIMIT);
  };
}
