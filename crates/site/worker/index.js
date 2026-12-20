// Cloudflare Worker: renders the page of a GUID, WinRT type or implementation from the data files, searches
// them (/?q=, and /search.json for the browser's search as you type), and passes /data/ through. (/static/,
// robots.txt and the sitemaps are served without it: see wrangler.toml.)
//
// Responses are kept by Workers Cache, which sits in front of this and is keyed by path, query and
// Worker version, but not by host: nothing here may depend on the request's host. A deployment
// (which is also how data changes) starts with an empty cache, so anything may stay in it for long.
import { normGuid, reader, renderResults, urlOf } from '../web/common.js';
import { searcher } from '../web/search.js';
import { declarable, implementationInterfaces, makeHeader } from './headers.js';
import { choicePage, guidPage, homePage, implementationPage, missingPage, shell, winrtPage } from './render.js';

const EDGE_SECONDS = 30 * 24 * 3600;

const headers = browserSeconds => ({
  'Content-Type': 'text/html; charset=utf-8',
  'Cache-Control': `public, max-age=${browserSeconds}`,
  'Cloudflare-CDN-Cache-Control': `public, max-age=${EDGE_SECONDS}`,
});

const redirect = path => ({ redirect: path });

// The query of /?q= or /search.json?q=, as searched for: '' if none.
const query = url => (url.searchParams.get('q') || '').trim();

// A page shown with the results of searching for q over it; the browser shows the page again when the
// search is cleared.
async function withResults(page, q, search) {
  return { ...page, title: `Search: ${q}`, noindex: true, search: q, under: page, main: renderResults(await search(q), q) };
}

// The page for a URL: what render.js makes, or a redirect to the canonical one.
async function route(url, data) {
  let path;
  try {
    path = decodeURIComponent(url.pathname);
  } catch {
    return missingPage();
  }
  if (path === '/') {
    const q = query(url);
    return { ...homePage(await data.meta()), ...(q && { search: q }) };
  }
  let m;
  if ((m = path.match(/^\/g\/([^/]+)\/?$/))) {
    const g = normGuid(m[1]);
    const hit = /^[0-9a-f-]{36}$/.test(g) && (await data.byGuid(g))[0];
    if (!hit) return missingPage(m[1]);
    if (path !== `/g/${g}`) return redirect(`/g/${g}`);
    return guidPage(g, await Promise.all(hit[1].map(data.entity)));
  }
  if ((m = path.match(/^\/winrt\/([^/]+)\/?$/))) {
    const es = await Promise.all((await data.byName(m[1])).map(data.entity));
    // The types that have their page here, even if others (often their CLSID) share the name.
    const own = es.filter(e => !e.guid && path === `/winrt/${e.name}`);
    if (own.length) return winrtPage(own, es.filter(e => !own.includes(e)));
    const exact = es.filter(e => e.name === m[1] || (e.aliases || []).includes(m[1]));
    const pick = exact.length ? exact : es;
    if (!pick.length) return missingPage(m[1]);
    if (pick.length > 1) return choicePage(m[1], pick);
    // Spelled differently, or a type that has a GUID: that lives at its GUID URL.
    return redirect(urlOf(pick[0]));
  }
  if ((m = path.match(/^\/impl\/(.+)\/([^/]+)\/?$/i))) {
    // Mirrors file_key() in ../src/implementations.rs.
    const id = await data.byPlace(m[1].toLowerCase().replace(/%/g, '').replace(/\\/g, '/'), m[2].toLowerCase());
    if (id === null) return missingPage();
    const e = await data.entity(id);
    return path === decodeURIComponent(e.url) ? implementationPage(e) : redirect(e.url);
  }
  return missingPage();
}

// ?header=c or ?header=cpp on the page of a GUID or of an implementation: a header declaring its
// interfaces (see headers.js). null if there isn't one.
async function header(url, data) {
  const lang = url.searchParams.get('header');
  if (lang !== 'c' && lang !== 'cpp') return null;
  let path;
  try {
    path = decodeURIComponent(url.pathname);
  } catch {
    return null;
  }
  const { url: origin } = await data.meta();
  const link = origin ? origin + url.pathname : url.pathname;
  let m;
  if ((m = path.match(/^\/g\/([0-9a-f-]{36})$/))) {
    const hit = (await data.byGuid(m[1])).find(([g]) => g === m[1]);
    const es = hit ? (await Promise.all(hit[1].map(data.entity))).filter(declarable) : [];
    return es.length ? makeHeader(lang, [es.map(e => e.name).join(', '), link], es, data) : null;
  }
  if ((m = path.match(/^\/impl\/(.+)\/([^/]+)$/i))) {
    const id = await data.byPlace(m[1].toLowerCase().replace(/%/g, '').replace(/\\/g, '/'), m[2].toLowerCase());
    if (id === null) return null;
    const e = await data.entity(id);
    const { es, notes } = await implementationInterfaces(e, data);
    const title = [`${e.name} (${e.file.split('\\').pop()}): the interfaces it answers`, link];
    return es.length ? makeHeader(lang, title, es, data, notes) : null;
  }
  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/data/')) {
      // Data files are stored gzip'd and decompressed by the client, so they are served as they are.
      const res = await env.ASSETS.fetch(request);
      if (!url.pathname.endsWith('.gz')) return res;
      const h = new Headers(res.headers);
      h.set('Content-Type', 'application/octet-stream');
      h.delete('Content-Encoding');
      h.set('Cache-Control', 'public, max-age=3600');
      return new Response(res.body, { status: res.status, headers: h, encodeBody: 'manual' });
    }
    try {
      const data = reader(path => env.ASSETS.fetch(new Request(new URL('/data/' + path, url))));
      const search = searcher(data);
      if (url.pathname === '/search.json') {
        return new Response(JSON.stringify(await search(query(url))), { headers: { ...headers(3600),
          'Content-Type': 'application/json; charset=utf-8', 'X-Robots-Tag': 'noindex' } });
      }
      if (url.searchParams.has('header')) {
        const h = await header(url, data);
        if (!h) return new Response('No interfaces to declare.\n', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'public, max-age=60' } });
        return new Response(h.text, { headers: { ...headers(3600), 'Content-Type': 'text/plain; charset=utf-8',
          'Content-Disposition': `inline; filename="${h.name}"`, 'X-Robots-Tag': 'noindex' } });
      }
      let page = await route(url, data);
      if (page.search) page = await withResults(page, page.search, search);
      if (page.redirect) return new Response(null, { status: 301, headers: { ...headers(3600), Location: page.redirect } });
      const status = page.status || 200;
      return new Response(shell(page, (await data.meta()).url), { status, headers: headers(status === 200 ? 3600 : 60) });
    } catch (err) {
      console.error(err);
      return new Response('Something went wrong.', { status: 500, headers: { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' } });
    }
  },
};
