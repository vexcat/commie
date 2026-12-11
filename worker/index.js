// Cloudflare Worker: serves the HTML shell for page routes; everything under /data and
// /static comes from the static assets binding. Data files are stored gzip'd and are
// decompressed by app.js, so they are served as-is.
const SHELL = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>commie</title>
<link rel="stylesheet" href="/static/app.css">
</head><body>
<header><a class="home" href="/">commie</a>
<input id="q" type="search" placeholder="Interface, class, method or GUID" autocomplete="off" autofocus></header>
<main id="main"></main>
<script type="module" src="/static/app.js"></script>
</body></html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/data/') || url.pathname.startsWith('/static/')) {
      const res = await env.ASSETS.fetch(request);
      if (!url.pathname.endsWith('.gz')) return res;
      const h = new Headers(res.headers);
      h.set('Content-Type', 'application/octet-stream');
      h.delete('Content-Encoding');
      h.set('Cache-Control', 'public, max-age=3600');
      return new Response(res.body, { status: res.status, headers: h, encodeBody: 'manual' });
    }
    return new Response(SHELL, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
  },
};
