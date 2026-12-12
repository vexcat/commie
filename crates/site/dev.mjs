#!/usr/bin/env node
// Local preview: runs worker/index.js over a site directory, without Workers Cache.
//
// Usage: dev.mjs [site_dir] [port] [host]
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, resolve, sep } from 'node:path';
import worker from './worker/index.js';

const [dir = 'out/site', port = '8787', host = '127.0.0.1'] = process.argv.slice(2);
const root = resolve(dir);
const types = { '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.xml': 'application/xml', '.txt': 'text/plain',
  '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };

// Stands in for the static assets binding.
const ASSETS = {
  async fetch(request) {
    const path = resolve(root, '.' + decodeURIComponent(new URL(request.url).pathname));
    const body = path.startsWith(root + sep) && await readFile(path).catch(() => null);
    if (!body) return new Response('Not found', { status: 404 });
    return new Response(body, { headers: { 'Content-Type': types[extname(path)] || 'application/octet-stream' } });
  },
};

createServer(async (req, res) => {
  try {
    const request = new Request(new URL(req.url, 'http://localhost'), { method: req.method });
    // As run_worker_first in wrangler.toml has it.
    let r = /^\/(static\/|sitemap\/|sitemap\.xml$|robots\.txt$)/.test(new URL(request.url).pathname) ? await ASSETS.fetch(request) : null;
    if (!r || r.status === 404) r = await worker.fetch(request, { ASSETS });
    res.writeHead(r.status, Object.fromEntries(r.headers));
    res.end(Buffer.from(await r.arrayBuffer()));
  } catch (err) {
    console.error(err);
    res.writeHead(500).end();
  }
}).listen(Number(port), host, () => console.log(`http://${host}:${port}/`));
