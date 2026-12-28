#!/usr/bin/env node
// Lists the unique web addresses in text files (chat exports, notes, Markdown). Prints URLs only, never the surrounding text.
// Usage: extract-urls.mjs <file> [<file> ...]
import fs from 'node:fs';

const NOT_SITES = /(^|\.)(docs|drive|meet)\.google\.com$|^maps\.app\.goo\.gl$|^chat\.whatsapp\.com$|(^|\.)zoom\.us$/;
const TRACKING = /^(utm_|gad_|h_|mc_)|^(gclid|gbraid|wbraid|fbclid|igsh|si)$/i;
if (process.argv.length < 3) {
  console.error('Usage: extract-urls.mjs <file> [<file> ...]');
  process.exit(1);
}
const sites = new Map(),
  privateLinks = new Set();
for (const file of process.argv.slice(2)) {
  for (const [raw] of fs.readFileSync(file, 'utf8').matchAll(/https?:\/\/[^\s<>"'\u200e\u200f\u202a-\u202e]+/gi)) {
    let u;
    try {
      u = new URL(raw.replace(/[).,;:!?*_\]}]+$/, ''));
    } catch {
      continue;
    }
    if (NOT_SITES.test(u.host)) {
      privateLinks.add(u.host + u.pathname);
      continue;
    }
    for (const k of [...u.searchParams.keys()]) if (TRACKING.test(k)) u.searchParams.delete(k);
    u.hash = '';
    u.pathname = u.pathname.replace(/\/+$/, '') || '/';
    if (!sites.has(u.host)) sites.set(u.host, new Set());
    sites.get(u.host).add(u.href);
  }
}
for (const set of sites.values()) for (const u of set) console.log(u);
console.error(
  `${[...sites.values()].reduce((n, s) => n + s.size, 0)} unique addresses on ${sites.size} hosts; ${privateLinks.size} private document, meeting or map links left out`,
);
