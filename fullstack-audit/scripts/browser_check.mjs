#!/usr/bin/env node
/**
 * fullstack-audit browser check: rendered QA smoke test with Playwright (Chromium).
 *
 * For every route x viewport it records:
 *   page identity (status, final URL, title), blank-page and framework error-overlay detection,
 *   console errors/warnings, uncaught page errors, failed requests and 4xx/5xx responses,
 *   horizontal overflow (and the elements that start it), basic accessibility gaps,
 *   small touch targets (mobile), viewport meta, auth-looking tokens in Web Storage,
 *   security headers of the document response, cookie flags, and a screenshot.
 *
 * It does NOT click through flows: exercise the app's real user flows separately.
 * Only point it at apps you own or are authorized to test (localhost / staging by default).
 *
 * Usage:
 *   node browser_check.mjs <baseUrl> [--routes /,/login] [--out ./audit-browser]
 *        [--viewports desktop,mobile] [--timeout 20000] [--full-page]
 *        [--storage-state state.json] [--header "Authorization: Bearer x"]
 */
import { createRequire } from 'node:module';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SENSITIVE_PARAM_RX = /(?:token|key|secret|code|auth)/i;

export function redactUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return rawUrl;
  try {
    const parsed = new URL(rawUrl);
    let changed = false;
    for (const [k] of parsed.searchParams) {
      if (SENSITIVE_PARAM_RX.test(k)) {
        parsed.searchParams.set(k, 'REDACTED');
        changed = true;
      }
    }
    return changed ? parsed.toString() : rawUrl;
  } catch {
    return rawUrl;
  }
}

export function extractHeaderSecrets(headerArgs) {
  const secrets = new Set();
  for (const h of headerArgs) {
    const idx = h.indexOf(':');
    if (idx === -1) continue;
    const val = h.slice(idx + 1).trim();
    if (!val) continue;
    secrets.add(val);
    const parts = val.split(/\s+/);
    if (parts.length === 2 && parts[1].length >= 4) {
      secrets.add(parts[1]);
    }
  }
  return [...secrets].sort((a, b) => b.length - a.length);
}

export function redactText(text, extraSecrets = []) {
  if (!text || typeof text !== 'string') return text;
  let out = text;
  for (const secret of extraSecrets) {
    if (secret) out = out.split(secret).join('[REDACTED]');
  }
  out = out
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}/gi, '$1 [REDACTED]')
    .replace(/https?:\/\/[^\s"'<>)]+/gi, (m) => redactUrl(m));
  return out;
}

async function main() {
// ---------- args ----------
const argv = process.argv.slice(2);
if (!argv[0] || argv[0].startsWith('--')) {
  console.error('usage: node browser_check.mjs <baseUrl> [--routes /,/login] [--out dir] [--viewports desktop,mobile]');
  process.exit(2);
}
const baseUrl = argv[0].replace(/\/+$/, '');
const opt = (name, def) => {
  const i = argv.indexOf(`--${name}`);
  return i > -1 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : def;
};
const flag = (name) => argv.includes(`--${name}`);
// Git Bash (MSYS) rewrites args that start with "/" into Windows paths ("/login" -> "C:/Program Files/Git/login").
// Undo that, and accept routes with or without a leading slash.
const normalizeRoute = (r) => {
  let s = r.trim().replace(/\\/g, '/');
  s = s.replace(/^[A-Za-z]:\/(?:.*?\/)?Git\//i, '/');
  if (/^[A-Za-z]:\//.test(s)) {
    console.error(`Route "${r}" looks like a Windows path. In Git Bash, set MSYS_NO_PATHCONV=1 or pass routes without the leading slash.`);
    process.exit(2);
  }
  return s.startsWith('/') ? s : `/${s}`;
};
const routes = opt('routes', '/').split(',').filter((r) => r.trim()).map(normalizeRoute);
if (!/^https?:\/\//i.test(argv[0])) {
  console.error(`Base URL must start with http:// or https:// (got "${argv[0]}").`);
  process.exit(2);
}
const outDir = path.resolve(opt('out', './audit-browser'));
const timeout = Number(opt('timeout', '20000'));
const fullPage = flag('full-page');
const storageState = opt('storage-state', undefined);
const headerArgs = [];
argv.forEach((a, i) => { if (a === '--header' && argv[i + 1]) headerArgs.push(argv[i + 1]); });
const headerSecrets = extractHeaderSecrets(headerArgs);
const extraHTTPHeaders = Object.fromEntries(
  headerArgs.map((h) => [h.slice(0, h.indexOf(':')).trim(), h.slice(h.indexOf(':') + 1).trim()]),
);
const VIEWPORTS = {
  desktop: { viewport: { width: 1366, height: 768 }, isMobile: false, hasTouch: false },
  mobile: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2 },
  tablet: { viewport: { width: 820, height: 1180 }, isMobile: true, hasTouch: true },
};
const viewports = opt('viewports', 'desktop,mobile').split(',').filter((v) => VIEWPORTS[v]);

// ---------- resolve playwright (local install first, then global) ----------
function loadPlaywright() {
  const localRequire = createRequire(import.meta.url);
  const tries = [() => localRequire('playwright'), () => createRequire(path.join(process.cwd(), 'noop.js'))('playwright')];
  try {
    const globalRoot = execSync('npm root -g', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    tries.push(() => createRequire(path.join(globalRoot, 'noop.js'))('playwright'));
  } catch { /* npm not on PATH */ }
  for (const t of tries) {
    try { return t(); } catch { /* next */ }
  }
  console.error('Playwright not found. Install it (npm i -D playwright && npx playwright install chromium) or globally (npm i -g playwright).');
  process.exit(3);
}
const { chromium } = loadPlaywright();

// ---------- in-page inspection ----------
function inspectPage(expectedWidth) {
  // Mobile emulation zooms out to fit overflowing content, which inflates innerWidth: use the configured width.
  const vw = Math.min(window.innerWidth, document.documentElement.clientWidth || Infinity, expectedWidth || Infinity);
  const describe = (el) => {
    let s = el.tagName.toLowerCase();
    if (el.id) s += `#${el.id}`;
    const cls = (typeof el.className === 'string' ? el.className : '').trim().split(/\s+/).filter(Boolean).slice(0, 3);
    if (cls.length) s += '.' + cls.join('.');
    return s;
  };
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none' && Number(cs.opacity) > 0;
  };
  const accName = (el) => {
    const t = (el.getAttribute('aria-label') || el.getAttribute('title') || '').trim();
    if (t) return t;
    const lb = el.getAttribute('aria-labelledby');
    if (lb) {
      const txt = lb.split(/\s+/).map((id) => document.getElementById(id)?.textContent || '').join(' ').trim();
      if (txt) return txt;
    }
    const imgAlt = [...el.querySelectorAll('img[alt], svg[aria-label]')].map((i) => i.getAttribute('alt') || i.getAttribute('aria-label')).join(' ').trim();
    return (el.innerText || el.textContent || '').trim() || imgAlt || (el.value && el.type !== 'text' ? String(el.value) : '');
  };

  const bodyText = (document.body?.innerText || '').trim();
  const overlaySelectors = ['nextjs-portal', '[data-nextjs-dialog]', '[data-nextjs-toast-errors]', 'vite-error-overlay', '#webpack-dev-server-client-overlay', '#react-refresh-overlay', '.vite-error-overlay', 'astro-dev-overlay [data-error]'];
  const overlayHit = overlaySelectors.find((s) => {
    try { return document.querySelector(s); } catch { return false; }
  });
  const errorText = /Unhandled Runtime Error|Application error: a client-side exception|Internal Server Error|Server Error|Something went wrong|Cannot GET \//i.exec(bodyText.slice(0, 2000));

  // horizontal overflow and the elements that start it
  const docWidth = document.documentElement.scrollWidth;
  const overflowOffenders = [];
  if (docWidth > vw + 1) {
    for (const el of document.body.querySelectorAll('*')) {
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.right <= vw + 1) continue;
      const p = el.parentElement;
      const pr = p ? p.getBoundingClientRect() : null;
      if (!pr || pr.right <= vw + 1 || p === document.body) {
        overflowOffenders.push({ el: describe(el), right: Math.round(r.right), width: Math.round(r.width) });
        if (overflowOffenders.length >= 8) break;
      }
    }
  }

  // accessibility basics
  const imgsNoAlt = [...document.querySelectorAll('img:not([alt])')].filter(visible).map((i) => (i.getAttribute('src') || '').slice(0, 80));
  const interactive = [...document.querySelectorAll('button, a[href], [role="button"], [role="link"], input[type="submit"], input[type="button"]')].filter(visible);
  const unnamed = interactive.filter((el) => !accName(el)).map(describe);
  // names that are only a number or a symbol (icon button whose only text is a badge count)
  interactive.forEach((el) => {
    const n = accName(el);
    if (n && /^[\d\s\W]{1,3}$/.test(n) && !/^[A-Za-z]/.test(n)) unnamed.push(`${describe(el)} (name is only "${n}")`);
  });
  const fields = [...document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]):not([type="button"]):not([type="reset"]):not([type="image"]), select, textarea')].filter(visible);
  const unlabeled = fields.filter((f) => {
    if (f.getAttribute('aria-label') || f.getAttribute('aria-labelledby') || f.getAttribute('title')) return false;
    if (f.labels && f.labels.length && [...f.labels].some((l) => l.textContent.trim())) return false;
    return true;
  }).map((f) => `${describe(f)}${f.name ? `[name=${f.name}]` : ''}${f.placeholder ? ` (placeholder only: "${f.placeholder.slice(0, 30)}")` : ''}`);
  const clickableDivs = [...document.querySelectorAll('div[onclick], span[onclick]')].filter((e) => !e.getAttribute('role') || e.tabIndex < 0).map(describe);
  const ids = {};
  document.querySelectorAll('[id]').forEach((e) => { ids[e.id] = (ids[e.id] || 0) + 1; });
  const dupIds = Object.entries(ids).filter(([, n]) => n > 1).map(([id, n]) => `${id} x${n}`);
  const smallTargets = interactive.filter((el) => {
    const r = el.getBoundingClientRect();
    const inlineText = el.tagName === 'A' && getComputedStyle(el).display === 'inline';
    return !inlineText && (r.width < 24 || r.height < 24);
  }).map((el) => { const r = el.getBoundingClientRect(); return `${describe(el)} ${Math.round(r.width)}x${Math.round(r.height)}`; });

  // storage
  const tokenRx = /token|jwt|auth|session|access|refresh|bearer/i;
  const storage = [];
  for (const [name, st] of [['localStorage', window.localStorage], ['sessionStorage', window.sessionStorage]]) {
    try {
      for (let i = 0; i < st.length; i++) {
        const k = st.key(i);
        if (tokenRx.test(k)) storage.push(`${name}.${k}`);
      }
    } catch { /* blocked */ }
  }
  const mixed = location.protocol === 'https:'
    ? performance.getEntriesByType('resource').map((e) => e.name).filter((n) => n.startsWith('http:')).slice(0, 10)
    : [];

  return {
    title: document.title,
    url: location.href,
    bodyTextLength: bodyText.length,
    hasMedia: !!document.querySelector('img, canvas, svg, video'),
    textSample: bodyText.slice(0, 200),
    overlay: overlayHit || (errorText ? `error text: "${errorText[0]}"` : null),
    viewportMeta: !!document.querySelector('meta[name="viewport"]'),
    lang: document.documentElement.getAttribute('lang'),
    h1Count: document.querySelectorAll('h1').length,
    docWidth, viewportWidth: vw, overflowOffenders,
    a11y: { imgsNoAlt, unnamed, unlabeled, clickableDivs, dupIds, smallTargets },
    storage, mixed,
  };
}

const SESSIONISH = /sess|sid|token|auth|jwt|login|remember|connect\.sid|laravel_session|phpsessid|_session$/i;
const slug = (r) => (r === '/' ? 'home' : r.replace(/^\//, '').replace(/[^\w.-]+/g, '_').slice(0, 60));

// ---------- run ----------
fs.mkdirSync(outDir, { recursive: true });
let browser;
try {
  browser = await chromium.launch({ headless: true });
} catch (e) {
  console.error(`Could not launch Chromium: ${e.message.split('\n')[0]}\nTry: npx playwright install chromium`);
  process.exit(4);
}

const results = [];
const baseOrigin = new URL(baseUrl).origin;
for (const vpName of viewports) {
  const context = await browser.newContext({
    ...VIEWPORTS[vpName],
    ignoreHTTPSErrors: false,
    ...(storageState ? { storageState } : {}),
    ...(Object.keys(extraHTTPHeaders).length ? { extraHTTPHeaders } : {}),
  });
  for (const route of routes) {
    const url = new URL(route, baseUrl + '/').toString();
    const page = await context.newPage();
    const consoleMsgs = [];
    const pageErrors = [];
    const failed = [];
    const badResponses = [];
    page.on('console', (m) => {
      if (m.type() === 'error' || m.type() === 'warning') consoleMsgs.push({ type: m.type(), text: redactText(m.text(), headerSecrets).slice(0, 400) });
    });
    page.on('pageerror', (e) => pageErrors.push(redactText(String(e.message || e), headerSecrets).slice(0, 400)));
    page.on('requestfailed', (r) => {
      const err = redactText(r.failure()?.errorText || '', headerSecrets);
      if (!/ERR_ABORTED/.test(err) || r.resourceType() === 'document') failed.push({ url: redactUrl(r.url()).slice(0, 200), type: r.resourceType(), error: err });
    });
    page.on('response', (r) => {
      if (r.status() >= 400) badResponses.push({ url: redactUrl(r.url()).slice(0, 200), status: r.status(), type: r.request().resourceType(), sameOrigin: r.url().startsWith(baseOrigin) });
    });

    const rec = { route, viewport: vpName, url: redactUrl(url) };
    const t0 = Date.now();
    try {
      const resp = await page.goto(url, { waitUntil: 'load', timeout });
      await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => {});
      await page.waitForTimeout(300);
      rec.status = resp ? resp.status() : null;
      rec.loadMs = Date.now() - t0;
      if (resp && vpName === viewports[0]) {
        const h = resp.headers();
        const https = url.startsWith('https:');
        rec.securityHeaders = {
          'content-security-policy': h['content-security-policy'] || null,
          'x-frame-options / frame-ancestors': h['x-frame-options'] || (/(^|;)\s*frame-ancestors/i.test(h['content-security-policy'] || '') ? 'via CSP' : null),
          'strict-transport-security': https ? (h['strict-transport-security'] || null) : 'n/a (http)',
          'x-content-type-options': h['x-content-type-options'] || null,
          'referrer-policy': h['referrer-policy'] || null,
          'x-powered-by (should be absent)': h['x-powered-by'] || 'absent',
        };
      }
      const pageData = await page.evaluate(inspectPage, VIEWPORTS[vpName].viewport.width);
      pageData.url = redactUrl(pageData.url);
      pageData.textSample = redactText(pageData.textSample, headerSecrets);
      if (Array.isArray(pageData.mixed)) pageData.mixed = pageData.mixed.map((m) => redactUrl(m));
      Object.assign(rec, pageData);
    } catch (e) {
      rec.navigationError = redactText(e.message.split('\n')[0], headerSecrets);
    }
    const shot = path.join(outDir, `${vpName}-${slug(route)}.png`);
    await page.screenshot({ path: shot, fullPage }).catch(() => {});
    rec.screenshot = shot;
    rec.console = consoleMsgs;
    rec.pageErrors = pageErrors;
    rec.failedRequests = failed;
    rec.badResponses = badResponses;
    results.push(rec);
    await page.close();
  }
  if (vpName === viewports[0]) {
    const https = baseUrl.startsWith('https:');
    results.cookies = (await context.cookies()).map((c) => ({
      name: c.name, domain: c.domain, httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite,
      sessionLike: SESSIONISH.test(c.name),
      issues: [
        SESSIONISH.test(c.name) && !c.httpOnly ? 'session-like cookie without HttpOnly' : null,
        https && !c.secure ? 'not Secure on HTTPS' : null,
        c.sameSite === 'None' && !c.secure ? 'SameSite=None without Secure' : null,
      ].filter(Boolean),
    }));
  }
  await context.close();
}
await browser.close();

// ---------- verdicts ----------
const rows = results.map((r) => {
  const consoleErrors = (r.console || []).filter((c) => c.type === 'error');
  const ownBad = (r.badResponses || []).filter((b) => b.sameOrigin && !/favicon/.test(b.url));
  const checks = {
    identity: !r.navigationError && r.status && r.status < 400 ? 'PASS' : `FAIL (${r.navigationError || r.status})`,
    notBlank: r.navigationError ? 'n/a' : (r.bodyTextLength > 20 || r.hasMedia ? 'PASS' : `FAIL (${r.bodyTextLength} chars)`),
    noOverlay: r.overlay ? `FAIL (${r.overlay})` : 'PASS',
    console: r.pageErrors?.length || consoleErrors.length ? `FAIL (${r.pageErrors.length} uncaught, ${consoleErrors.length} errors)` : 'PASS',
    network: (r.failedRequests?.length || ownBad.length) ? `FAIL (${r.failedRequests.length} failed, ${ownBad.length} 4xx/5xx)` : 'PASS',
    overflow: r.navigationError ? 'n/a' : (!r.viewportMeta && r.viewport !== 'desktop' ? 'n/a (no viewport meta)' : (r.docWidth > r.viewportWidth + 1 ? `FAIL (${r.docWidth}px > ${r.viewportWidth}px)` : 'PASS')),
  };
  return { r, checks };
});

const safeBaseUrl = redactUrl(baseUrl);
const safeRoutes = routes.map((r) => redactUrl(`http://placeholder${r}`).replace(/^http:\/\/placeholder/, ''));
const md = [];
md.push(`# Browser check: ${safeBaseUrl}`);
md.push(`Generated ${new Date().toISOString()} · viewports: ${viewports.join(', ')} · routes: ${safeRoutes.join(', ')}`);
md.push('\n> Automated smoke checks only. Look at the screenshots, then exercise the real user flows (forms, login, checkout, error paths).\n');
md.push('| Route | Viewport | Status | Identity | Not blank | No overlay | Console | Network | Overflow |');
md.push('|---|---|---|---|---|---|---|---|---|');
for (const { r, checks } of rows) {
  md.push(`| \`${r.route}\` | ${r.viewport} | ${r.status ?? '-'} | ${checks.identity} | ${checks.notBlank} | ${checks.noOverlay} | ${checks.console} | ${checks.network} | ${checks.overflow} |`);
}
for (const { r } of rows) {
  md.push(`\n## \`${r.route}\` @ ${r.viewport}`);
  if (r.navigationError) { md.push(`- **Navigation error:** ${r.navigationError}`); continue; }
  md.push(`- URL: ${r.url} · title: "${r.title}" · load: ${r.loadMs} ms · screenshot: \`${r.screenshot}\``);
  if (r.pageErrors.length) md.push(`- **Uncaught exceptions:**\n${r.pageErrors.map((e) => `  - ${e}`).join('\n')}`);
  const ce = r.console.filter((c) => c.type === 'error');
  if (ce.length) md.push(`- **Console errors:**\n${ce.slice(0, 15).map((c) => `  - ${c.text}`).join('\n')}`);
  const cw = r.console.filter((c) => c.type === 'warning');
  if (cw.length) md.push(`- Console warnings: ${cw.length} (first: ${cw[0].text.slice(0, 160)})`);
  if (r.failedRequests.length) md.push(`- **Failed requests:**\n${r.failedRequests.slice(0, 10).map((f) => `  - ${f.type} ${f.url} (${f.error})`).join('\n')}`);
  if (r.badResponses.length) md.push(`- **HTTP errors:**\n${r.badResponses.slice(0, 10).map((b) => `  - ${b.status} ${b.type} ${b.url}${b.sameOrigin ? '' : ' (third-party)'}`).join('\n')}`);
  if (r.overflowOffenders?.length) md.push(`- **Horizontal overflow** (page ${r.docWidth}px wide in a ${r.viewportWidth}px viewport). Elements that start it:\n${r.overflowOffenders.map((o) => `  - \`${o.el}\` right edge ${o.right}px, width ${o.width}px`).join('\n')}`);
  const a = r.a11y || {};
  const a11yLines = [];
  if (a.imgsNoAlt?.length) a11yLines.push(`images without alt: ${a.imgsNoAlt.length} (${a.imgsNoAlt.slice(0, 3).join(', ')})`);
  if (a.unnamed?.length) a11yLines.push(`buttons/links without accessible name: ${a.unnamed.length} (${a.unnamed.slice(0, 5).join(', ')})`);
  if (a.unlabeled?.length) a11yLines.push(`form fields without label: ${a.unlabeled.length} (${a.unlabeled.slice(0, 5).join(', ')})`);
  if (a.clickableDivs?.length) a11yLines.push(`clickable div/span without role/tabindex: ${a.clickableDivs.slice(0, 5).join(', ')}`);
  if (a.dupIds?.length) a11yLines.push(`duplicate ids: ${a.dupIds.slice(0, 5).join(', ')}`);
  if (r.viewport !== 'desktop' && a.smallTargets?.length) a11yLines.push(`touch targets under 24px: ${a.smallTargets.length} (${a.smallTargets.slice(0, 5).join(', ')})`);
  if (!r.lang) a11yLines.push('<html> has no lang attribute');
  if (r.h1Count !== 1) a11yLines.push(`h1 count: ${r.h1Count}`);
  if (!r.viewportMeta) a11yLines.push('no <meta name="viewport"> (mobile layout will be zoomed out)');
  if (a11yLines.length) md.push(`- **Accessibility / responsive:**\n${a11yLines.map((l) => `  - ${l}`).join('\n')}`);
  if (r.storage?.length) md.push(`- **Auth-looking keys in Web Storage:** ${r.storage.join(', ')} (readable by any XSS)`);
  if (r.mixed?.length) md.push(`- **Mixed content:** ${r.mixed.join(', ')}`);
  if (r.securityHeaders) {
    const missing = Object.entries(r.securityHeaders).filter(([, v]) => v === null).map(([k]) => k);
    md.push(`- Security headers missing: ${missing.length ? missing.join(', ') : 'none'}${r.securityHeaders['x-powered-by (should be absent)'] !== 'absent' ? ` · X-Powered-By: ${r.securityHeaders['x-powered-by (should be absent)']}` : ''}`);
  }
}
if (results.cookies?.length) {
  md.push('\n## Cookies');
  for (const c of results.cookies) md.push(`- \`${c.name}\` (${c.domain}) httpOnly=${c.httpOnly} secure=${c.secure} sameSite=${c.sameSite}${c.issues.length ? ` **${c.issues.join('; ')}**` : ''}`);
}

fs.writeFileSync(path.join(outDir, 'results.json'), JSON.stringify({ baseUrl: safeBaseUrl, viewports, routes: safeRoutes, results, cookies: results.cookies || [] }, null, 2));
fs.writeFileSync(path.join(outDir, 'summary.md'), md.join('\n') + '\n');
console.log(md.join('\n'));
console.log(`\nSaved: ${path.join(outDir, 'summary.md')}, results.json and screenshots in ${outDir}`);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  await main();
}
