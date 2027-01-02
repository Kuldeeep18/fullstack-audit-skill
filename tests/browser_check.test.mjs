import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFile, writeFile, mkdtemp, rm } from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import {
  extractHeaderSecrets,
  isParameterizedRoute,
  loadReconRoutes,
  mergeRoutes,
  parseCookieHeader,
  redactText,
  redactUrl,
  withHeaders,
} from '../fullstack-audit/scripts/browser_check.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const script = path.join(root, 'fullstack-audit/scripts/browser_check.mjs');
const html = (title, body) => `<!doctype html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title></head><body>${body}</body></html>`;
const clean = html('Clean fixture', '<h1>Healthy local fixture</h1><p>All controls have accessible names.</p><label for="email">Email</label><input id="email"><button>Save changes</button><a href="/clean">Home</a><img src="/pixel.svg" alt="Decorative test graphic">');
const broken = html('Broken fixture', `<h1>Broken local fixture</h1><div id="wide" style="width:1600px;height:20px">Overflow fixture</div>
<img src="/pixel.svg"><button id="unnamed" style="width:35px;height:35px"></button><a id="unnamed-link" href="/clean" style="display:inline-block;width:35px;height:35px"></a><input id="unlabeled" name="account" placeholder="Account"><button id="tiny" style="padding:0;width:12px;height:12px;font-size:8px">Go</button>
<div id="dup">First</div><div id="dup">Second</div><div id="clickable" onclick="void 0">Click me</div><vite-error-overlay></vite-error-overlay>
<script>console.error('fixture console error'); console.warn('fixture console warning'); localStorage.setItem('authToken','synthetic-only'); fetch('/missing'); fetch('/dropped').catch(() => {}); throw new Error('fixture uncaught exception');</script>`);


const a11y = html('Accessibility fixture', `<style>
  body { background: white; color: black; }
  #low { color: #aaa; }
  #large { font-size: 24px; color: #949494; }
  #large-bold { font-size: 19px; font-weight: 700; color: #949494; }
  #small-bold { font-size: 18px; font-weight: 700; color: #949494; }
  #layer { background: black; }
  #alpha-layer { background: rgba(255,255,255,.5); }
  #layered { color: #aaa; }
  #alpha-text { color: rgba(0,0,0,.25); }
  #gradient { background: linear-gradient(white, black); color: #aaa; }
  #image-bg { background-image: url('/pixel.svg'); color: #aaa; }
  #opacity { opacity: .5; }
  #no-focus, #ring, #shadow, #border { outline: none; }
  #ring:focus-visible { outline: 3px solid blue; }
  #shadow:focus-visible { box-shadow: 0 0 0 3px blue; }
  #border:focus-visible { border: 3px solid blue; }
  #hidden-ring:focus-visible { outline: 3px solid transparent; }
  .many-low { color: #888; }
  @keyframes slide { from { transform: translateX(0); } to { transform: translateX(1px); } }
  #motion { animation: slide 1s linear infinite; }
</style>
<h1>Accessibility probes fixture</h1><p id="low">Low contrast</p>
<p id="large">Large normal text</p><p id="large-bold">Large bold text</p>
<p id="small-bold">Not large enough</p>
<div id="layer"><div id="alpha-layer"><p id="layered">Layered contrast</p></div></div>
<p id="alpha-text">Translucent foreground</p>
<p id="gradient">Gradient background</p><p id="image-bg">Image background</p>
<p id="opacity">Group opacity</p><div style="opacity:0"><p id="hidden-text" style="color:#fff">Hidden text</p></div>
<button id="no-focus">Missing ring</button><button id="ring">Visible ring</button>
<button id="shadow">Visible shadow</button><button id="border">Visible border</button>
<button id="hidden-ring">Transparent ring</button><button id="native">Native focus</button><p id="motion">Running animation</p>
${'<p class="many-low">Another low contrast paragraph</p>'.repeat(20)}`);
const loop = html('Focus loop fixture', `<h1>Keyboard loop fixture</h1>
<button id="loop-first">First button</button><button id="loop-next">Next button</button>
<script>document.getElementById('loop-first').addEventListener('keydown', e => {
  if (e.key === 'Tab') e.preventDefault();
});</script>`);
const many = html('Many controls', '<h1>Many keyboard stops</h1>' +
  Array.from({ length: 60 }, (_, i) => `<button id="stop-${i}">Button ${i}</button>`).join(''));

function fixtureServer() {
  return http.createServer((req, res) => {
    const route = new URL(req.url, 'http://localhost').pathname;
    if (route === '/pixel.svg' || route === '/favicon.ico') {
      if (route === '/favicon.ico') { res.writeHead(204).end(); return; }
      res.writeHead(200, { 'Content-Type': 'image/svg+xml' });
      res.end('<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12"><rect width="12" height="12" fill="blue"/></svg>');
      return;
    }
    if (route === '/missing') { res.writeHead(404).end('Missing fixture'); return; }
    if (route === '/dropped') { req.socket.destroy(); return; }
    const pages = { '/clean': clean, '/broken': broken, '/blank': html('Blank fixture', ''), '/a11y': a11y, '/loop': loop, '/many': many };
    if (!(route in pages)) { res.writeHead(404).end('Unknown fixture'); return; }
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      ...(route === '/broken' ? { 'Set-Cookie': ['session_fixture=synthetic-only; Path=/; SameSite=Lax', 'session_safe=synthetic-only; Path=/; HttpOnly; SameSite=Lax'] } : {}),
    });
    res.end(pages[route]);
  });
}

async function runCli(args, timeout = 60000) {
  const child = spawn(process.execPath, [script, ...args], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '', stderr = '';
  child.stdout.setEncoding('utf8').on('data', (s) => { stdout += s; });
  child.stderr.setEncoding('utf8').on('data', (s) => { stderr += s; });
  const timer = setTimeout(() => child.kill('SIGKILL'), timeout);
  try {
    const [code, signal] = await once(child, 'close');
    assert.equal(signal, null, `browser_check terminated by ${signal}: ${stderr}`);
    return { code, stdout, stderr };
  } finally { clearTimeout(timer); }
}

// These argument checks require neither Playwright nor Chromium.
test('invalid CLI arguments exit 2 and explain the problem', async () => {
  const missing = await runCli([]);
  assert.equal(missing.code, 2);
  assert.match(missing.stderr, /usage:/);
  const invalid = await runCli(['ftp://localhost']);
  assert.equal(invalid.code, 2);
  assert.match(invalid.stderr, /Base URL must start with http/);
  for (const args of [['--a11y-tab-limit'], ['--a11y-tab-limit', '0'], ['--a11y-tab-limit', '51'], ['--a11y-tab-limit', '3.5']]) {
    const invalidLimit = await runCli(['http://localhost', ...args]);
    assert.equal(invalidLimit.code, 2);
    assert.match(invalidLimit.stderr, /a11y-tab-limit/);
  }
});

test('browser_check CLI reports clean and broken routes in desktop and mobile', { timeout: 90000 }, async (t) => {
  // Use the CLI itself to resolve Playwright, including its supported global
  // installation path. Only a documented missing dependency/browser skips;
  // a real execution or assertion problem fails. CI sets REQUIRE_CHROMIUM=1.
  const out = await mkdtemp(path.join(os.tmpdir(), 'browser-check-test-'));
  const server = fixtureServer();
  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const baseUrl = `http://127.0.0.1:${server.address().port}`;
    const run = await runCli([baseUrl, '--routes', '/clean,/blank,/broken', '--viewports', 'desktop,mobile', '--out', out]);
    const missingDependency = run.code === 3 && /Playwright not found/.test(run.stderr);
    const missingBrowser = run.code === 4 && /Could not launch Chromium:.*Executable doesn't exist/.test(run.stderr);
    if ((missingDependency || missingBrowser) && process.env.REQUIRE_CHROMIUM !== '1') {
      t.skip(missingDependency ? 'Playwright is not installed' : 'Chromium is not installed');
      return;
    }
    assert.equal(run.code, 0, run.stderr || run.stdout);
    // Verdict failures are report findings, not nonzero process exits.
    const report = JSON.parse(await readFile(path.join(out, 'results.json'), 'utf8'));
    const summary = await readFile(path.join(out, 'summary.md'), 'utf8');
    assert.equal(report.baseUrl, baseUrl);
    assert.deepEqual(report.routes, ['/clean', '/blank', '/broken']);
    assert.deepEqual(report.viewports, ['desktop', 'mobile']);
    assert.equal(report.results.length, 6);
    assert.ok(Array.isArray(report.cookies));
    for (const viewport of report.viewports) {
      const records = report.results.filter((r) => r.viewport === viewport);
      assert.equal(records.length, 3);
      for (const rec of records) {
        assert.equal(rec.status, 200);
        assert.equal(rec.url, baseUrl + rec.route);
        assert.equal(rec.navigationError, undefined);
        assert.equal(typeof rec.loadMs, 'number');
        assert.equal(rec.lang, 'en');
        assert.equal(rec.viewportMeta, true);
        assert.ok(Array.isArray(rec.console));
        assert.ok(Array.isArray(rec.failedRequests));
        assert.ok(Array.isArray(rec.badResponses));
        const expectedShot = path.join(out, `${viewport}-${rec.route.slice(1)}.png`);
        assert.equal(rec.screenshot, expectedShot);
        const png = await readFile(expectedShot);
        assert.deepEqual([...png.subarray(0, 8)], [137,80,78,71,13,10,26,10]);
        assert.ok(png.length > 24);
        const scale = viewport === 'mobile' ? 2 : 1;
        assert.equal(png.readUInt32BE(16), (viewport === 'mobile' ? 390 : 1366) * scale);
        assert.equal(png.readUInt32BE(20), (viewport === 'mobile' ? 844 : 768) * scale);
      }
      const good = records.find((r) => r.route === '/clean');
      assert.equal(good.title, 'Clean fixture');
      assert.ok(good.bodyTextLength > 20);
      assert.equal(good.overlay, null);
      assert.deepEqual(good.pageErrors, []);
      assert.deepEqual(good.a11y.imgsNoAlt, []);
      assert.deepEqual(good.a11y.unnamed, []);
      assert.deepEqual(good.a11y.unlabeled, []);
      assert.deepEqual(good.overflowOffenders, []);
      assert.deepEqual(good.contrastIssues, []);
      assert.equal(good.contrastUnverifiable, 0);
      assert.equal(good.contrastProbe.status, 'complete');
      assert.deepEqual(good.focusIssues, []);
      assert.equal(good.focusProbe.status, viewport === 'desktop' ? 'complete' : 'disabled');
      if (viewport === 'desktop') assert.equal(good.reducedMotion.activeAnimations, 0);
      assert.ok(good.docWidth <= good.viewportWidth + 1);
      const blank = records.find((r) => r.route === '/blank');
      assert.equal(blank.bodyTextLength, 0);
      assert.equal(blank.hasMedia, false);
      const bad = records.find((r) => r.route === '/broken');
      assert.equal(bad.title, 'Broken fixture');
      assert.equal(bad.overlay, 'vite-error-overlay');
      assert.ok(bad.console.some((m) => m.type === 'error' && m.text.includes('fixture console error')));
      assert.ok(bad.console.some((m) => m.type === 'warning' && m.text.includes('fixture console warning')));
      assert.ok(bad.pageErrors.some((e) => e.includes('fixture uncaught exception')));
      assert.ok(bad.badResponses.some((r) => r.url === baseUrl + '/missing' && r.status === 404 && r.sameOrigin));
      assert.ok(bad.failedRequests.some((r) => r.url === baseUrl + '/dropped' && r.type === 'fetch'));
      assert.ok(bad.docWidth > bad.viewportWidth + 1);
      assert.ok(bad.overflowOffenders.some((o) => o.el === 'div#wide' && o.width === 1600));
      assert.deepEqual(bad.a11y.imgsNoAlt, ['/pixel.svg']);
      assert.ok(bad.a11y.unnamed.includes('button#unnamed'));
      assert.ok(bad.a11y.unnamed.includes('a#unnamed-link'));
      assert.ok(bad.a11y.unlabeled.some((f) => f.startsWith('input#unlabeled[name=account]')));
      assert.ok(bad.a11y.smallTargets.some((f) => f.startsWith('button#tiny ')));
      assert.ok(bad.a11y.clickableDivs.includes('div#clickable'));
      assert.ok(bad.a11y.dupIds.includes('dup x2'));
      assert.ok(bad.storage.includes('localStorage.authToken'));
      assert.ok(summary.includes(`| \`/clean\` | ${viewport} | 200 | PASS | PASS | PASS | PASS | PASS | PASS |`));
      assert.ok(summary.includes(`| \`/blank\` | ${viewport} | 200 | PASS | FAIL (0 chars)`));
      assert.ok(summary.includes(`| \`/broken\` | ${viewport} | 200 | PASS | PASS | FAIL (vite-error-overlay)`));
    }
    const desktop = report.results.find((r) => r.viewport === 'desktop' && r.route === '/clean');
    assert.equal(desktop.securityHeaders['x-content-type-options'], 'nosniff');
    assert.equal(desktop.securityHeaders['x-frame-options / frame-ancestors'], 'DENY');
    assert.equal(desktop.securityHeaders['strict-transport-security'], 'n/a (http)');
    const insecure = report.cookies.find((c) => c.name === 'session_fixture');
    const secure = report.cookies.find((c) => c.name === 'session_safe');
    assert.equal(insecure.sessionLike, true);
    assert.equal(insecure.httpOnly, false);
    assert.ok(insecure.issues.includes('session-like cookie without HttpOnly'));
    assert.equal(secure.httpOnly, true);
    assert.deepEqual(secure.issues, []);
    assert.match(summary, /session-like cookie without HttpOnly/);
    assert.match(summary, /Horizontal overflow/);
    assert.match(summary, /fixture uncaught exception/);
    assert.match(summary, /buttons\/links without accessible name/);
    assert.match(summary, /form fields without label/);
    assert.match(summary, /images without alt/);
    assert.ok(!summary.includes('synthetic-only'));
    assert.ok(!JSON.stringify(report).includes('synthetic-only'));
  } finally {
    if (server.listening) await new Promise((resolve, reject) => server.close((e) => e ? reject(e) : resolve()));
    await rm(out, { recursive: true, force: true });
  }
});

test('deep accessibility probes report contrast and focus findings, limits and opt-out', { timeout: 90000 }, async (t) => {
  const out = await mkdtemp(path.join(os.tmpdir(), 'browser-check-a11y-'));
  const server = fixtureServer();
  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const baseUrl = `http://127.0.0.1:${server.address().port}`;
    const run = await runCli([baseUrl, '--routes', '/a11y,/loop,/many', '--viewports', 'desktop', '--out', out]);
    const missingDependency = run.code === 3 && /Playwright not found/.test(run.stderr);
    const missingBrowser = run.code === 4 && /Could not launch Chromium:.*Executable doesn't exist/.test(run.stderr);
    if ((missingDependency || missingBrowser) && process.env.REQUIRE_CHROMIUM !== '1') {
      t.skip(missingDependency ? 'Playwright is not installed' : 'Chromium is not installed');
      return;
    }
    assert.equal(run.code, 0, run.stderr || run.stdout);
    const report = JSON.parse(await readFile(path.join(out, 'results.json'), 'utf8'));
    const summary = await readFile(path.join(out, 'summary.md'), 'utf8');
    const [a, l, m] = report.results;
    assert.equal(a.contrastProbe.status, 'complete');
    assert.equal(a.contrastIssues.length, 15);
    assert.ok(a.contrastProbe.failures > a.contrastIssues.length);
    assert.ok(a.contrastIssues.every((issue, i, all) => i === 0 || all[i-1].ratio <= issue.ratio));
    const low = a.contrastIssues.find((issue) => issue.selector === '#low');
    assert.equal(low.threshold, 4.5);
    assert.ok(Math.abs(low.ratio - 2.323) < .01);
    assert.equal(low.fg, 'rgb(170, 170, 170)');
    assert.equal(low.bg, 'rgb(255, 255, 255)');
    assert.equal(low.text, 'Low contrast');
    const layered = a.contrastIssues.find((issue) => issue.selector === '#layered');
    assert.equal(layered.bg, 'rgb(127.5, 127.5, 127.5)');
    assert.ok(layered.ratio < 2);
    assert.ok(a.contrastIssues.some((issue) => issue.selector === '#alpha-text'));
    assert.ok(a.contrastIssues.some((issue) => issue.selector === '#small-bold' && issue.threshold === 4.5));
    assert.ok(!a.contrastIssues.some((issue) => ['#large', '#large-bold', '#gradient', '#image-bg', '#opacity', '#hidden-text'].includes(issue.selector)));
    assert.equal(a.contrastUnverifiable, 3);
    assert.equal(a.focusProbe.status, 'complete');
    assert.equal(a.reducedMotion.status, 'complete');
    assert.equal(a.reducedMotion.activeAnimations, 1);
    assert.deepEqual(a.focusIssues.filter((issue) => issue.type === 'no-visible-focus-indicator').map((issue) => issue.selector),
      ['#no-focus', '#hidden-ring']);
    assert.ok(l.focusIssues.some((issue) => issue.selector === '#loop-first' && issue.type === 'possible-focus-loop'));
    assert.equal(m.focusProbe.status, 'limited');
    assert.equal(m.focusProbe.tabStops, 40);
    assert.match(summary, /text contrast: .* suspected failures/);
    assert.match(summary, /#low: 2\.323:1 \(requires 4\.5:1\)/);
    assert.match(summary, /#no-focus: no-visible-focus-indicator/);
    const limited = await runCli([baseUrl, '--routes', '/many', '--viewports', 'desktop', '--out', out, '--a11y-tab-limit', '3']);
    assert.equal(limited.code, 0, limited.stderr);
    const limitedRecord = JSON.parse(await readFile(path.join(out, 'results.json'), 'utf8')).results[0];
    assert.equal(limitedRecord.focusProbe.tabStops, 3);
    assert.equal(limitedRecord.focusProbe.status, 'limited');
    const disabled = await runCli([baseUrl, '--routes', '/a11y', '--viewports', 'desktop', '--out', out, '--no-a11y-deep']);
    assert.equal(disabled.code, 0, disabled.stderr);
    const disabledRecord = JSON.parse(await readFile(path.join(out, 'results.json'), 'utf8')).results[0];
    assert.deepEqual(disabledRecord.contrastIssues, []);
    assert.deepEqual(disabledRecord.focusIssues, []);
    assert.equal(disabledRecord.contrastProbe.status, 'disabled');
    assert.equal(disabledRecord.focusProbe.status, 'disabled');
    assert.equal(disabledRecord.reducedMotion.status, 'disabled');
  } finally {
    if (server.listening) await new Promise((resolve, reject) => server.close((e) => e ? reject(e) : resolve()));
    await rm(out, { recursive: true, force: true });
  }
});

test('redactUrl masks sensitive query parameters while keeping safe ones', () => {
  const input = 'https://example.invalid/callback?page=2&token=secret-tok&api_key=key123&code=abc&auth=xyz&client_secret=shh';
  const redacted = redactUrl(input);
  assert.ok(redacted.includes('page=2'));
  assert.ok(!redacted.includes('secret-tok'));
  assert.ok(!redacted.includes('key123'));
  assert.ok(!redacted.includes('code=abc'));
  assert.ok(!redacted.includes('auth=xyz'));
  assert.ok(!redacted.includes('shh'));
  assert.match(redacted, /token=REDACTED/);
  assert.match(redacted, /api_key=REDACTED/);
});

test('redactText masks --header secrets, bearer tokens, and URL tokens', () => {
  const secrets = extractHeaderSecrets(['Authorization: Bearer synthetic-hdr-token-999', 'X-Api-Key: synthetic-key-42']);
  const logLine = 'Request failed with Bearer synthetic-hdr-token-999 and X-Api-Key synthetic-key-42 to https://example.invalid/api?access_token=abc12345';
  const masked = redactText(logLine, secrets);
  assert.ok(!masked.includes('synthetic-hdr-token-999'));
  assert.ok(!masked.includes('synthetic-key-42'));
  assert.ok(!masked.includes('abc12345'));
  assert.match(masked, /\[REDACTED\]/);
  assert.match(masked, /access_token=REDACTED/);
});

test('redactUrl scrubs embedded credentials and extra sensitive query parameters', () => {
  const input = 'https://bob:hunter2@example.invalid/p?jwt=a.b.c&session=s1&sid=s2&password=p1&passwd=p2&pwd=p3&sig=g1&signature=g2&credential=c1&user_sid=s3&page=2&inside=ok&side=ok';
  const redacted = redactUrl(input);
  for (const leaked of ['bob', 'hunter2', 'a.b.c', 's1', 's2', 's3', 'p1', 'p2', 'p3', 'g1', 'g2', 'c1']) {
    assert.ok(!redacted.includes(leaked), `${leaked} leaked: ${redacted}`);
  }
  for (const name of ['jwt', 'session', 'sid', 'password', 'passwd', 'pwd', 'sig', 'signature', 'credential', 'user_sid']) {
    assert.match(redacted, new RegExp(`[?&]${name}=REDACTED`));
  }
  assert.match(redacted, /\/\/REDACTED:REDACTED@example\.invalid/);
  // Names that merely contain "sid" or "sig" as part of a word stay readable.
  assert.ok(redacted.includes('page=2') && redacted.includes('inside=ok') && redacted.includes('side=ok'));
  // A user name with no password is still userinfo.
  assert.ok(!redactUrl('https://tok3n@example.invalid/').includes('tok3n'));
  // Plain URLs are returned unchanged.
  assert.equal(redactUrl('https://example.invalid/a?b=1'), 'https://example.invalid/a?b=1');
});

test('redactText scrubs URL userinfo inside log lines', () => {
  const masked = redactText('GET https://bob:hunter2@example.invalid/x?jwt=abc.def failed');
  assert.ok(!masked.includes('hunter2') && !masked.includes('abc.def'));
});

test('withHeaders merges --header values case-insensitively over request headers', () => {
  const merged = withHeaders({ accept: '*/*', authorization: 'old' }, { Authorization: 'Bearer new', 'X-Test': '1' });
  assert.deepEqual(merged, { accept: '*/*', authorization: 'Bearer new', 'x-test': '1' });
});

test('parseCookieHeader splits a Cookie header into cookies bound to one origin', () => {
  assert.deepEqual(parseCookieHeader('a=1; b=x=y;; broken; =no', 'http://127.0.0.1:3000'), [
    { name: 'a', value: '1', url: 'http://127.0.0.1:3000' },
    { name: 'b', value: 'x=y', url: 'http://127.0.0.1:3000' },
  ]);
});

test('--header values reach baseOrigin but not cross-origin hosts', { timeout: 90000 }, async (t) => {
  const out = await mkdtemp(path.join(os.tmpdir(), 'browser-check-header-'));
  const seen = { base: [], other: [] };
  const record = (key) => (req, res) => {
    const route = new URL(req.url, 'http://localhost').pathname;
    seen[key].push({ route, authorization: req.headers.authorization, cookie: req.headers.cookie, xTest: req.headers['x-test'] });
    if (route === '/pixel.svg') {
      res.writeHead(200, { 'Content-Type': 'image/svg+xml', 'Access-Control-Allow-Origin': '*' });
      res.end('<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12"><rect width="12" height="12"/></svg>');
    } else if (route === '/favicon.ico') {
      res.writeHead(204).end();
    } else {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(html('Header fixture', `<h1>Header fixture</h1><img alt="same origin" src="/pixel.svg"><img alt="cross origin" src="http://localhost:${other.address().port}/pixel.svg">`));
    }
  };
  // The cross-origin host is reached as localhost, not 127.0.0.1: cookies ignore ports, so only a
  // different host name is a truly separate origin for both headers and cookies.
  const base = http.createServer(record('base'));
  const other = http.createServer(record('other'));
  try {
    other.listen(0, '127.0.0.1');
    await once(other, 'listening');
    base.listen(0, '127.0.0.1');
    await once(base, 'listening');
    const baseUrl = `http://127.0.0.1:${base.address().port}`;
    const run = await runCli([baseUrl, '--routes', '/', '--viewports', 'desktop', '--out', out,
      '--header', 'Authorization: Bearer synthetic-hdr-token-777', '--header', 'Cookie: sid=synthetic-cookie-555', '--header', 'X-Test: 1']);
    const missingDependency = run.code === 3 && /Playwright not found/.test(run.stderr);
    const missingBrowser = run.code === 4 && /Could not launch Chromium:.*Executable doesn't exist/.test(run.stderr);
    if ((missingDependency || missingBrowser) && process.env.REQUIRE_CHROMIUM !== '1') {
      t.skip(missingDependency ? 'Playwright is not installed' : 'Chromium is not installed');
      return;
    }
    assert.equal(run.code, 0, run.stderr || run.stdout);
    const sameOriginPixel = seen.base.find((r) => r.route === '/pixel.svg');
    assert.ok(seen.base.length > 0 && sameOriginPixel, 'base origin should receive the page and its subresource');
    for (const r of seen.base.filter((x) => x.route === '/' || x.route === '/pixel.svg')) {
      assert.equal(r.authorization, 'Bearer synthetic-hdr-token-777');
      assert.equal(r.cookie, 'sid=synthetic-cookie-555');
      assert.equal(r.xTest, '1');
    }
    const crossOriginPixel = seen.other.find((r) => r.route === '/pixel.svg');
    assert.ok(crossOriginPixel, 'the cross-origin host should still be requested');
    for (const r of seen.other) {
      assert.equal(r.authorization, undefined, 'Authorization must not leak cross-origin');
      assert.equal(r.cookie, undefined, 'Cookie must not leak cross-origin');
      assert.equal(r.xTest, undefined, 'custom headers must not leak cross-origin');
    }
    const files = await readFile(path.join(out, 'results.json'), 'utf8');
    assert.ok(!files.includes('synthetic-hdr-token-777') && !files.includes('synthetic-cookie-555'));
  } finally {
    base.close(); other.close();
    await rm(out, { recursive: true, force: true });
  }
});

// ---------- --from-recon unit & CLI validation tests ----------

test('isParameterizedRoute detects dynamic route templates and allows static routes', () => {
  for (const dyn of ['/products/:id', '/blog/[slug]', '/docs/[...slug]', '/users/{user_id}', '/users/<int:id>', ':id']) {
    assert.equal(isParameterizedRoute(dyn), true, `expected dynamic: ${dyn}`);
  }
  for (const stat of ['/', '/login', '/about-us', '/api/v1/items', '/auth/callback']) {
    assert.equal(isParameterizedRoute(stat), false, `expected static: ${stat}`);
  }
});

test('mergeRoutes deduplicates deterministically preserving first-seen order', () => {
  assert.deepEqual(mergeRoutes(['/login', '/about'], ['/', '/about', '/contact']), ['/login', '/about', '/', '/contact']);
  assert.deepEqual(mergeRoutes([], ['/', '/about']), ['/', '/about']);
  assert.deepEqual(mergeRoutes(['/login'], []), ['/login']);
});

test('loadReconRoutes extracts static pages, skips dynamic ones, and rejects invalid JSON', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'browser-check-recon-'));
  try {
    const validPath = path.join(dir, 'recon.json');
    await writeFile(validPath, JSON.stringify({
      routes: {
        pages: [
          { route: '/', file: 'index.html' },
          { route: '/about', file: 'about.html' },
          { route: '/about', file: 'about2.html' },
          { route: '/products/:id', file: 'product.js' },
          { route: '/posts/[slug]', file: 'post.tsx' },
          { route: '/users/{id}', file: 'user.py' },
          { route: '/items/<int:id>', file: 'item.py' },
        ],
      },
    }));
    const loaded = loadReconRoutes(validPath);
    assert.deepEqual(loaded.routes, ['/', '/about']);
    assert.deepEqual(loaded.skipped, ['/products/:id', '/posts/[slug]', '/users/{id}', '/items/<int:id>']);

    const badJsonPath = path.join(dir, 'bad.json');
    await writeFile(badJsonPath, '{ not valid json');
    assert.throws(() => loadReconRoutes(badJsonPath), /Invalid JSON/);

    const arrayJsonPath = path.join(dir, 'array.json');
    await writeFile(arrayJsonPath, '[]');
    assert.throws(() => loadReconRoutes(arrayJsonPath), /expected a JSON object/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('--from-recon exits 2 on missing value, missing file, or invalid JSON', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'browser-check-recon-cli-'));
  try {
    const missingVal = await runCli(['http://127.0.0.1:1', '--from-recon']);
    assert.equal(missingVal.code, 2);
    assert.match(missingVal.stderr, /--from-recon requires/);

    const missingFile = await runCli(['http://127.0.0.1:1', '--from-recon', path.join(dir, 'does-not-exist.json')]);
    assert.equal(missingFile.code, 2);
    assert.match(missingFile.stderr, /Failed to load --from-recon/);

    const badJson = path.join(dir, 'broken.json');
    await writeFile(badJson, '{bad json');
    const invalidJson = await runCli(['http://127.0.0.1:1', '--from-recon', badJson]);
    assert.equal(invalidJson.code, 2);
    assert.match(invalidJson.stderr, /Invalid JSON/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ---------- Playwright integration tests against bundled eval fixtures ----------

async function getFreePort() {
  const srv = net.createServer();
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const { port } = srv.address();
  await new Promise((resolve, reject) => srv.close((e) => (e ? reject(e) : resolve())));
  return port;
}

async function runReconJson(appDir, outJsonPath) {
  const reconScript = path.join(root, 'fullstack-audit/scripts/recon.py');
  const py = process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
  const child = spawn(py, [reconScript, appDir, '--json', outJsonPath], {
    cwd: root,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', (s) => { stderr += s; });
  const [code] = await once(child, 'close');
  assert.equal(code, 0, `recon.py failed (${code}): ${stderr}`);
}

async function startEvalServer(serverPath, readyText) {
  const port = await getFreePort();
  const child = spawn(process.execPath, [serverPath], {
    cwd: path.dirname(serverPath),
    env: { ...process.env, PORT: String(port) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Server ${serverPath} timed out. Output: ${output}`)), 10000);
    const onData = (chunk) => {
      output += chunk;
      if (output.includes(readyText)) {
        clearTimeout(timer);
        resolve();
      }
    };
    child.stdout.setEncoding('utf8').on('data', onData);
    child.stderr.setEncoding('utf8').on('data', onData);
    child.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Server ${serverPath} exited early with code ${code}. Output: ${output}`));
    });
  });
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    stop: async () => {
      if (child.exitCode === null) {
        child.kill('SIGTERM');
        await once(child, 'close');
      }
    },
  };
}

test('browser_check --from-recon merges routes, skips parameterized routes, and catches vuln-shop bugs', { timeout: 90000 }, async (t) => {
  const out = await mkdtemp(path.join(os.tmpdir(), 'browser-check-vuln-shop-'));
  const appDir = path.join(root, 'fullstack-audit/evals/full-audit-shop-app/files/vuln-shop');
  const reconPath = path.join(out, 'recon.json');
  await runReconJson(appDir, reconPath);
  const reconData = JSON.parse(await readFile(reconPath, 'utf8'));
  // Augment with a dynamic route to verify --from-recon skips it while merging --routes.
  reconData.routes.pages.push({ route: '/products/:id', file: 'dynamic.js' });
  await writeFile(reconPath, JSON.stringify(reconData, null, 2));

  const server = await startEvalServer(path.join(appDir, 'server.js'), 'Corner Shop running at');
  try {
    const run = await runCli([
      server.baseUrl,
      '--from-recon', reconPath,
      '--routes', '/nonexistent',
      '--viewports', 'desktop,mobile',
      '--out', path.join(out, 'browser'),
    ]);
    const missingDependency = run.code === 3 && /Playwright not found/.test(run.stderr);
    const missingBrowser = run.code === 4 && /Could not launch Chromium:.*Executable doesn't exist/.test(run.stderr);
    if ((missingDependency || missingBrowser) && process.env.REQUIRE_CHROMIUM !== '1') {
      t.skip(missingDependency ? 'Playwright is not installed' : 'Chromium is not installed');
      return;
    }
    assert.equal(run.code, 0, run.stderr || run.stdout);
    assert.match(run.stderr, /Skipping parameterized recon route: \/products\/:id/);
    const report = JSON.parse(await readFile(path.join(out, 'browser/results.json'), 'utf8'));
    assert.deepEqual(report.routes, ['/nonexistent', '/']);
    const mobileHome = report.results.find((r) => r.viewport === 'mobile' && r.route === '/');
    assert.ok(mobileHome, 'expected mobile / result');
    assert.equal(mobileHome.status, 200);
    assert.equal(mobileHome.title, 'Corner Shop');
    assert.ok(mobileHome.docWidth > mobileHome.viewportWidth + 1, 'expected mobile horizontal overflow from .promo-banner');
    assert.ok(mobileHome.overflowOffenders.some((o) => o.el.includes('promo-banner')));
    assert.ok(mobileHome.a11y.unlabeled.some((f) => f.includes('input#search')));
    assert.ok(mobileHome.a11y.unnamed.some((b) => b.includes('button#cart-button')));
  } finally {
    await server.stop();
    await rm(out, { recursive: true, force: true });
  }
});

test('browser_check --from-recon runs against notes-app eval fixture', { timeout: 90000 }, async (t) => {
  const out = await mkdtemp(path.join(os.tmpdir(), 'browser-check-notes-app-'));
  const appDir = path.join(root, 'fullstack-audit/evals/notes-app-calibration/files/notes-app');
  const reconPath = path.join(out, 'recon.json');
  await runReconJson(appDir, reconPath);

  const server = await startEvalServer(path.join(appDir, 'server.js'), 'Quicknotes on');
  try {
    const run = await runCli([
      server.baseUrl,
      '--from-recon', reconPath,
      '--viewports', 'desktop',
      '--out', path.join(out, 'browser'),
    ]);
    const missingDependency = run.code === 3 && /Playwright not found/.test(run.stderr);
    const missingBrowser = run.code === 4 && /Could not launch Chromium:.*Executable doesn't exist/.test(run.stderr);
    if ((missingDependency || missingBrowser) && process.env.REQUIRE_CHROMIUM !== '1') {
      t.skip(missingDependency ? 'Playwright is not installed' : 'Chromium is not installed');
      return;
    }
    assert.equal(run.code, 0, run.stderr || run.stdout);
    const report = JSON.parse(await readFile(path.join(out, 'browser/results.json'), 'utf8'));
    assert.deepEqual(report.routes, ['/']);
    const home = report.results.find((r) => r.viewport === 'desktop' && r.route === '/');
    assert.ok(home, 'expected desktop / result');
    assert.equal(home.status, 200);
    assert.equal(home.title, 'Quicknotes');
  } finally {
    await server.stop();
    await rm(out, { recursive: true, force: true });
  }
});
