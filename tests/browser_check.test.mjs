import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { extractHeaderSecrets, redactText, redactUrl } from '../fullstack-audit/scripts/browser_check.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const script = path.join(root, 'fullstack-audit/scripts/browser_check.mjs');
const html = (title, body) => `<!doctype html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title></head><body>${body}</body></html>`;
const clean = html('Clean fixture', '<h1>Healthy local fixture</h1><p>All controls have accessible names.</p><label for="email">Email</label><input id="email"><button>Save changes</button><a href="/clean">Home</a><img src="/pixel.svg" alt="Decorative test graphic">');
const broken = html('Broken fixture', `<h1>Broken local fixture</h1><div id="wide" style="width:1600px;height:20px">Overflow fixture</div>
<img src="/pixel.svg"><button id="unnamed" style="width:35px;height:35px"></button><a id="unnamed-link" href="/clean" style="display:inline-block;width:35px;height:35px"></a><input id="unlabeled" name="account" placeholder="Account"><button id="tiny" style="padding:0;width:12px;height:12px;font-size:8px">Go</button>
<div id="dup">First</div><div id="dup">Second</div><div id="clickable" onclick="void 0">Click me</div><vite-error-overlay></vite-error-overlay>
<script>console.error('fixture console error'); console.warn('fixture console warning'); localStorage.setItem('authToken','synthetic-only'); fetch('/missing'); fetch('/dropped').catch(() => {}); throw new Error('fixture uncaught exception');</script>`);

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
    const pages = { '/clean': clean, '/broken': broken, '/blank': html('Blank fixture', '') };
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
