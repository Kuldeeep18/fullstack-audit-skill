import assert from 'node:assert/strict';
import { execSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';
import { ROOT, put, tmp } from './helpers.mjs';
const R = path.join(ROOT, 'skill', 'scripts', 'research'),
  run = (...a) =>
    new Promise(ok => {
      const p = spawn(process.execPath, a);
      let out = '';
      p.stdout.on('data', d => (out += d));
      p.stderr.on('data', d => (out += d));
      p.on('close', code => ok({ code, out }));
    });
const hasPlaywright = (() => {
  try {
    return fs.existsSync(path.join(execSync('npm root -g', { encoding: 'utf8' }).trim(), 'playwright'));
  } catch {
    return false;
  }
})();

test('extract-urls keeps unique pages, strips tracking and leaves out private links', t => {
  const f = path.join(
    put(tmp(t), {
      'chat.txt':
        'A: see https://a.com/x?utm_source=q&id=2 and https://a.com/x?id=2\nB: https://a.com/y/ call me 98765 43210\nhttps://docs.google.com/spreadsheets/d/SECRET/edit',
    }),
    'chat.txt',
  );
  const r = spawnSync(process.execPath, [path.join(R, 'extract-urls.mjs'), f], { encoding: 'utf8' });
  assert.deepEqual(
    r.stdout
      .trim()
      .split('\n')
      .map(s => s.trim()),
    ['https://a.com/x?id=2', 'https://a.com/y'],
  );
  assert.ok(!(r.stdout + r.stderr).includes('SECRET') && !r.stdout.includes('98765'));
});
test('digest leaves files it did not create alone', async t => {
  const d = put(tmp(t), { 'docs/api.json': { url: 'https://x.co', blocks: [{ name: 'a' }] }, 'docs/api.md': 'mine' });
  assert.equal((await run(path.join(R, 'digest.mjs'), d)).code, 1);
  assert.equal(fs.readFileSync(path.join(d, 'docs/api.md'), 'utf8'), 'mine');
  assert.ok(!fs.existsSync(path.join(d, 'docs/_index.md')));
});
test(
  'capture measures layout, reveal, hover and click, sends no writes, and respects refusals',
  { skip: !hasPlaywright && 'Playwright is not installed' },
  async t => {
    const methods = [],
      html = `<!doctype html><title>Fixture</title><style>body{margin:0;font-family:Arial}header{height:64px;background:#fff}section{padding:80px 40px;min-height:900px}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:24px}.card{height:200px;border-radius:16px;background:#eef;transition:transform .2s}.card:hover{transform:translateY(-4px)}.r{opacity:0;transform:translateY(20px);transition:opacity .5s,transform .5s}.r.on{opacity:1;transform:none}@media(max-width:600px){.grid{grid-template-columns:1fr}}</style><header><nav><button aria-expanded="false" aria-label="Menu" onclick="m.hidden=false;this.setAttribute('aria-expanded',true)">Menu</button></nav></header><div id="m" hidden style="width:300px;height:200px;background:#ddd">Panel open</div><main><section><h1>Title</h1><div class="grid"><div class="card">A</div><div class="card">B</div><div class="card">C</div></div></section><section><h2 class="r">Later</h2></section></main><script>fetch('/write',{method:'POST',body:'x'}).catch(()=>{});new IntersectionObserver(e=>e.forEach(x=>x.isIntersecting&&x.target.classList.add('on'))).observe(document.querySelector('.r'))</script>`;
    const srv = http.createServer((q, s) => {
      methods.push(q.method + ' ' + q.url);
      if (q.url.startsWith('/private')) {
        s.writeHead(403);
        return s.end('no');
      }
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end(html);
    });
    await new Promise(ok => srv.listen(0, '127.0.0.1', ok));
    t.after(() => srv.close());
    const base = `http://127.0.0.1:${srv.address().port}`,
      out = tmp(t),
      c = await run(
        path.join(R, 'capture.mjs'),
        '--out',
        out,
        '--workers',
        '1',
        `${base}/`,
        `${base}/private1`,
        `${base}/private2`,
        `${base}/private3`,
      );
    assert.equal(c.code, 0, c.out);
    const dir = path.join(out, `127.0.0.1_${srv.address().port}`),
      d = JSON.parse(fs.readFileSync(path.join(dir, 'home.json'), 'utf8')),
      grid = d.blocks.find(b => b.group?.layout.startsWith('grid 3col'));
    assert.ok(grid, 'three column grid found');
    assert.equal(grid.group.child.radius, '16px');
    assert.ok(
      d.hover.some(h => JSON.stringify(h.diff).includes('-4')),
      'hover lift measured',
    );
    assert.ok(
      d.scroll.reveal.some(([k]) => k.includes('opacity 0->1')),
      'scroll reveal measured',
    );
    assert.match(d.click[0]?.opens.text ?? '', /Panel open/);
    assert.ok(
      d.mobile.blocks.some(b => b.layout?.startsWith('grid 1col')),
      'one column on phones',
    );
    assert.ok(!methods.some(m => m.startsWith('POST')), 'no write request left the browser');
    assert.ok(!methods.includes('GET /private3'), 'stopped after the site refused twice');
    const g = await run(path.join(R, 'digest.mjs'), out);
    assert.equal(g.code, 0, g.out);
    assert.match(fs.readFileSync(path.join(dir, 'home.md'), 'utf8'), /grid 3col/);
  },
);
