// Opens every recipe in a real browser. Skipped when Playwright is not installed globally.
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { ROOT } from './helpers.mjs';

const dir = path.join(ROOT, 'skill', 'recipes'),
  files = fs.existsSync(dir)
    ? fs
        .readdirSync(dir)
        .filter(f => f.endsWith('.html') && (!process.env.RECIPE || f === `${process.env.RECIPE}.html`))
    : [];
let chromium;
try {
  chromium = createRequire(path.join(execSync('npm root -g', { encoding: 'utf8' }).trim(), 'x.js'))(
    'playwright',
  ).chromium;
} catch {}
const skip = !files.length ? 'no recipes' : !chromium && 'Playwright is not installed';

// Runs in the page: text that a visitor could never read, controls without a name, and sideways overflow.
const audit = () => {
  const closed =
    'dialog:not([open]),[hidden],[inert],[aria-hidden="true"],template,details:not([open])>:not(summary),[data-closed]';
  const faint = [...document.querySelectorAll('h1,h2,h3,h4,p,li,td,th,label,button,a')].filter(e => {
    if (e.closest(closed) || !e.textContent.trim() || !e.getClientRects().length) return false;
    let o = 1;
    for (let n = e; n && n !== document.documentElement; n = n.parentElement) {
      const s = getComputedStyle(n);
      if (s.visibility === 'hidden') return false;
      o *= +s.opacity;
    }
    return o < 0.3;
  });
  const name = e =>
    (e.getAttribute('aria-label') || e.getAttribute('aria-labelledby') || e.title || e.textContent || '').trim() ||
    [...(e.labels || [])]
      .map(l => l.textContent)
      .join('')
      .trim() ||
    [...e.querySelectorAll('img[alt],svg[aria-label],title')].map(x => x.alt || x.textContent || 'x').join('');
  return {
    faint: faint.map(e => e.outerHTML.slice(0, 90)),
    unnamed: [...document.querySelectorAll('button,a[href],input:not([type=hidden]),select,textarea')]
      .filter(e => !name(e))
      .map(e => e.outerHTML.slice(0, 90)),
    over: document.documentElement.scrollWidth - innerWidth,
    small: [
      ...document.querySelectorAll('button,select,input:not([type=checkbox]):not([type=radio]):not([type=range])'),
    ]
      .filter(e => !e.closest(closed))
      .map(e => [e.getBoundingClientRect().height, e.outerHTML.slice(0, 80)])
      .filter(([h]) => h > 0 && h < 24)
      .map(x => x[1]),
  };
};

test('recipes run clean on desktop, phone and with reduced motion', { skip }, async t => {
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const check = async file => {
    const url = pathToFileURL(path.join(dir, file)).href,
      src = fs.readFileSync(path.join(dir, file), 'utf8');
    if (/@keyframes|transition|requestAnimationFrame/.test(src))
      assert.match(src, /prefers-reduced-motion/, `${file} moves but ignores reduced motion`);
    assert.match(src, /<html lang=/, `${file} has no language`);
    for (const [label, opts] of [
      ['desktop', { viewport: { width: 1440, height: 900 } }],
      ['phone', { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true }],
      ['reduced motion', { viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' }],
    ]) {
      const ctx = await browser.newContext(opts),
        page = await ctx.newPage(),
        problems = [];
      page.on('console', m => m.type() === 'error' && problems.push(`console: ${m.text()}`));
      page.on('pageerror', e => problems.push(`error: ${e.message}`));
      page.on('request', r => /^https?:/.test(r.url()) && problems.push(`network: ${r.url()}`));
      await page.goto(url);
      const h = await page.evaluate(() => document.documentElement.scrollHeight);
      for (let y = 0; y < h; y += 700) {
        await page.evaluate(v => scrollTo(0, v), y);
        await page.waitForTimeout(60);
      }
      await page.waitForTimeout(label === 'reduced motion' ? 150 : 900);
      const a = await page.evaluate(audit);
      // Press every visible control once: a dead or crashing script must not pass.
      const pressed = await page.evaluate(async () => {
        const snap = () =>
            document.body.innerHTML +
            [...document.querySelectorAll('input,select')].map(e => e.value + e.checked).join() +
            scrollY +
            document.activeElement?.outerHTML.slice(0, 80),
          list = [...document.querySelectorAll('button:not([disabled]),summary')].filter(
            e => e.getClientRects().length,
          );
        let live = 0;
        for (const e of list.slice(0, 40)) {
          if (!e.isConnected || !e.getClientRects().length) continue;
          const before = snap();
          e.click();
          await new Promise(r => setTimeout(r, 40));
          if (snap() !== before) live++;
        }
        return { total: list.length, live };
      });
      assert.ok(!pressed.total || pressed.live, `${file} ${label}: no control changes anything`);
      assert.deepEqual(problems, [], `${file} ${label}`);
      assert.deepEqual(a.unnamed, [], `${file} ${label}: controls without a name`);
      assert.deepEqual(a.faint, [], `${file} ${label}: invisible text`);
      assert.deepEqual(a.small, [], `${file} ${label}: controls under 24px high`);
      assert.ok(a.over <= 0, `${file} ${label}: page is ${a.over}px too wide`);
      await ctx.close();
    }
  };
  const queue = [...files],
    errors = [];
  await Promise.all(
    Array.from({ length: 3 }, async () => {
      for (let f; (f = queue.shift());)
        await check(f).catch(e => errors.push(e.message.split('\n').slice(0, 12).join('\n')));
    }),
  );
  assert.equal(errors.length, 0, `\n${errors.join('\n\n')}`);
});
