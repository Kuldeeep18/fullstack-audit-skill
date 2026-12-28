#!/usr/bin/env node
// Read-only page capture for component research.
// Usage: capture.mjs --out <folder> [--workers 2] [--slow] [--gpu] <url> [<url> ...]
// Blocks every request that is not GET/HEAD/OPTIONS, clicks only menus, tabs and accordions, and stops asking a site that refuses.
// Run it again with the same --out to continue: finished pages are skipped.
import { createHash } from 'node:crypto';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const opt = { workers: 2 },
  urls = [];
for (let i = 2; i < process.argv.length; i++) {
  const a = process.argv[i];
  if (a === '--out') opt.out = process.argv[++i];
  else if (a === '--workers') opt.workers = Math.min(6, Math.max(1, +process.argv[++i] || 2));
  else if (a === '--slow') opt.slow = true;
  else if (a === '--gpu') opt.gpu = true;
  else urls.push(a);
}
if (!opt.out || !urls.length) {
  console.error('Usage: capture.mjs --out <folder> [--workers 2] [--slow] [--gpu] <url> [<url> ...]');
  process.exit(1);
}
const outDir = path.resolve(opt.out),
  SLOW = !!opt.slow,
  W = opt.workers;
fs.mkdirSync(outDir, { recursive: true });

async function loadPlaywright() {
  const roots = [path.join(process.cwd(), 'package.json')];
  try {
    roots.push(path.join(execSync('npm root -g', { encoding: 'utf8' }).trim(), 'x.js'));
  } catch {
    /* npm missing: only the local lookup applies */
  }
  for (const r of roots) {
    try {
      const m = await import(pathToFileURL(createRequire(r).resolve('playwright')).href);
      return m.chromium ?? m.default.chromium;
    } catch {
      /* try the next location */
    }
  }
  console.error('Playwright not found. Run: npm i -g playwright && npx playwright install chromium');
  process.exit(1);
}
const chromium = await loadPlaywright();
const jobs = urls.map(u => {
  const x = new URL(u);
  if (!/^https?:$/.test(x.protocol)) throw new Error(`Not a web address: ${u}`);
  return { host: x.host.replace(':', '_'), url: x.href };
});
const BLOCK =
  /google-analytics|googletagmanager|doubleclick|googleadservices|facebook\.(net|com)|clarity\.ms|hotjar|posthog|segment\.(io|com)|mixpanel|intercom|tawk\.to|crisp\.chat|drift\.com|salesiq|hs-scripts|hs-analytics|licdn|bing\.com|cookieyes|cookiebot/;
const SIGS = {
  GSAP: /\bgsap\b|GreenSock/,
  ScrollTrigger: /ScrollTrigger/,
  'Framer Motion': /framerAppearId|whileInView|framer-motion/,
  Lenis: /\blenis\b/i,
  'Three.js': /WebGLRenderer|__THREE__/,
  Spline: /splinetool|spline\.design/,
  Lottie: /bodymovin|lottie/i,
  Swiper: /swiper-slide/,
  Embla: /embla/i,
  'Radix UI': /data-radix|radix-ui/,
  'Headless UI': /headlessui/,
  Recharts: /recharts/,
  'Chart.js': /chartjs|Chart\.js/,
  ApexCharts: /apexcharts/i,
  ECharts: /echarts/,
  D3: /d3-scale|d3-shape/,
  Leaflet: /leaflet/i,
  Mapbox: /mapbox-gl|maplibre/,
  AOS: /aos-animate/,
  cmdk: /cmdk-/,
  Sonner: /data-sonner/,
  React: /react-dom|__reactFiber|reactProps/,
  Vue: /__vue_app__/,
  'Next.js': /_next\/static|__next_f/,
  jQuery: /jQuery/,
  'dnd-kit': /dnd-kit|DndContext/,
  tsParticles: /tsparticles|particlesJS/,
  Splide: /splide__/,
  Slick: /slick-slide/,
  Locomotive: /locomotive-scroll/,
  'Phaser/Pixi/Babylon': /Phaser\.|PIXI\.|BABYLON/,
};
const LIB = () => {
  const cs = (e, p) => getComputedStyle(e, p),
    R = Math.round,
    txt = (e, n = 120) => (e?.innerText || '').replace(/\s+/g, ' ').trim().slice(0, n),
    cls = e => (e.getAttribute?.('class') || '').trim().replace(/\s+/g, ' ').slice(0, 170),
    vis = e => {
      const r = e.getBoundingClientRect();
      if (r.width < 8 || r.height < 8) return false;
      const s = cs(e);
      return s.display !== 'none' && s.visibility !== 'hidden';
    },
    NB = 'rgba(0, 0, 0, 0)';
  const font = e => {
    if (!e) return '';
    const s = cs(e);
    return `${s.fontFamily.split(',')[0].replace(/["']/g, '')} ${s.fontSize}/${s.lineHeight} w${s.fontWeight}${s.letterSpacing !== 'normal' ? ' ls' + s.letterSpacing : ''} ${s.color}${s.textTransform !== 'none' ? ' ' + s.textTransform : ''}${s.webkitBackgroundClip === 'text' ? ' GRADIENT-TEXT' : ''}`;
  };
  const box = e => {
    const s = cs(e),
      r = e.getBoundingClientRect(),
      o = { w: R(r.width), h: R(r.height) };
    if (s.backgroundColor !== NB) o.bg = s.backgroundColor;
    if (s.backgroundImage !== 'none') o.bgImg = s.backgroundImage.slice(0, 150);
    if (s.padding !== '0px') o.pad = s.padding;
    if (s.borderRadius !== '0px') o.radius = s.borderRadius;
    if (s.borderTopWidth !== '0px' && s.borderTopStyle !== 'none')
      o.border = `${s.borderTopWidth} ${s.borderTopStyle} ${s.borderTopColor}`;
    if (s.boxShadow !== 'none') o.shadow = s.boxShadow.slice(0, 150);
    if (s.backdropFilter && s.backdropFilter !== 'none') o.backdrop = s.backdropFilter;
    if (/sticky|fixed/.test(s.position)) o.pos = `${s.position} top:${s.top} z:${s.zIndex}`;
    if (/hidden|clip/.test(s.overflowX)) o.clip = 1;
    return o;
  };
  const blocks = () => {
    const out = [],
      walk = (e, d) => {
        const k = [...e.children].filter(c => !/^(SCRIPT|STYLE|LINK|NOSCRIPT|TEMPLATE)$/.test(c.tagName) && vis(c)),
          r = e.getBoundingClientRect(),
          sem = /^(HEADER|FOOTER|SECTION|NAV|ASIDE|FORM)$/.test(e.tagName),
          wide = k.filter(c => {
            const q = c.getBoundingClientRect();
            return q.width > innerWidth * 0.55 && q.height > 90;
          });
        if (d < 10 && !(sem && r.height < innerHeight * 4) && wide.length && (r.height > innerHeight * 1.3 || d < 3))
          return k.forEach(c => walk(c, d + 1));
        if (r.height > 36 && r.width > 180) out.push(e);
      };
    walk(document.body, 0);
    return out.slice(0, 34);
  };
  const group = root => {
    let b = null;
    for (const e of [root, ...root.querySelectorAll('div,ul,ol,nav,tbody,dl')].slice(0, 700)) {
      const s = cs(e);
      if (!/grid|flex/.test(s.display) && !/^(UL|OL|TBODY)$/.test(e.tagName)) continue;
      const k = [...e.children].filter(vis);
      if (k.length < 3) continue;
      const a = e.getBoundingClientRect(),
        sc = Math.min(k.length, 14) * Math.sqrt(a.width * a.height);
      if (!b || sc > b.sc) b = { e, sc, k, s };
    }
    if (!b) return null;
    const z = b.k.map(c => c.getBoundingClientRect()),
      ws = new Set(z.map(q => R(q.width / 10)));
    return {
      cls: cls(b.e),
      layout: /grid/.test(b.s.display)
        ? `grid ${b.s.gridTemplateColumns.split(' ').length}col [${b.s.gridTemplateColumns.slice(0, 80)}]`
        : b.s.display + ' ' + b.s.flexDirection + (b.s.flexWrap === 'wrap' ? ' wrap' : ''),
      gap: b.s.gap,
      n: b.k.length,
      uneven:
        ws.size > 1
          ? z
              .slice(0, 8)
              .map(q => `${R(q.width)}x${R(q.height)}`)
              .join(' ')
          : undefined,
      child: box(b.k[0]),
      childCls: cls(b.k[0]),
      childText: txt(b.k[0], 90),
    };
  };
  const motion = root => {
    const a = {},
      t = {};
    for (const e of [root, ...root.querySelectorAll('*')].slice(0, 1500)) {
      const s = cs(e);
      if (s.animationName !== 'none')
        a[
          `${s.animationName} ${s.animationDuration} ${s.animationTimingFunction.slice(0, 40)} x${s.animationIterationCount}`
        ] ??= cls(e).slice(0, 70);
      if (s.transitionDuration !== '0s' && s.transitionProperty !== 'none') {
        const q = `${s.transitionProperty.slice(0, 60)} ${s.transitionDuration.split(',')[0]} ${s.transitionTimingFunction.split('),')[0].slice(0, 36)}`;
        t[q] = (t[q] || 0) + 1;
      }
    }
    return {
      anim: Object.entries(a).slice(0, 7),
      trans: Object.entries(t)
        .sort((x, y) => y[1] - x[1])
        .slice(0, 4),
    };
  };
  const cnt = e =>
    Object.fromEntries(
      Object.entries({
        img: 'img,picture',
        svg: 'svg',
        video: 'video',
        canvas: 'canvas',
        iframe: 'iframe',
        btn: 'button,[role=button]',
        a: 'a',
        input: 'input,select,textarea',
        table: 'table',
        details: 'details',
        tab: '[role=tab]',
      })
        .map(([k, q]) => [k, e.querySelectorAll(q).length])
        .filter(x => x[1]),
    );
  const fx = (window.__fx = {
    blocks: () =>
      (fx.b = blocks()).map(e => {
        const h = e.querySelector('h1,h2,h3'),
          small = [...e.querySelectorAll('span,p,div')].find(
            x => x.children.length < 2 && /uppercase/.test(cs(x).textTransform) && vis(x),
          ),
          btn = [...e.querySelectorAll('a,button')].find(
            x => vis(x) && (cs(x).backgroundColor !== NB || cs(x).borderTopWidth !== '0px') && txt(x),
          );
        return {
          tag: e.tagName.toLowerCase(),
          id: e.id || undefined,
          cls: cls(e),
          y: R(e.getBoundingClientRect().top + scrollY),
          heading: txt(h, 110),
          hFont: font(h),
          text: txt(e, 190),
          pFont: font(e.querySelector('p')),
          eyebrow: small ? `${txt(small, 40)} [${font(small)}]` : undefined,
          box: box(e),
          group: group(e),
          cta: btn ? { text: txt(btn, 40), font: font(btn), ...box(btn) } : undefined,
          n: cnt(e),
          ...motion(e),
        };
      }),
    tokens: () => {
      const f = { color: {}, bg: {}, font: {}, size: {}, radius: {}, shadow: {}, border: {} },
        add = (m, k) => {
          m[k] = (m[k] || 0) + 1;
        };
      for (const e of [...document.querySelectorAll('body *')].slice(0, 5000)) {
        if (!vis(e)) continue;
        const s = cs(e);
        if (e.childNodes.length && [...e.childNodes].some(n => n.nodeType === 3 && n.data.trim())) {
          add(f.color, s.color);
          add(f.font, s.fontFamily.split(',')[0].replace(/["']/g, ''));
          add(f.size, `${s.fontSize}/${s.fontWeight}`);
        }
        if (s.backgroundColor !== NB) add(f.bg, s.backgroundColor);
        if (s.borderRadius !== '0px') add(f.radius, s.borderRadius);
        if (s.boxShadow !== 'none') add(f.shadow, s.boxShadow.slice(0, 110));
        if (s.borderTopWidth !== '0px') add(f.border, `${s.borderTopWidth} ${s.borderTopColor}`);
      }
      return Object.fromEntries(
        Object.entries(f).map(([k, m]) => [
          k,
          Object.entries(m)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 10),
        ]),
      );
    },
    canvas: () =>
      [...document.querySelectorAll('canvas')].map(c => {
        let k = '?';
        try {
          k = c.getContext('webgl2') ? 'webgl2' : c.getContext('webgl') ? 'webgl' : c.getContext('2d') ? '2d' : '?';
        } catch {}
        const r = c.getBoundingClientRect();
        return `${k} ${R(r.width)}x${R(r.height)} y=${R(r.top + scrollY)}`;
      }),
    pop: () =>
      [...document.querySelectorAll('[role=dialog],[aria-modal=true],dialog[open]')]
        .filter(vis)
        .map(e => ({ text: txt(e, 160), ...box(e) })),
    pre: () => {
      fx.els = [...document.querySelectorAll('body *')].slice(0, 4500);
      fx.st = fx.els.map(e => {
        const s = cs(e);
        return [s.opacity, s.transform, s.translate, s.filter, s.clipPath];
      });
      fx.hist = new Map();
      fx.rev = {};
      const ID = 'matrix(1, 0, 0, 1, 0, 0)';
      fx.idle = t => t === 'none' || t === ID;
      fx.hid = new Set(
        fx.els
          .map((_, i) => i)
          .filter(i => +fx.st[i][0] < 0.6 || fx.st[i][4] !== 'none' || !fx.idle(fx.st[i][1]))
          .slice(0, 900),
      );
    },
    sample: () => {
      for (const i of fx.hid) {
        const e = fx.els[i],
          s = cs(e),
          a = fx.st[i],
          op = +a[0] < 0.6 && +s.opacity > 0.9,
          cl = a[4] !== s.clipPath,
          tr = !fx.idle(a[1]) && fx.idle(s.transform);
        if (!op && !cl && !tr) continue;
        fx.hid.delete(i);
        const k =
          [
            op && `opacity ${a[0]}->${s.opacity}`,
            a[1] !== s.transform && `transform ${a[1]}->${s.transform}`,
            a[2] !== s.translate && `translate ${a[2]}->${s.translate}`,
            a[3] !== s.filter && `filter ${a[3]}->${s.filter}`,
            cl && `clip ${a[4].slice(0, 40)}->${s.clipPath.slice(0, 40)}`,
          ]
            .filter(Boolean)
            .join(', ') +
          ' | via ' +
          (s.transitionDuration !== '0s'
            ? `transition ${s.transitionDuration.split(',')[0]} ${s.transitionTimingFunction.split('),')[0]}`
            : s.animationName !== 'none'
              ? 'animation ' + s.animationName
              : 'JS inline');
        (fx.rev[k] ??= [0, cls(e).slice(0, 60)])[0]++;
      }
      for (const e of [
        ...document.querySelectorAll(
          '[style*="transform"],[style*="translate"],[style*="opacity"],[style*="clip-path"],[style*="scale"]',
        ),
      ].slice(0, 350)) {
        const s = cs(e);
        if (!fx.hist.has(e)) fx.hist.set(e, []);
        fx.hist.get(e).push(`${s.transform}|${s.opacity}|${s.clipPath}`);
      }
    },
    post: () => {
      const link = {};
      for (const [e, h] of fx.hist) {
        if (new Set(h).size >= 4) {
          const k = cls(e).slice(0, 80) || e.tagName;
          (link[k] ??= [
            0,
            h
              .slice(1, 9)
              .filter((_, i) => i % 3 === 0)
              .map(x => x.slice(0, 60)),
          ])[0]++;
        }
      }
      return {
        reveal: Object.entries(fx.rev)
          .sort((a, b) => b[1][0] - a[1][0])
          .slice(0, 8),
        linked: Object.entries(link).slice(0, 8),
        sticky: [...document.querySelectorAll('body *')]
          .filter(e => cs(e).position === 'sticky' && vis(e))
          .slice(0, 6)
          .map(e => `${e.tagName.toLowerCase()}.${cls(e).slice(0, 70)} top:${cs(e).top}`),
      };
    },
    cands: q => {
      const s = new Set();
      return (fx.hc = [...document.querySelectorAll(q)]
        .filter(e => {
          const r = e.getBoundingClientRect(),
            k = e.tagName + cls(e);
          if (!vis(e) || r.width > 1000 || r.height > 760 || s.has(k)) return false;
          s.add(k);
          return true;
        })
        .slice(0, 60)).map((e, i) => ({
        i,
        key: e.tagName + '.' + cls(e),
        label: txt(e, 40) || e.getAttribute('aria-label') || '',
      }));
    },
    snap: i => {
      const e = fx.hc[i],
        P = [
          'transform',
          'translate',
          'scale',
          'rotate',
          'backgroundColor',
          'backgroundImage',
          'color',
          'boxShadow',
          'borderTopColor',
          'opacity',
          'filter',
          'textDecorationLine',
          'width',
          'gap',
          'clipPath',
          'backgroundSize',
        ],
        g = (x, p) => {
          const s = cs(x, p);
          return Object.fromEntries(P.map(k => [k, String(s[k]).slice(0, 90)]));
        };
      return [
        ['self', g(e)],
        ['::before', g(e, '::before')],
        ['::after', g(e, '::after')],
        ...[...e.querySelectorAll('*')]
          .slice(0, 12)
          .map(c => [c.tagName.toLowerCase() + '.' + cls(c).slice(0, 36), g(c)]),
      ];
    },
  });
};
const diff = (a, b) =>
  a
    .flatMap(([n, s], i) => {
      const z = b[i]?.[1];
      if (!z) return [];
      const d = Object.keys(s)
        .filter(k => s[k] !== z[k])
        .map(k => `${k}: ${s[k]} -> ${z[k]}`);
      return d.length ? [`${n} { ${d.join('; ')} }`] : [];
    })
    .slice(0, 5);
const refused = {},
  FL = `${outDir}/failures.log`;
if (fs.existsSync(FL))
  for (const l of fs.readFileSync(FL, 'utf8').split('\n'))
    if (/REFUSED/.test(l)) {
      const h = new URL(l.split('\t')[0]).host.replace(':', '_');
      refused[h] = (refused[h] || 0) + 1;
    }
const ctxs = {},
  todo = {};
for (const j of jobs) todo[j.host] = (todo[j.host] || 0) + 1;
const ctx = (b, h) =>
  (ctxs[h] ??= b
    .newContext({ viewport: { width: 1440, height: 900 }, serviceWorkers: 'block', reducedMotion: 'no-preference' })
    .then(async c => {
      await c.route('**/*', r => {
        const q = r.request();
        return !['GET', 'HEAD', 'OPTIONS'].includes(q.method()) ||
          BLOCK.test(q.url()) ||
          (SLOW && q.resourceType() === 'media')
          ? r.abort()
          : r.continue();
      });
      return c;
    }));
const sites = {},
  site = h =>
    (sites[h] ??= { hov: new Set(), clk: new Set(), libs: new Set(), css: new Map(), js: new Set(), menu: false });
async function cap(b, j) {
  const S = site(j.host),
    dir = `${outDir}/${j.host}`,
    query = new URL(j.url).search,
    slug =
      (new URL(j.url).pathname.replace(/^\/|\/$/g, '') || 'home').replace(/[^\w-]+/g, '_').slice(0, 70) +
      (query ? `-${createHash('sha256').update(query).digest('hex').slice(0, 8)}` : '');
  fs.mkdirSync(dir, { recursive: true });
  const f = `${dir}/${slug}`;
  if (fs.existsSync(f + '.json')) return 'cached';
  if (refused[j.host] >= 2) {
    fs.appendFileSync(FL, `${j.url}\tSKIPPED site refuses automated access\n`);
    return 'SKIP site refuses automated access';
  }
  const c = await ctx(b, j.host),
    p = await c.newPage();
  await p.setViewportSize({ width: 1440, height: 900 });
  p.setDefaultTimeout(SLOW ? 25000 : 8000);
  const T = Date.now(),
    errs = [],
    tm = {};
  let last = T;
  const mark = k => {
    tm[k] = +((Date.now() - last) / 1000).toFixed(1);
    last = Date.now();
  };
  p.on('pageerror', e => errs.push(String(e.message).slice(0, 90)));
  p.on('response', async r => {
    const u = r.url().split('?')[0],
      ct = r.headers()['content-type'] || '';
    try {
      if (/javascript/.test(ct) && !S.js.has(u)) {
        S.js.add(u);
        const t = await r.text();
        for (const k in SIGS) if (SIGS[k].test(t)) S.libs.add(k);
      } else if (/text\/css/.test(ct) && !S.css.has(u)) S.css.set(u, await r.text());
    } catch {}
  });
  try {
    const res = await p.goto(j.url, { waitUntil: 'domcontentloaded', timeout: SLOW ? 60000 : 18000 });
    const code = res?.status() || 0;
    if ([401, 403, 429, 503].includes(code)) {
      refused[j.host] = (refused[j.host] || 0) + 1;
      fs.appendFileSync(FL, `${j.url}\tREFUSED ${code}\n`);
      return 'FAIL refused ' + code;
    }
    if (code >= 400) {
      fs.appendFileSync(FL, `${j.url}\tHTTP ${code}\n`);
      return 'FAIL http ' + code;
    }
    await p.waitForLoadState('networkidle', { timeout: SLOW ? 9000 : 2500 }).catch(() => {});
    await p.waitForTimeout(500);
    await p.evaluate(LIB);
    const d = {
      url: j.url,
      final: p.url(),
      status: res?.status(),
      title: await p.title(),
      pop: await p.evaluate(() => __fx.pop()),
    };
    const inl = await p.evaluate(() =>
      [...document.querySelectorAll('style')]
        .map(s => s.textContent)
        .join('\n')
        .slice(0, 9e5),
    );
    if (inl) S.css.set('inline:' + slug, inl);
    const html = await p.content();
    for (const k in SIGS) if (SIGS[k].test(html)) S.libs.add(k);
    await p.screenshot({ path: f + '-s00.jpg', type: 'jpeg', quality: 55 });
    await p.evaluate(() => {
      __fx.pre();
      __fx.sample();
    });
    await p.waitForTimeout(500);
    await p.evaluate(() => __fx.sample());
    d.loop = await p.evaluate(() =>
      [...__fx.hist]
        .filter(([, h]) => h[0] !== h[1])
        .slice(0, 5)
        .map(([e]) => (e.getAttribute('class') || e.tagName).slice(0, 80)),
    );
    mark('load');
    const H = (d.height = await p.evaluate(() => document.documentElement.scrollHeight)),
      N = Math.min(slug === 'home' ? 18 : 12, Math.max(1, Math.ceil((H - 900) / 820) + 1)),
      stp = N > 1 ? (H - 900) / (N - 1) : 0;
    for (let i = 0; i < N; i++) {
      await p.evaluate(y => window.scrollTo({ top: y, behavior: 'instant' }), Math.round(i * stp));
      await p.waitForTimeout(i ? 230 : 40);
      if (SLOW)
        await p
          .waitForFunction(
            () =>
              [...document.images].every(m => {
                const r = m.getBoundingClientRect();
                return m.complete || r.bottom < 0 || r.top > innerHeight;
              }),
            null,
            { timeout: 3500 },
          )
          .catch(() => {});
      await p.evaluate(() => __fx.sample());
      if (i)
        await p
          .screenshot({ path: `${f}-s${String(i).padStart(2, '0')}.jpg`, type: 'jpeg', quality: 50 })
          .catch(() => {});
      else
        await p.evaluate(() => {
          for (const e of document.querySelectorAll('body *')) {
            const s = getComputedStyle(e),
              r = e.getBoundingClientRect();
            if (
              s.position === 'fixed' &&
              r.width * r.height > innerWidth * innerHeight * 0.3 &&
              (+s.zIndex >= 40 || e.matches('[role=dialog],[aria-modal=true]')) &&
              s.pointerEvents !== 'none' &&
              !e.querySelector('canvas,video')
            )
              e.style.setProperty('visibility', 'hidden', 'important');
          }
        });
    }
    // Reveals that start at the last scroll step need time to finish before the final sample.
    await p.waitForTimeout(900);
    await p.evaluate(() => __fx.sample());
    d.scroll = await p.evaluate(() => __fx.post());
    await p.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
    await p.waitForTimeout(120);
    mark('scroll');
    d.blocks = await p.evaluate(() => __fx.blocks());
    d.tokens = await p.evaluate(() => __fx.tokens());
    d.canvas = await p.evaluate(() => __fx.canvas());
    mark('extract');
    d.hover = [];
    for (const k of (
      await p.evaluate(() => __fx.cands('a,button,[role=button],[class*="card" i],[class~="group"],tr,li'))
    )
      .filter(k => !S.hov.has(k.key))
      .slice(0, S.hov.size > 30 ? 0 : slug === 'home' ? 6 : 4)) {
      S.hov.add(k.key);
      try {
        const el = (await p.evaluateHandle(i => __fx.hc[i], k.i)).asElement();
        await el.scrollIntoViewIfNeeded({ timeout: 700 });
        await p.mouse.move(3, 3);
        await p.waitForTimeout(60);
        const a = await p.evaluate(i => __fx.snap(i), k.i),
          q = await el.boundingBox();
        if (!q || q.y < 0 || q.y > 880) continue;
        await p.mouse.move(q.x + q.width / 2, q.y + q.height / 2, { steps: 3 });
        await p.waitForTimeout(270);
        const z = await p.evaluate(i => __fx.snap(i), k.i),
          dd = diff(a, z);
        await p.mouse.move(q.x + q.width * 0.85, q.y + q.height * 0.2, { steps: 2 });
        await p.waitForTimeout(120);
        const m = await p.evaluate(i => __fx.snap(i)[0][1].transform, k.i);
        if (dd.length)
          d.hover.push({
            el: k.key.slice(0, 120),
            label: k.label,
            diff: dd,
            pointerTracking: m !== z[0][1].transform || undefined,
          });
      } catch {}
    }
    mark('hover');
    d.click = [];
    for (const k of (
      await p.evaluate(() =>
        __fx.cands(
          '[aria-expanded=false]:not(a[href]),[aria-haspopup]:not(a[href]),[role=tab][aria-selected=false],summary',
        ),
      )
    )
      .filter(k => !S.clk.has(k.key))
      .slice(0, S.clk.size > 14 ? 0 : 3)) {
      S.clk.add(k.key);
      try {
        const el = (await p.evaluateHandle(i => __fx.hc[i], k.i)).asElement(),
          bf = await p.evaluate(() => {
            window.__v = new Set(
              [...document.querySelectorAll('body *')].filter(
                e => e.getBoundingClientRect().height > 30 && getComputedStyle(e).visibility !== 'hidden',
              ),
            );
          });
        await el.scrollIntoViewIfNeeded({ timeout: 700 });
        await el.click({ timeout: 1200 });
        await p.waitForTimeout(400);
        const o = await p.evaluate(() => {
          const n = [...document.querySelectorAll('body *')].filter(e => {
              const r = e.getBoundingClientRect();
              return r.height > 30 && r.width > 60 && getComputedStyle(e).visibility !== 'hidden' && !window.__v.has(e);
            }),
            t = n.find(e => !n.includes(e.parentElement));
          if (!t) return null;
          const s = getComputedStyle(t),
            r = t.getBoundingClientRect();
          return {
            tag: t.tagName.toLowerCase(),
            role: t.getAttribute('role') || undefined,
            cls: (t.getAttribute('class') || '').slice(0, 150),
            size: `${Math.round(r.width)}x${Math.round(r.height)}`,
            bg: s.backgroundColor,
            radius: s.borderRadius,
            shadow: s.boxShadow.slice(0, 100),
            anim: s.animationName !== 'none' ? `${s.animationName} ${s.animationDuration}` : s.transitionDuration,
            text: (t.innerText || '').replace(/\s+/g, ' ').slice(0, 140),
          };
        });
        if (o) {
          const n = d.click.length;
          await p.screenshot({ path: `${f}-open${n}.jpg`, type: 'jpeg', quality: 50 });
          d.click.push({ el: k.key.slice(0, 120), label: k.label, opens: o });
        }
        if (p.url() !== d.final) {
          await p.goBack({ timeout: 6000 }).catch(() => {});
          await p.evaluate(LIB);
        } else await p.keyboard.press('Escape');
      } catch {}
    }
    mark('click');
    await p.setViewportSize({ width: 390, height: 844 });
    await p.evaluate(() => window.scrollTo(0, 0));
    await p.waitForTimeout(350);
    d.mobile = {
      height: await p.evaluate(() => document.documentElement.scrollHeight),
      overflowX: await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
      blocks: (await p.evaluate(() => __fx.blocks())).map(x => ({
        cls: x.cls,
        heading: x.heading,
        hFont: x.hFont,
        h: x.box.h,
        pad: x.box.pad,
        layout: x.group?.layout,
        gap: x.group?.gap,
      })),
    };
    for (let k = 0; k < 6 && (!k || d.mobile.height > 900); k++) {
      await p.evaluate(
        y => window.scrollTo({ top: y, behavior: 'instant' }),
        Math.round((k * (d.mobile.height - 844)) / 5),
      );
      await p.waitForTimeout(k ? 170 : 40);
      await p.screenshot({ path: `${f}-m${k}.jpg`, type: 'jpeg', quality: 50 }).catch(() => {});
    }
    await p.evaluate(() => window.scrollTo(0, 0));
    if (!S.menu) {
      const m = await p.$(
        'header button[aria-expanded], button[aria-label*="menu" i], button[aria-label*="navigation" i], nav button',
      );
      if (m && (await m.isVisible())) {
        S.menu = true;
        await m.click({ timeout: 1200 }).catch(() => {});
        await p.waitForTimeout(500);
        await p.screenshot({ path: f + '-mnav.jpg', type: 'jpeg', quality: 55 });
        d.mobile.menuShot = true;
      }
    }
    mark('mobile');
    d.tm = tm;
    d.errs = errs.slice(0, 5);
    d.ms = Date.now() - T;
    fs.writeFileSync(f + '.json', JSON.stringify(d));
    return `ok ${d.status} ${d.blocks.length}blocks hover${d.hover.length} click${d.click.length} reveal${d.scroll.reveal.length} linked${d.scroll.linked.length} canvas${d.canvas.length} h${d.height} m-overflow${d.mobile.overflowX} ${(d.ms / 1000).toFixed(1)}s ${JSON.stringify(tm).replace(/["{}]/g, '')}`;
  } catch (e) {
    fs.appendFileSync(`${outDir}/failures.log`, `${j.url}\t${String(e.message).split('\n')[0].slice(0, 140)}\n`);
    return 'FAIL ' + String(e.message).split('\n')[0].slice(0, 110);
  } finally {
    await p.close().catch(() => {});
  }
}
const b = await chromium.launch(
  opt.gpu
    ? { channel: 'chromium', args: ['--use-angle=d3d11', '--ignore-gpu-blocklist', '--enable-gpu-rasterization'] }
    : {},
);
let i = 0,
  n = 0,
  act = 0;
await Promise.all(
  Array.from({ length: +W }, async () => {
    while (i < jobs.length) {
      while (os.freemem() < 1.1e9 && act > 1) await new Promise(r => setTimeout(r, 1200));
      act++;
      const j = jobs[i++];
      if (!j) {
        act--;
        break;
      }
      const r = await cap(b, j);
      act--;
      n++;
      if (/net::ERR_|Timeout/.test(r) && r.startsWith('FAIL') && (j.tries = (j.tries || 0) + 1) < 3) {
        jobs.push(j);
        if (/net::ERR_/.test(r)) await new Promise(k => setTimeout(k, 15000));
        continue;
      }
      --todo[j.host];
      if (!todo[j.host] || n % 3 === 0) saveSite(j.host);
      if (!todo[j.host] && ctxs[j.host]) await (await ctxs[j.host]).close().catch(() => {});
      if (r !== 'cached') console.log(r.padEnd(12), j.url);
    }
  }),
);
await b.close();
for (const h of Object.keys(sites)) saveSite(h);
function saveSite(h) {
  const S = sites[h];
  if (!S) return;
  const f = `${outDir}/${h}/_site.json`,
    o = fs.existsSync(f)
      ? JSON.parse(fs.readFileSync(f, 'utf8'))
      : { libs: [], keyframes: {}, hoverRules: [], vars: {}, breakpoints: {}, fontFaces: [] },
    css = [...S.css.values()].join('\n');
  o.libs = [...new Set([...o.libs, ...S.libs])].sort();
  for (const m of css.matchAll(/@keyframes\s+([\w-]+)\s*\{((?:[^{}]*\{[^{}]*\})*)\s*\}/g))
    o.keyframes[m[1]] ??= m[2].replace(/\s+/g, ' ').trim().slice(0, 420);
  o.hoverRules = [
    ...new Set([
      ...o.hoverRules,
      ...[...css.matchAll(/([^{}]*:hover[^{}]*)\{([^{}]+)\}/g)].map(
        m => `${m[1].trim().slice(-110)} { ${m[2].trim().slice(0, 160)} }`,
      ),
    ]),
  ].slice(0, 160);
  for (const m of css.matchAll(/(--[\w-]+)\s*:\s*([^;{}]{1,90})/g))
    if (Object.keys(o.vars).length < 260) o.vars[m[1]] ??= m[2].trim();
  for (const m of css.matchAll(
    /\((?:min|max)-width:\s*([\d.]+(?:px|rem|em))\)|width\s*[<>]=?\s*([\d.]+(?:px|rem|em))/g,
  )) {
    const k = m[1] || m[2];
    o.breakpoints[k] = (o.breakpoints[k] || 0) + 1;
  }
  o.fontFaces = [
    ...new Set([
      ...o.fontFaces,
      ...[...css.matchAll(/@font-face\s*\{[^}]*font-family:\s*["']?([^;"'}]+)/g)].map(m => m[1].trim()),
    ]),
  ];
  if (fs.existsSync(`${outDir}/${h}`)) fs.writeFileSync(f, JSON.stringify(o));
}
console.log(`${n} of ${jobs.length} pages processed. Next: digest.mjs "${outDir}"`);
