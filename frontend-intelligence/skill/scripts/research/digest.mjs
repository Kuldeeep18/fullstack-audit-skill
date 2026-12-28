#!/usr/bin/env node
// Page JSON -> compact digests. Repeated blocks within a host are collapsed to a reference, so agents only read what is new.
import fs from 'node:fs';
// Only files written by capture.mjs count; other JSON in the folder is left alone.
const isCapture = f => {
  try {
    const d = JSON.parse(fs.readFileSync(f, 'utf8'));
    return (
      typeof d.url === 'string' &&
      typeof d.ms === 'number' &&
      Array.isArray(d.errs) &&
      Array.isArray(d.blocks) &&
      d.blocks.every(b => Array.isArray(b?.anim) && Array.isArray(b?.trans))
    );
  } catch {
    return false;
  }
};
if (!process.argv[2]) {
  console.error('Usage: digest.mjs <evidence folder>');
  process.exit(1);
}
const root = process.argv[2],
  J = o =>
    Object.entries(o || {})
      .filter(([k, v]) => v !== undefined && k !== 'text')
      .map(([k, v]) => `${k}:${v}`)
      .join(' ');
let n = 0,
  bytes = 0;
for (const h of fs.readdirSync(root).filter(x => fs.statSync(`${root}/${x}`).isDirectory())) {
  const D = `${root}/${h}`,
    files = fs.readdirSync(D),
    pages = files
      .filter(x => x.endsWith('.json') && x !== '_site.json' && isCapture(`${D}/${x}`))
      .sort((a, b) => (b === 'home.json') - (a === 'home.json') || a.localeCompare(b)),
    seen = new Map(),
    motion = new Set(),
    used = new Set(),
    index = [];
  if (!pages.length) continue;
  let base = '';
  for (const f of pages) {
    const slug = f.replace('.json', ''),
      d = JSON.parse(fs.readFileSync(`${D}/${f}`, 'utf8'));
    if (d.status >= 400) continue;
    let fresh = 0;
    const o = [
      `# ${slug}  ${d.url}${d.final && d.final.replace(/\/$/, '') !== d.url.replace(/\/$/, '') ? ' -> ' + d.final : ''}\n"${d.title}" | height ${d.height} | canvas: ${d.canvas?.join('; ') || 'none'} | mobile height ${d.mobile?.height} overflowX ${d.mobile?.overflowX}`,
    ];
    if (d.pop?.length) o.push('POPUP AT LOAD: ' + d.pop.map(p => `${p.w}x${p.h} "${p.text}"`).join(' || '));
    if (d.loop?.length) o.push('JS-looping: ' + d.loop.join(' || '));
    const once = (k, t) => {
      if (!motion.has(k)) {
        motion.add(k);
        o.push(t);
      }
    };
    for (const s of d.scroll?.sticky || []) once('s' + s, 'sticky: ' + s);
    for (const [k, v] of d.scroll?.reveal || []) once('r' + k, `reveal x${v[0]}: ${k.slice(0, 250)} (${v[1]})`);
    for (const [k, v] of d.scroll?.linked || []) once('l' + k, `scroll-linked x${v[0]}: "${k}" ${v[1].join(' > ')}`);
    const tk = d.tokens
        ? Object.entries(d.tokens)
            .map(
              ([k, v]) =>
                `${k}[${v
                  .slice(0, 7)
                  .map(x => x.join('*'))
                  .join(', ')}]`,
            )
            .join(' ')
        : '',
      sig0 = d.tokens
        ? JSON.stringify([d.tokens.font?.slice(0, 2).map(x => x[0]), d.tokens.bg?.slice(0, 2).map(x => x[0])])
        : '';
    if (tk && sig0 !== base) {
      o.push('tokens: ' + tk);
      if (!base) base = sig0;
    }
    (d.blocks || []).forEach((b, i) => {
      b.anim.forEach(a => used.add(a[0].split(' ')[0]));
      const sig = [b.tag, b.cls, b.group?.cls, b.group?.childCls, b.hFont].join('|');
      if (seen.has(sig)) return o.push(`B${i} = ${seen.get(sig)}${b.heading ? ` "${b.heading.slice(0, 60)}"` : ''}`);
      seen.set(sig, `${slug}#B${i}`);
      fresh++;
      const m = d.mobile?.blocks?.find(x => x.cls === b.cls && x.heading === b.heading);
      o.push(
        `\n## B${i} <${b.tag}${b.id ? '#' + b.id : ''}> y${b.y} ${b.heading ? `"${b.heading}" [${b.hFont}]` : ''}\ncls: ${b.cls.slice(0, 120)}\nbox: ${J(b.box)}${b.eyebrow ? `\neyebrow: ${b.eyebrow}` : ''}\ntext: ${b.text.slice(0, 130)}${b.pFont ? `\nbody: ${b.pFont}` : ''}${b.cta ? `\ncta: "${b.cta.text}" ${J(b.cta)}` : ''}${b.group ? `\ngroup: n${b.group.n} ${b.group.layout} gap ${b.group.gap}${b.group.uneven ? ` sizes ${b.group.uneven}` : ''} | child ${J(b.group.child)} cls "${b.group.childCls.slice(0, 100)}" "${b.group.childText.slice(0, 50)}"` : ''}\nhas: ${J(b.n)}${b.anim.length ? `\nanim: ${b.anim.map(a => a.join(' @')).join(' || ')}` : ''}${b.trans.length ? `\ntransitions: ${b.trans.map(a => a.join(' *')).join(' || ')}` : ''}${m ? `\nmobile: h${m.h} pad ${m.pad || 0} ${m.layout || ''} gap ${m.gap || ''} heading ${m.hFont?.match(/[\d.]+px\/[\d.\w]+/)?.[0] || ''}` : ''}`,
      );
    });
    if (d.hover?.length)
      o.push(
        '\nHOVER\n' +
          d.hover
            .map(
              x =>
                `- "${x.label}" ${x.el.slice(0, 90)}${x.pointerTracking ? ' POINTER-TRACKING' : ''}\n   ${x.diff.join('\n   ').slice(0, 480)}`,
            )
            .join('\n'),
      );
    if (d.click?.length)
      o.push(
        '\nCLICK\n' +
          d.click
            .map(
              (x, i) =>
                `- "${x.label}" ${x.el.slice(0, 80)} opens ${JSON.stringify(x.opens)} (image ${slug}-open${i}.jpg)`,
            )
            .join('\n'),
      );
    const t = o.join('\n');
    fs.writeFileSync(`${D}/${slug}.md`, t);
    n++;
    bytes += t.length;
    index.push(
      `${slug} | ${d.url} | ${fresh} new of ${d.blocks?.length || 0} blocks | hover ${d.hover?.length || 0} click ${d.click?.length || 0} canvas ${d.canvas?.length || 0} | images: ${`${slug}-s00 to s${String(files.filter(x => x.startsWith(slug + '-s') && /-s\d+\.jpg$/.test(x)).length - 1).padStart(2, '0')} (desktop scroll), ${slug}-m0 to m5 (phone) ${files.filter(x => x.startsWith(slug + '-open') || x === slug + '-mnav.jpg').join(' ')}`}`,
    );
  }
  const s = fs.existsSync(`${D}/_site.json`) ? JSON.parse(fs.readFileSync(`${D}/_site.json`, 'utf8')) : null;
  if (!s) {
    fs.writeFileSync(`${D}/_index.md`, index.join('\n'));
    continue;
  }
  const kf = Object.entries(s.keyframes)
      .sort((a, b) => used.has(b[0]) - used.has(a[0]))
      .slice(0, 26),
    util = s.hoverRules.filter(x => /\\:/.test(x)),
    own = s.hoverRules.filter(x => !/\\:/.test(x)).slice(0, 26),
    vars = Object.entries(s.vars)
      .filter(([k]) => !/^--tw-|^--swiper|^--bs-|^--wp-/.test(k))
      .slice(0, 60);
  fs.writeFileSync(
    `${D}/_index.md`,
    `# ${h}\nlibraries detected in shipped code: ${s.libs.join(', ')}\nfonts: ${s.fontFaces.slice(0, 14).join(', ')}\nbreakpoints: ${Object.entries(
      s.breakpoints,
    )
      .sort((a, b) => b[1] - a[1])
      .slice(0, 9)
      .map(x => x.join('*'))
      .join(
        ', ',
      )}\n\n## pages (slug | url | novelty | interactions | images)\n${index.join('\n')}\n\n## keyframes ([used] = seen running)\n${kf.map(([k, v]) => `${used.has(k) ? '[used] ' : ''}${k}: ${v.slice(0, 260)}`).join('\n')}\n\n## hover rules\n${own.join('\n')}${
      util.length
        ? `\nutility hovers: ${util
            .slice(0, 24)
            .map(x => x.replace(/\s*\{.*/, '').slice(-50))
            .join(' ')}`
        : ''
    }\n\n## css variables\n${vars.map(x => x.join(': ')).join('; ')}`,
  );
}
console.log(
  `digests: ${n} pages, avg ${(bytes / Math.max(1, n) / 1024).toFixed(1)} KB, total ${(bytes / 1024 / 1024).toFixed(1)} MB`,
);
if (!n) {
  console.error('No captured pages found in this folder; nothing was written.');
  process.exitCode = 1;
}
