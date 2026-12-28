#!/usr/bin/env node
// Frontend Intelligence CLI: analyze a project, search the component knowledge base, recommend and inspect components.
// No dependencies. Node 18+.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { validateRecord, evidenceIndex } from './schema.mjs';
import { analyzeProject } from './analyze.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const KB = process.env.FI_KB || path.join(HERE, '..', 'kb');
const readJson = f => JSON.parse(fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, ''));
const own = (o, k) => (o && Object.hasOwn(o, k) ? o[k] : undefined);
const list = v => (Array.isArray(v) ? v : String(v ?? '').split(',')).map(s => String(s).trim()).filter(Boolean);

export function loadKb(dir = KB) {
  const records = [];
  for (const sub of ['components', 'custom']) {
    const d = path.join(dir, sub);
    if (!fs.existsSync(d)) continue;
    for (const f of fs
      .readdirSync(d)
      .filter(x => x.endsWith('.json'))
      .sort())
      records.push(...readJson(path.join(d, f)));
  }
  const opt = (f, fallback) => (fs.existsSync(path.join(dir, f)) ? readJson(path.join(dir, f)) : fallback);
  return {
    records,
    tax: readJson(path.join(dir, 'taxonomy.json')),
    blueprints: opt('blueprints.json', { types: {} }),
    sites: opt('sites.json', []),
  };
}

const siteCount = r => new Set(r.sources.map(s => s.site)).size;

// ---------- text search (BM25 over weighted fields) ----------
const STOP = new Set(
  'a an and are as at be by for from has have in into is it its of on or our that the their this to use used want we website site page pages with need needs like show shows my your app web build create make'.split(
    ' ',
  ),
);
export function stem(w) {
  if (w.length > 4 && w.endsWith('ies')) return w.slice(0, -3) + 'y';
  if (w.length > 7 && /ations?$/.test(w)) return w.replace(/ations?$/, 'at');
  if (w.length > 3 && /[^su]s$/.test(w)) w = w.slice(0, -1);
  if (w.length > 5 && w.endsWith('ing')) w = w.slice(0, -3);
  else if (w.length > 4 && w.endsWith('ed')) w = w.slice(0, -2);
  if (w.length > 3 && w.endsWith('e')) w = w.slice(0, -1);
  return w;
}
const words = s =>
  String(s ?? '')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(w => w && !STOP.has(w));
const FIELDS = [
  ['name', 4],
  ['id', 2],
  ['category', 3.5],
  ['use_cases', 2.5],
  ['styles', 2],
  ['animations', 2],
  ['interactions', 2],
  ['tech', 2],
  ['industries', 1.5],
  ['project_types', 1.5],
  ['purpose', 1.6],
  ['motion', 0.8],
  ['anatomy', 0.7],
  ['layout', 0.5],
  ['hover', 0.5],
  ['implementation', 0.5],
];

export function buildIndex(kb) {
  if (kb.index) return kb.index;
  const df = new Map(),
    docs = kb.records.map(r => {
      const tf = new Map();
      let len = 0;
      for (const [f, w] of FIELDS) {
        const v =
          f === 'category'
            ? `${r.category} ${kb.tax.categories[r.category]?.label ?? ''}`
            : Array.isArray(r[f])
              ? r[f].join(' ')
              : r[f];
        for (const t of words(v)) {
          const s = stem(t);
          tf.set(s, (tf.get(s) || 0) + w);
          len += w;
        }
      }
      for (const t of tf.keys()) df.set(t, (df.get(t) || 0) + 1);
      return { r, tf, len };
    });
  return (kb.index = { docs, df, avg: docs.reduce((s, d) => s + d.len, 0) / Math.max(1, docs.length) });
}

export function parseQuery(text, tax) {
  const terms = new Map(),
    cats = new Map(),
    put = (m, k, w) => m.set(k, Math.max(m.get(k) || 0, w));
  for (const w of words(text)) {
    put(terms, stem(w), 1);
    for (const key of new Set([w, w.replace(/s$/, '')]))
      for (const target of (own(tax.synonyms, key) || '').split(' ').filter(Boolean)) {
        if (tax.categories[target]) put(cats, target, 1);
        for (const p of target.split('-')) put(terms, stem(p), 0.4);
      }
    for (const c of Object.keys(tax.categories))
      if (c === w || c.split('-').includes(w)) put(cats, c, c === w ? 1.2 : 0.6);
  }
  const phrase = words(text).join('-');
  for (const c of Object.keys(tax.categories)) if (phrase.includes(c)) put(cats, c, 1.4);
  return { terms, cats };
}

export function textScore(kb, doc, q) {
  const { docs, df, avg } = buildIndex(kb),
    k = 1.4,
    b = 0.35;
  let s = 0;
  for (const [t, w] of q.terms) {
    const tf = doc.tf.get(t);
    if (!tf) continue;
    const n = df.get(t),
      idf = Math.log(1 + (docs.length - n + 0.5) / (n + 0.5));
    s += (w * idf * (tf * (k + 1))) / (tf + k * (1 - b + (b * doc.len) / avg));
  }
  return s + (q.cats.get(doc.r.category) || 0) * 4;
}

const FACETS = {
  category: 'category',
  style: 'styles',
  interaction: 'interactions',
  animation: 'animations',
  tech: 'tech',
  industry: 'industries',
  type: 'project_types',
  access: 'access',
};
export function passes(r, f, tax) {
  for (const [flag, field] of Object.entries(FACETS)) {
    if (!f[flag]) continue;
    const want = list(f[flag]),
      have = flag === 'access' ? r.sources.map(s => s.access) : [].concat(r[field]);
    if (!want.some(w => have.includes(w))) return false;
  }
  if (f.dimension && !list(f.dimension).includes(tax.categories[r.category]?.dimension)) return false;
  if (f.site && !r.sources.some(s => s.site.includes(f.site))) return false;
  if (f['max-complexity'] && r.complexity > +f['max-complexity']) return false;
  return true;
}

export function search(kb, text, filters = {}, limit = 12) {
  const q = parseQuery(text, kb.tax),
    { docs } = buildIndex(kb);
  return docs
    .filter(d => passes(d.r, filters, kb.tax))
    .map(d => ({ record: d.r, score: text ? textScore(kb, d, q) : siteCount(d.r) }))
    .filter(x => !text || x.score > 0)
    .sort((a, b) => b.score - a.score || a.record.id.localeCompare(b.record.id))
    .slice(0, limit);
}

// ---------- recommendation ----------
export const BUDGET = { none: 0, subtle: 1, rich: 2, immersive: 3 };
const HEAVY_CAP = { none: 0, subtle: 1, rich: 3, immersive: 5 };
const HEAVY_ANIM = new Set([
  'pinned-scroll',
  'scroll-scrub',
  'shader',
  'particles',
  'camera-move',
  'morph',
  'split-text',
  'parallax',
  'canvas-2d',
  'typewriter',
  'marquee',
  'video-loop',
]);
const HEAVY_CAT = new Set([
  'marquee',
  'cursor-effect',
  'text-animation',
  'animated-background',
  'page-transition',
  'parallax',
  'css-3d',
  'seasonal-theme',
]);
const HEAVY_LIBS = new Set([
  'gsap',
  'scrolltrigger',
  'framer-motion',
  'lenis',
  'threejs',
  'spline',
  'lottie',
  'swiper',
  'embla',
  'splide',
  'slick',
  'mapbox',
  'leaflet',
  'recharts',
  'chartjs',
  'apexcharts',
  'echarts',
  'd3',
]);
const OPPOSITE = {
  dark: ['light'],
  light: ['dark'],
  minimal: ['data-dense', 'playful', 'skeuomorphic'],
  corporate: ['playful', 'brutalist'],
  luxury: ['playful', 'brutalist'],
  playful: ['corporate', 'luxury'],
  editorial: ['glassmorphism'],
};

// Navigation records that are not a site header; picked only when the slot asks for one.
const NAV_PART =
  /breadcrumb|next-|subnav|sub-nav|mobile|phone|drawer|dropdown|dock|link-strip|section-pill|back-to-top|action-bar|chapter/;

// Records made for one narrow job; picked only when the slot asks for that job.
const NICHE = /job-ad|careers|export|owner-preview|cookie|legal|roster|download/;
const GENERIC = new Set(
  words('row system data section main table grid list form page area block screen system').map(stem),
);
// Everyday words for values in the vocabulary.
const ALIASES = {
  industry: {
    bakery: 'hospitality',
    food: 'hospitality',
    restaurant: 'hospitality',
    cafe: 'hospitality',
    hotel: 'hospitality',
    finance: 'finance-lending',
    loans: 'finance-lending',
    tax: 'tax-compliance',
    property: 'real-estate',
    fashion: 'fashion-retail',
    retail: 'fashion-retail',
    shoes: 'footwear',
    logistics: 'travel-logistics',
    travel: 'travel-logistics',
    recruitment: 'jobs-hr',
    software: 'saas',
    games: 'gaming',
  },
  styles: {
    warm: 'organic',
    clean: 'minimal',
    elegant: 'luxury',
    premium: 'luxury',
    bold: 'bold-color',
    colourful: 'bold-color',
    colorful: 'bold-color',
    fun: 'playful',
    glass: 'glassmorphism',
    professional: 'corporate',
    vintage: 'retro',
    dense: 'data-dense',
  },
};
function distance(a, b) {
  let row = [...Array(b.length + 1).keys()];
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++)
      next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    row = next;
  }
  return row[b.length];
}
const closest = (v, allowed) => [...allowed].sort((a, b) => distance(v, a) - distance(v, b)).slice(0, 3);

// Maps everyday words to the vocabulary and reports every value or field that would otherwise be ignored.
export function normalizeBrief(raw, tax) {
  const b = { ...raw },
    warnings = [];
  b.description ??= b.desc;
  b.industry ??= b.industries;
  if (b.audience && !/fill in/i.test(b.audience)) b.description = `${b.description || ''} For ${b.audience}`.trim();
  delete b.audience;
  delete b.desc;
  delete b.industries;
  const FIELDS = {
    industry: tax.industries,
    styles: tax.styles,
    avoid: tax.styles,
    stack: tax.tech,
    motion: Object.keys(BUDGET),
    type: tax.project_types,
  };
  for (const [k, allowed] of Object.entries(FIELDS)) {
    if (b[k] === undefined || b[k] === null) continue;
    const out = [];
    for (const v of list(b[k])) {
      const lv = v.toLowerCase(),
        m = allowed.find(x => x.toLowerCase() === lv) ?? own(ALIASES[k === 'avoid' ? 'styles' : k], lv);
      if (m) out.push(m);
      else if (k === 'type' && inferType(v, tax)) out.push(inferType(v, tax));
      else
        warnings.push(
          `${k} "${v}" is not in the vocabulary and was ignored. Closest: ${closest(v, allowed).join(', ')}`,
        );
    }
    if (['type', 'motion'].includes(k) && out.length > 1) warnings.push(`only one ${k} is used: ${out[0]}`);
    b[k] = ['type', 'motion'].includes(k) ? out[0] : out;
  }
  if (b.performance && b.performance !== 'strict')
    warnings.push(`performance "${b.performance}" was ignored; only "strict" has an effect`);
  const known = ['type', 'description', 'industry', 'styles', 'avoid', 'stack', 'sections', 'motion', 'performance'];
  for (const k of Object.keys(b))
    if (!known.includes(k) && b[k] !== undefined) warnings.push(`brief field "${k}" is unknown and was ignored`);
  return { brief: b, warnings };
}

export function motionLevel(r, tax) {
  const dim = tax.categories[r.category]?.dimension;
  if (
    (dim === '3d' && r.category !== 'css-3d') ||
    r.category === 'scroll-story' ||
    r.animations.includes('shader') ||
    r.animations.includes('camera-move')
  )
    return 3;
  if (HEAVY_CAT.has(r.category) || r.animations.some(a => HEAVY_ANIM.has(a))) return 2;
  return r.animations.every(a => a === 'none') ? 0 : 1;
}

export function inferType(text, tax) {
  const t = ' ' + String(text || '').toLowerCase() + ' ',
    RULES = [
      ['crm', /\bcrm\b|sales pipeline|lead management/],
      ['erp', /\berp\b|inventory|procurement|manufacturing|stock management/],
      ['creative-portfolio', /portfolio|showreel|artist|photographer|creative director/],
      ['ecommerce', /e-?commerce|online store|storefront|\bshop\b|checkout/],
      ['real-estate', /real estate|property|properties|broker/],
      ['booking-service', /booking|reservation|appointment|rental|hotel/],
      ['docs', /documentation|api reference|developer docs/],
      ['dashboard', /dashboard|admin panel|analytics tool|back ?office/],
      ['agency-site', /agency|studio site/],
      ['saas-landing', /\bsaas\b|landing page|product launch|startup/],
      ['game', /\bgame\b/],
      ['blog', /\bblog\b|magazine|newsletter/],
      ['mobile-app', /mobile app|\bpwa\b/],
      ['local-business', /restaurant|salon|clinic|laundry|local business/],
      ['internal-tool', /internal tool/],
    ];
  return RULES.find(([k, re]) => tax.project_types.includes(k) && re.test(t))?.[0] ?? null;
}

export function recommend(kb, brief) {
  const { tax, blueprints } = kb,
    type = tax.project_types.includes(brief.type)
      ? brief.type
      : inferType(`${brief.type || ''} ${brief.description || ''}`, tax) || 'marketing-site';
  const bp = blueprints.types[type] ?? blueprints.types['marketing-site'],
    motion = brief.motion in BUDGET ? brief.motion : (bp.motion ?? 'subtle'),
    budget = BUDGET[motion];
  const want = list(brief.styles),
    avoid = new Set([...list(brief.avoid), ...want.flatMap(s => OPPOSITE[s] || []).filter(s => !want.includes(s))]),
    stack = new Set(list(brief.stack)),
    ind = list(brief.industry || brief.industries),
    sections = list(brief.sections);
  const { docs } = buildIndex(kb),
    used = new Set(),
    siteUse = {};
  let heavy = 0,
    lead = null;
  const slots = sections.length
    ? sections.map(s => {
        // A section named like a blueprint slot uses that slot's categories.
        const same = n => words(n).map(stem).join(' ') === words(s).map(stem).join(' '),
          known = [bp, ...Object.values(blueprints.types)].flatMap(t => t.slots).find(x => same(x.slot));
        if (known) return { ...known, slot: s, query: s, min_motion: undefined };
        const cats = [...parseQuery(s, tax).cats].sort((a, b) => b[1] - a[1]);
        const top = cats[0]?.[1] ?? 0;
        return { slot: s, categories: cats.filter(c => c[1] >= top - 0.25).map(c => c[0]), query: s };
      })
    : bp.slots;
  const plan = [];
  for (const slot of slots) {
    if (slot.min_motion && budget < BUDGET[slot.min_motion]) continue;
    const q = parseQuery(`${slot.query || slot.slot} ${brief.description || ''}`, tax);
    q.cats.clear();
    for (const c of slot.categories) for (const w of words(`${c} ${tax.categories[c].label}`)) q.terms.delete(stem(w));
    const asked = slot.query || slot.slot,
      catWords = new Set(slot.categories.flatMap(c => words(`${c} ${tax.categories[c].label}`)).map(stem)),
      need = words(asked)
        .map(stem)
        .filter(w => !catWords.has(w) && !GENERIC.has(w));
    const asksPart = NAV_PART.test(slot.query || slot.slot);
    const ranked = docs
      .filter(d => slot.categories.includes(d.r.category) && !used.has(d.r.id))
      .map(d => {
        const r = d.r,
          lvl = motionLevel(r, tax),
          why = [];
        if (lvl - budget >= 2 || (lvl >= 2 && heavy >= HEAVY_CAP[motion])) return null;
        let s = 12 - (4 * slot.categories.indexOf(r.category)) / slot.categories.length;
        if (r.project_types.includes(type)) {
          s += 20 + 40 / Math.max(3, r.project_types.length); // a pattern tagged for few project types is a surer match
          why.push(`tagged for ${type} projects`);
        } else if ((bp.related || []).some(t => r.project_types.includes(t))) {
          s += 12;
          why.push('tagged for a related project type');
        }
        const im = ind.filter(i => r.industries.includes(i));
        if (im.length) {
          s += 18;
          why.push(`same industry (${im.join(', ')})`);
        } else if (r.industries.includes('general')) s += 4;
        const sm = want.filter(x => r.styles.includes(x));
        if (sm.length) {
          s += Math.min(28, 14 * sm.length);
          why.push(`matches style: ${sm.join(', ')}`);
        }
        const bad = r.styles.filter(x => avoid.has(x));
        s -= 15 * bad.length;
        if (lead) {
          const c = r.styles.filter(x => lead.styles.includes(x));
          s += 5 * Math.min(3, c.length);
          if (c.length && !sm.length) why.push(`keeps the lead's ${c.slice(0, 2).join(' and ')} style`);
        }
        if (r.category === 'navigation' && !asksPart && NAV_PART.test(r.id)) s -= 40;
        if (
          r.category === 'navigation' &&
          /mega|catalogue/.test(r.id) &&
          !/mega|catalog|products|departments/i.test(`${asked} ${brief.description || ''}`)
        )
          s -= 25;
        if (lvl > budget) s -= 16;
        else if (budget === 3) {
          s += 5 * lvl;
          if (lvl === 3) why.push('suits an immersive brief');
        }
        const have = r.tech.filter(t => stack.has(t)),
          extra = r.tech.filter(t => HEAVY_LIBS.has(t) && !stack.has(t));
        s += Math.min(12, 5 * have.length) - 3 * extra.length;
        if (have.length) why.push(`uses your stack: ${have.join(', ')}`);
        const rel = Math.min(20, textScore(kb, d, q) * 1.1);
        s += rel;
        if (rel > 10) why.push('close match to the brief');
        s += 2 * Math.min(4, siteCount(r)) + (r.confidence === 'measured' ? 3 : 0);
        if (siteCount(r) > 1) why.push(`seen on ${siteCount(r)} websites`);
        const n = Math.max(0, ...r.sources.map(x => siteUse[x.site] || 0));
        if (n >= 2) s -= 8 * (n - 1);
        if (brief.performance === 'strict') s -= 5 * Math.max(0, r.complexity - 2);
        const own = new Set(words(`${r.id} ${r.name} ${r.purpose} ${r.use_cases.join(' ')}`).map(stem)),
          met = need.filter(w => own.has(w)).length,
          niche = NICHE.test(r.id) && !NICHE.test(asked.toLowerCase().replace(/ /g, '-'));
        if (need.length) s += (18 * met) / need.length;
        if (met) why.push('its stated purpose matches this section');
        if (niche) s -= 30;
        const offStyle = r.category === 'design-language' && want.length > 0 && !sm.length;
        if (offStyle) s -= 30;
        const typed = r.project_types.includes(type),
          near = (bp.related || []).some(t => r.project_types.includes(t)),
          backed = im.length > 0 || rel > 10,
          onTopic = !niche && !offStyle && (!need.length || met > 0),
          fit =
            typed && onTopic && (backed || sm.length || !want.length)
              ? 'strong'
              : typed || (near && backed)
                ? 'fair'
                : 'weak';
        return { r, s: Math.round(s * 10) / 10, why, lvl, extra, fit };
      })
      .filter(Boolean)
      .sort((a, b) => b.s - a.s || a.r.id.localeCompare(b.r.id));
    const pick = ranked[0];
    if (!pick) {
      plan.push({
        slot: slot.slot,
        categories: slot.categories,
        pick: null,
        note: 'No researched component fits these constraints. Build it from the project design system.',
      });
      continue;
    }
    used.add(pick.r.id);
    if (pick.lvl >= 2) heavy++;
    lead ??= pick.r;
    for (const x of pick.r.sources) siteUse[x.site] = (siteUse[x.site] || 0) + 1;
    const brief1 = x => ({
      id: x.r.id,
      name: x.r.name,
      category: x.r.category,
      score: x.s,
      fit: x.fit,
      recipe: x.r.recipe ? `recipes/${x.r.recipe}` : null,
      styles: x.r.styles,
      complexity: x.r.complexity,
      motion_level: x.lvl,
      new_libraries: x.extra,
      source: x.r.sources[0].url || x.r.sources[0].site,
    });
    plan.push({
      slot: slot.slot,
      pick: { ...brief1(pick), why: pick.why },
      alternatives: ranked.slice(1, 3).map(brief1),
    });
  }
  return {
    type,
    motion,
    heavy_motion_used: heavy,
    heavy_motion_limit: HEAVY_CAP[motion],
    styles: want.length ? want : (lead?.styles ?? []),
    notes: bp.notes ?? [],
    plan,
  };
}

// ---------- output ----------
export function toMarkdown(r) {
  const row = (k, v) =>
    v && (Array.isArray(v) ? v.length : true) ? `**${k}:** ${Array.isArray(v) ? v.join(', ') : v}\n` : '';
  return `# ${r.name}\n\n\`${r.id}\` · ${r.category} · complexity ${r.complexity}/5 · confidence: ${r.confidence}\n\n${row('Purpose', r.purpose)}${row('Use for', r.use_cases)}${row('Avoid when', r.avoid_when)}${row('Styles', r.styles)}${row('Industries', r.industries)}${row('Project types', r.project_types)}\n## Design\n${row('Anatomy', r.anatomy)}${row('Layout', r.layout)}${row('Type and colour', r.typography_color)}${row('Spacing', r.spacing)}\n## Behaviour\n${row('Motion', r.motion)}${row('Hover and interaction', r.hover)}${row('Responsive', r.responsive)}\n## Build\n${row('Approach', r.implementation)}${row('Libraries', r.libraries.length ? r.libraries.map(l => `${l.name} (${l.why})`) : 'none needed')}${row('Customize', r.customize)}${row('Accessibility and performance', r.a11y_perf)}${r.recipe ? row('Working example', `recipes/${r.recipe}`) : ''}\n## Prompt\n${r.prompt}\n\n## Quality checks\n${r.checks.map(c => `- [ ] ${c}`).join('\n')}\n\n## Sources\n${r.sources.map(s => `- ${s.site}: ${s.url || 'app screenshot, no public URL'} (${s.access})`).join('\n')}\n`;
}
const line = (r, kb) =>
  `${r.id}\n   ${r.name} | ${r.category} | ${r.styles.slice(0, 3).join(', ')} | motion ${motionLevel(r, kb.tax)} | complexity ${r.complexity} | ${r.sources[0].site}${siteCount(r) > 1 ? ` +${siteCount(r) - 1}` : ''}${r.recipe ? ' | has working example' : ''}`;

const HELP = `Frontend Intelligence

  analyze [dir]                 detect stack, tokens, routes and conventions; prints a starter brief
  recommend --type T [options]  pick a coherent component set for a project
      --brief file.json         read the brief from a file (fields match the options below)
      --desc "text"  --industry a,b  --styles a,b  --avoid a,b  --stack a,b
      --sections "hero,pricing"  --motion none|subtle|rich|immersive  --performance strict
  search "words" [filters]      find components
      --category --style --tech --animation --interaction --industry --type --dimension 2d|app|3d|motion|system
      --site host  --max-complexity N  --limit N
  show <id> [--prompt]          full component record, or only its build prompt and checks
  facets | stats | sites        vocabulary, totals, and research coverage per website
  validate [--evidence dir]     check every record against the schema
  Add --json to any command for machine-readable output.`;

export function run(argv) {
  const pos = [],
    f = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const [k, v] = a.slice(2).split(/=(.*)/s);
      f[k] =
        v ??
        (argv[i + 1] !== undefined && !argv[i + 1].startsWith('--') && !['json', 'prompt', 'help'].includes(k)
          ? argv[++i]
          : true);
    } else pos.push(a);
  }
  const [cmd, ...rest] = pos,
    out = (o, t) => console.log(f.json ? JSON.stringify(o, null, 2) : t);
  if (!cmd || cmd === 'help' || f.help) {
    console.log(HELP);
    return 0;
  }
  if (cmd === 'analyze') {
    const a = analyzeProject(path.resolve(rest[0] || '.'));
    out(a, a.text);
    return 0;
  }
  const kb = loadKb();
  f.style ??= f.styles;
  if (cmd === 'search') {
    const VOCAB = {
      category: Object.keys(kb.tax.categories),
      style: kb.tax.styles,
      interaction: kb.tax.interactions,
      animation: kb.tax.animations,
      tech: kb.tax.tech,
      industry: kb.tax.industries,
      type: kb.tax.project_types,
    };
    for (const [k, allowed] of Object.entries(VOCAB))
      for (const v of f[k] ? list(f[k]) : [])
        if (!allowed.includes(v))
          console.error(`Note: ${k} "${v}" is not in the vocabulary. Closest: ${closest(v, allowed).join(', ')}`);
    const hits = search(kb, rest.join(' '), f, Math.max(1, Math.trunc(+f.limit) || 12));
    out(
      hits.map(h => ({ score: +h.score.toFixed(2), ...h.record })),
      hits.length
        ? hits.map(h => line(h.record, kb)).join('\n')
        : 'No match. Try fewer filters, or run "facets" to see the vocabulary.',
    );
    return hits.length ? 0 : 1;
  }
  if (cmd === 'show') {
    const r = kb.records.find(x => x.id === rest[0]);
    if (!r) {
      console.error(
        `No component "${rest[0]}". Closest: ${
          search(kb, String(rest[0]).replace(/-/g, ' '), {}, 3)
            .map(h => h.record.id)
            .join(', ') || 'none'
        }`,
      );
      return 1;
    }
    out(r, f.prompt ? `${r.prompt}\n\nQuality checks:\n${r.checks.map(c => `- ${c}`).join('\n')}` : toMarkdown(r));
    return 0;
  }
  if (cmd === 'recommend') {
    if (f.brief === true) throw new Error('--brief needs a file path');
    const fromFile = f.brief ? readJson(path.resolve(f.brief)) : {};
    if (!fromFile || typeof fromFile !== 'object' || Array.isArray(fromFile))
      throw new Error('--brief must contain a JSON object');
    const flags = {
      type: f.type,
      description: f.desc ?? f.description,
      industry: f.industry ?? f.industries,
      styles: f.styles ?? f.style,
      avoid: f.avoid,
      stack: f.stack,
      sections: f.sections,
      motion: f.motion,
      performance: f.performance,
    };
    // Options on the command line win over the file.
    const b = { ...fromFile, ...Object.fromEntries(Object.entries(flags).filter(([, v]) => v !== undefined)) };
    const known = [
      'type',
      'desc',
      'description',
      'industry',
      'industries',
      'styles',
      'style',
      'avoid',
      'stack',
      'sections',
      'motion',
      'performance',
      'brief',
      'json',
    ];
    const { brief, warnings } = normalizeBrief(b, kb.tax);
    for (const k of Object.keys(f))
      if (!known.includes(k) && f[k] !== undefined) warnings.push(`option --${k} is unknown and was ignored`);
    for (const w of warnings) console.error(`Note: ${w}`);
    const p = recommend(kb, brief);
    out(
      p,
      `Project type: ${p.type} | motion budget: ${p.motion} (${p.heavy_motion_used}/${p.heavy_motion_limit} heavy effects used) | styles: ${p.styles.join(', ') || 'none given'}\n\n${p.plan.map(s => (s.pick ? `${s.slot}\n   PICK ${s.pick.id}  [${s.pick.score}, ${s.pick.fit} fit]\n        ${s.pick.name}\n        why: ${s.pick.why.join('; ') || 'best structural fit available'}${s.pick.new_libraries.length ? `\n        adds: ${s.pick.new_libraries.join(', ')}` : ''}${s.pick.recipe ? `\n        example: ${s.pick.recipe}` : ''}${s.alternatives.length ? `\n   also ${s.alternatives.map(a => `${a.id} [${a.score}]`).join(', ')}` : ''}` : `${s.slot}\n   none: ${s.note}`)).join('\n\n')}${p.notes.length ? `\n\nNotes\n${p.notes.map(n => `- ${n}`).join('\n')}` : ''}\n\nNext: run "show <id>" for each pick you accept.`,
    );
    return 0;
  }
  const tally = fn => {
    const m = {};
    for (const r of kb.records) for (const k of [].concat(fn(r))) m[k] = (m[k] || 0) + 1;
    return Object.fromEntries(Object.entries(m).sort((a, b) => b[1] - a[1]));
  };
  if (cmd === 'facets') {
    const o = {
      category: tally(r => r.category),
      style: tally(r => r.styles),
      animation: tally(r => r.animations),
      interaction: tally(r => r.interactions),
      tech: tally(r => r.tech),
      industry: tally(r => r.industries),
      type: tally(r => r.project_types),
    };
    out(
      o,
      Object.entries(o)
        .map(
          ([k, m]) =>
            `${k}: ${Object.entries(m)
              .map(([a, n]) => `${a}(${n})`)
              .join(' ')}`,
        )
        .join('\n\n'),
    );
    return 0;
  }
  if (cmd === 'stats') {
    const o = {
      components: kb.records.length,
      by_dimension: tally(r => kb.tax.categories[r.category].dimension),
      by_confidence: tally(r => r.confidence),
      source_sites: new Set(kb.records.flatMap(r => r.sources.map(s => s.site))).size,
      working_examples: new Set(kb.records.map(r => r.recipe).filter(Boolean)).size,
      categories_covered: `${Object.keys(tally(r => r.category)).length} of ${Object.keys(kb.tax.categories).length}`,
    };
    out(
      o,
      Object.entries(o)
        .map(
          ([k, v]) =>
            `${k}: ${
              typeof v === 'object'
                ? Object.entries(v)
                    .map(x => x.join(' '))
                    .join(', ')
                : v
            }`,
        )
        .join('\n'),
    );
    return 0;
  }
  if (cmd === 'sites') {
    const m = tally(r => [...new Set(r.sources.map(s => s.site))]);
    if (kb.sites.length) {
      out(
        kb.sites,
        kb.sites
          .map(
            s =>
              `${String(s.components).padStart(4)}  ${s.site}  ${s.status}, ${s.pages_rendered} pages rendered, ${s.pages_read} read${s.note ? `. ${s.note}` : ''}`,
          )
          .join('\n'),
      );
      return 0;
    }
    out(
      m,
      Object.entries(m)
        .map(([k, n]) => `${String(n).padStart(4)}  ${k}`)
        .join('\n'),
    );
    return 0;
  }
  if (cmd === 'validate') {
    const ev = f.evidence ? evidenceIndex(path.resolve(f.evidence)) : null,
      seen = new Set();
    let bad = 0;
    for (const r of kb.records) {
      const e = validateRecord(r, kb.tax, ev);
      if (seen.has(r.id)) e.push('duplicate id');
      seen.add(r.id);
      if (e.length) {
        bad++;
        console.log(`${r.id}\n   ${e.join('\n   ')}`);
      }
    }
    console.log(`${kb.records.length} records checked, ${bad} with problems`);
    return bad ? 1 : 0;
  }
  console.error(`Unknown command "${cmd}".\n\n${HELP}`);
  return 1;
}
if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  try {
    process.exitCode = run(process.argv.slice(2));
  } catch (e) {
    console.error(`Error: ${e.message}`);
    process.exitCode = 1;
  }
}
