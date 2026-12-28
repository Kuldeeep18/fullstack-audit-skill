import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { BUDGET, loadKb, motionLevel, normalizeBrief, recommend, search } from '../skill/scripts/fi.mjs';
import { validateRecord } from '../skill/scripts/schema.mjs';
import { ROOT } from './helpers.mjs';

const SKILL = path.join(ROOT, 'skill'),
  kb = loadKb(path.join(SKILL, 'kb')),
  skip = !kb.records.length && 'the knowledge base is empty';
const walk = d =>
  fs
    .readdirSync(d, { withFileTypes: true })
    .flatMap(e => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));

test('every record is valid, unique and stored under its category', { skip }, () => {
  const seen = new Set();
  for (const r of kb.records) {
    assert.deepEqual(validateRecord(r, kb.tax), [], r.id);
    assert.ok(!seen.has(r.id), `duplicate id ${r.id}`);
    seen.add(r.id);
  }
  for (const f of fs.readdirSync(path.join(SKILL, 'kb', 'components')))
    for (const r of JSON.parse(fs.readFileSync(path.join(SKILL, 'kb', 'components', f), 'utf8')))
      assert.equal(`${r.category}.json`, f, r.id);
});

test('no private links, contact details or secrets anywhere in the skill', () => {
  const RULES = [
    /docs\.google\.com|drive\.google\.com|meet\.google\.com|claude\.ai\/(?:public\/)?artifacts?\/|chat\.whatsapp\.com|wa\.me\//i,
    /\b(?:(?:ghp|gho|github_pat|sk|xox[bp])[-_]|AKIA)(?=[-_A-Za-z]*\d)[-_A-Za-z0-9]{16,}/,
    /(?:password|passwd|pwd)\s*[:=]\s*["']?[^\s"'<>{}()|,;]{6,}/i,
    /(?:\+91[\s-]?)\d{5}[\s-]?\d{5}/,
  ];
  for (const f of walk(SKILL)) {
    if (!/\.(json|md|mjs|html)$/.test(f) || /extract-urls|schema\.mjs/.test(f)) continue;
    const text = fs.readFileSync(f, 'utf8');
    for (const re of RULES)
      assert.ok(!re.test(text), `${path.relative(SKILL, f)} matches ${re}: ${text.match(re)?.[0]}`);
  }
});

test('shipped records carry no evidence names and no login addresses', { skip }, () => {
  for (const r of kb.records)
    for (const s of r.sources) {
      assert.ok(!('evidence' in s), r.id);
      if (s.access === 'login-screen') assert.ok(!s.url && s.site === 'private-app', r.id);
    }
});

test('a pick that misses the purpose of the section is never called strong', { skip }, () => {
  const pick = b => recommend(kb, b).plan[0].pick;
  const words = r =>
    JSON.stringify([
      r.id,
      r.name,
      kb.records.find(x => x.id === r.id).purpose,
      kb.records.find(x => x.id === r.id).use_cases,
    ]);
  for (const [section, re] of [
    ['pagination', /paginat|page/i],
    ['tabs', /tab/i],
    ['record drawer', /record|drawer/i],
    ['add lead form', /lead|add/i],
  ]) {
    const p = pick({ type: 'crm', sections: section });
    assert.ok(!p || p.fit !== 'strong' || re.test(words(p)), `${section}: ${p?.id}`);
  }
  assert.ok(!/export/.test(recommend(kb, { type: 'crm' }).plan.find(s => s.slot === 'create and edit form').pick.id));
  assert.ok(
    !/next-/.test(
      recommend(kb, { type: 'creative-portfolio' }).plan.find(s => s.slot === 'creative navigation').pick.id,
    ),
  );
  assert.ok(
    !/job-ad/.test(
      recommend(kb, { type: 'local-business', styles: 'handcrafted,playful', industry: 'hospitality' }).plan.find(
        s => s.slot === 'services',
      ).pick.id,
    ),
  );
});

test('a named section uses its blueprint categories, and small sites get a simple header', { skip }, () => {
  const p = recommend(kb, {
    type: 'saas-landing',
    sections: 'navigation,product-demo',
    description: 'schedules volunteers',
  });
  assert.ok(!/mega|catalogue/.test(p.plan[0].pick.id), p.plan[0].pick.id);
  assert.ok(['showcase-demo', 'app-promo'].includes(p.plan[1].pick.category), p.plan[1].pick.id);
  assert.deepEqual(normalizeBrief({ type: 'crm', audience: 'loan agents' }, kb.tax).warnings, []);
});

test('everyday words are mapped and ignored values are reported', () => {
  const { brief, warnings } = normalizeBrief(
    { type: 'banana', industries: 'bakery', styles: 'warm,zzz', motion: 'loud', desc: 'x' },
    kb.tax,
  );
  assert.deepEqual([brief.industry, brief.styles, brief.description], [['hospitality'], ['organic'], 'x']);
  assert.equal(warnings.length, 3);
});

test('every project type gets a usable plan inside its motion budget', { skip }, () => {
  for (const type of Object.keys(kb.blueprints.types)) {
    const p = recommend(kb, { type }),
      picks = p.plan.filter(s => s.pick);
    assert.ok(
      picks.length >= Math.ceil(p.plan.length * 0.6),
      `${type}: only ${picks.length} of ${p.plan.length} slots filled`,
    );
    assert.ok(p.heavy_motion_used <= p.heavy_motion_limit, type);
    for (const s of picks) assert.ok(s.pick.motion_level - BUDGET[p.motion] < 2, `${type}: ${s.pick.id} is too heavy`);
  }
});

test('project types lead to different kinds of components', { skip }, () => {
  const cats = b =>
      new Set(
        recommend(kb, b)
          .plan.map(s => s.pick?.category)
          .filter(Boolean),
      ),
    crm = cats({ type: 'crm' }),
    saas = cats({ type: 'saas-landing' });
  for (const c of ['app-shell', 'data-table', 'filter-search']) assert.ok(crm.has(c), `CRM plan has no ${c}`);
  for (const c of ['hero', 'pricing', 'testimonial']) assert.ok(saas.has(c), `SaaS plan has no ${c}`);
  assert.ok(!crm.has('testimonial') && !saas.has('data-table'));
  const art = recommend(kb, { type: 'creative-portfolio', motion: 'immersive' }).plan.filter(s => s.pick),
    level = id =>
      motionLevel(
        kb.records.find(r => r.id === id),
        kb.tax,
      );
  assert.ok(
    art.some(s => level(s.pick.id) === 3),
    'an immersive portfolio gets a 3D or scroll-story component',
  );
});

test('common requests find the right category first', { skip }, () => {
  for (const [q, want] of [
    ['pricing plans with toggle', ['pricing']],
    ['faq accordion', ['faq']],
    ['footer with link columns', ['footer']],
    ['loan emi calculator', ['calculator-tool']],
    ['table with filters and bulk actions', ['data-table', 'filter-search']],
    ['sticky navbar mega menu', ['navigation', 'mega-menu']],
    ['login screen', ['auth-screen', 'login', 'auth']],
  ]) {
    const top = search(kb, q, {}, 3).map(h => h.record.category);
    assert.ok(
      top.some(c => want.includes(c)),
      `"${q}" returned ${top.join(', ')}`,
    );
  }
});

test('recipes and records point at each other', { skip }, () => {
  const dir = path.join(SKILL, 'recipes'),
    files = fs.existsSync(dir) ? fs.readdirSync(dir).filter(f => f.endsWith('.html')) : [],
    used = new Set(kb.records.map(r => r.recipe).filter(Boolean));
  for (const f of used) assert.ok(files.includes(f), `missing recipe ${f}`);
  for (const f of files) assert.ok(used.has(f), `recipe ${f} is not linked from any record`);
});
