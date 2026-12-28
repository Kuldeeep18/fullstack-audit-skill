import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { analyzeProject } from '../skill/scripts/analyze.mjs';
import { inferType, motionLevel, recommend, search, stem } from '../skill/scripts/fi.mjs';
import { validateRecord } from '../skill/scripts/schema.mjs';
import { ROOT, put, record, tmp } from './helpers.mjs';

const read = f => JSON.parse(fs.readFileSync(path.join(ROOT, 'skill', 'kb', f), 'utf8')),
  tax = read('taxonomy.json'),
  blueprints = read('blueprints.json');
const kb = records => ({ records, tax, blueprints, sites: [] });

test('a complete record is valid and each kind of mistake is caught', () => {
  assert.deepEqual(validateRecord(record('plain-hero', 'hero'), tax), []);
  const bad = (o, re) => assert.match(validateRecord(record('plain-hero', 'hero', o), tax).join('\n'), re);
  bad({ category: 'nope' }, /unknown category/);
  bad({ styles: ['shiny'] }, /not in the taxonomy/);
  bad({ prompt: 'Make a modern dashboard' }, /shorter than|generic/);
  bad({ complexity: 9 }, /complexity/);
  bad({ sources: [] }, /at least one/);
  bad({ sources: [{ site: 'x', url: 'http://x.com', access: 'public' }] }, /https/);
  bad({ purpose: 'Write to someone@example.com about this block and its long purpose' }, /email/);
  bad({ purpose: 'Call +91 98765 43210 about this block and its long purpose' }, /phone/);
});
test('stemming joins word forms', () => {
  for (const [a, b] of [
    ['pricing', 'prices'],
    ['animation', 'animate'],
    ['cards', 'card'],
    ['scrolling', 'scroll'],
    ['heroes', 'hero'],
  ])
    assert.equal(stem(a), stem(b), `${a} / ${b}`);
});
test('search ranks by meaning, understands synonyms and honours filters', () => {
  const k = kb([
    record('plan-cards', 'pricing'),
    record('lead-grid', 'data-table', { project_types: ['crm'] }),
    record('site-menu', 'navigation'),
    record('dark-menu', 'navigation', { styles: ['dark'], complexity: 5 }),
  ]);
  assert.equal(search(k, 'pricing plans')[0].record.id, 'plan-cards');
  assert.equal(search(k, 'navbar')[0].record.category, 'navigation');
  assert.equal(search(k, 'table')[0].record.id, 'lead-grid');
  assert.deepEqual(
    search(k, 'navbar', { style: 'dark' }).map(h => h.record.id),
    ['dark-menu'],
  );
  assert.deepEqual(
    search(k, 'navbar', { 'max-complexity': 3 }).map(h => h.record.id),
    ['site-menu'],
  );
  assert.equal(search(k, 'zzzz').length, 0);
});
test('project type is inferred from plain words', () => {
  assert.equal(inferType('A CRM for loan agents', tax), 'crm');
  assert.equal(inferType('immersive artist portfolio', tax), 'creative-portfolio');
  assert.equal(inferType('hello', tax), null);
});
test('motion budget controls what may be recommended', () => {
  const recs = [
    record('quiet-hero', 'hero', { project_types: ['creative-portfolio'] }),
    record('webgl-stage', '3d-scene', {
      project_types: ['creative-portfolio'],
      animations: ['camera-move'],
      tech: ['threejs'],
      complexity: 5,
    }),
  ];
  assert.equal(motionLevel(recs[1], tax), 3);
  const hero = m =>
    recommend(kb(recs), { type: 'creative-portfolio', motion: m }).plan.find(s => s.slot === 'immersive hero').pick.id;
  assert.equal(hero('immersive'), 'webgl-stage');
  assert.equal(hero('subtle'), 'quiet-hero');
  assert.equal(hero('none'), 'quiet-hero');
});
test('recommendation prefers project type, industry, style and existing stack, and never repeats a component', () => {
  const k = kb([
    record('generic-table', 'data-table'),
    record('crm-table', 'data-table', { project_types: ['crm'], industries: ['finance-lending'] }),
    record('dark-rail', 'app-shell', { project_types: ['crm'], styles: ['dark'] }),
    record('light-rail', 'app-shell', { project_types: ['crm'], styles: ['light'] }),
  ]);
  const p = recommend(k, { type: 'crm', industry: 'finance-lending', styles: 'light' }),
    by = s => p.plan.find(x => x.slot === s);
  assert.equal(by('lead and customer table').pick.id, 'crm-table');
  assert.equal(by('app shell').pick.id, 'light-rail');
  assert.equal(by('charts').pick, null);
  assert.match(by('charts').note, /design system/);
  const ids = p.plan.map(s => s.pick?.id).filter(Boolean);
  assert.equal(new Set(ids).size, ids.length);
});
test('heavy effects stop at the cap', () => {
  const cats = [
      'navigation',
      'hero',
      'logo-wall',
      'showcase-demo',
      'feature-section',
      'bento-grid',
      'process-steps',
      'pricing',
      'testimonial',
    ],
    p = recommend(
      kb(cats.map(c => record(`loud-${c}`, c, { animations: ['scroll-scrub'], project_types: ['saas-landing'] }))),
      { type: 'saas-landing', motion: 'rich' },
    );
  assert.equal(p.heavy_motion_used, 3);
  assert.equal(p.plan.filter(s => s.pick).length, 3);
});
test('explicit sections replace the blueprint', () => {
  const p = recommend(kb([record('plan-cards', 'pricing'), record('q-list', 'faq')]), {
    type: 'saas-landing',
    sections: 'pricing,faq',
  });
  assert.deepEqual(
    p.plan.map(s => s.pick?.id),
    ['plan-cards', 'q-list'],
  );
});

test('analyze detects stack, routes, tokens and type, and ignores admin routes on public sites', t => {
  const d = put(tmp(t), {
    'package.json': {
      dependencies: { next: '15', react: '19', 'framer-motion': '11' },
      devDependencies: { tailwindcss: '4' },
    },
    'tsconfig.json': '{}',
    'app/globals.css':
      '@import "tailwindcss"; :root{--brand:#123456;} @media (prefers-reduced-motion: reduce){*{animation:none}}',
    'app/page.tsx': '',
    'app/about/page.tsx': '',
    'app/(site)/contact/page.tsx': '',
    'app/admin/page.tsx': '',
    'app/admin/reports/page.tsx': '',
    'components/ui/button.tsx': '',
    'node_modules/x/index.js': '',
    '.kiro/skills/demo/recipes/index.html': '',
  });
  const a = analyzeProject(d);
  assert.equal(a.framework, 'Next.js (App Router)');
  assert.deepEqual(a.stack.sort(), ['framer-motion', 'nextjs', 'react', 'tailwind']);
  assert.ok(a.routes.includes('/contact') && a.routes.includes('/admin/reports'));
  assert.equal(a.tokens['--brand'], '#123456');
  assert.equal(a.likely_type, 'marketing-site');
  assert.ok(a.conventions.typescript && a.conventions.reduced_motion);
  assert.equal(a.files_scanned, 9);
});
test('analyze recognises a CRM and a plain folder', t => {
  const c = put(tmp(t), {
    'package.json': { dependencies: { react: '19', vite: '6' } },
    'src/pages/Leads.tsx': '',
    'src/pages/Customers.tsx': '',
    'src/pages/Pipeline.tsx': '',
    'src/pages/Deals.tsx': '',
  });
  assert.equal(analyzeProject(c).likely_type, 'crm');
  assert.equal(analyzeProject(c).framework, 'React + Vite');
  assert.equal(analyzeProject(put(tmp(t), { 'notes.txt': 'x' })).framework, 'none detected');
  assert.throws(() => analyzeProject(path.join(c, 'missing')), /Not a folder/);
});
