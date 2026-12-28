// Component record schema and validator, shared by the CLI, the tests and anyone extending the knowledge base.
import fs from 'node:fs';
import path from 'node:path';

const LISTS = { styles: 1, interactions: 1, animations: 1, tech: 1, industries: 1, project_types: 1 };
const TEXT = {
  name: 12,
  purpose: 50,
  anatomy: 90,
  layout: 60,
  typography_color: 60,
  spacing: 30,
  motion: 7,
  hover: 10,
  responsive: 40,
  implementation: 90,
  customize: 50,
  a11y_perf: 40,
  avoid_when: 25,
  prompt: 420,
};
const PRIVATE = [
  [/[\w.+-]+@[\w-]+\.[a-z]{2,}/i, 'an email address'],
  [/(?:\+91[\s-]?)?\b[6-9]\d{4}[\s-]?\d{5}\b/, 'a phone number'],
];
const VAGUE = /^(?:make|create|build|design) (?:a|an) (?:modern|beautiful|nice|clean|stunning|sleek)\b/i;

export const evidenceIndex = dir => {
  const cache = {};
  return (site, ref) => {
    const [slug, block] = ref.split('#');
    if (site === 'chat-screenshot')
      return fs.existsSync(path.join(dir, '..', 'chat_screens', `${slug}.jpg`))
        ? null
        : `no chat screenshot named ${slug}`;
    if (slug === '_site') return fs.existsSync(path.join(dir, site, '_site.json')) ? null : `no captured site ${site}`;
    const file = path.join(dir, site, `${slug}.json`);
    if (!fs.existsSync(file)) return `no captured page ${site}/${slug}`;
    if (!block || !/^B\d+$/.test(block)) return null;
    cache[file] ??= JSON.parse(fs.readFileSync(file, 'utf8')).blocks?.length ?? 0;
    return +block.slice(1) < cache[file] ? null : `${site}/${slug} has no block ${block}`;
  };
};

export function validateRecord(r, tax, checkEvidence) {
  const e = [];
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)+$/.test(r.id || '')) e.push('id must be kebab-case with at least two words');
  if (!tax.categories[r.category]) e.push(`unknown category "${r.category}"`);
  for (const [k, min] of Object.entries(LISTS)) {
    if (!Array.isArray(r[k]) || r[k].length < min) {
      e.push(`${k} needs at least ${min} value`);
      continue;
    }
    for (const v of r[k]) if (!tax[k].includes(v)) e.push(`${k}: "${v}" is not in the taxonomy`);
  }
  for (const [k, min] of Object.entries(TEXT))
    if (typeof r[k] !== 'string' || r[k].trim().length < min)
      e.push(`${k} is missing or shorter than ${min} characters`);
  if (!Number.isInteger(r.complexity) || r.complexity < 1 || r.complexity > 5)
    e.push('complexity must be an integer from 1 to 5');
  if (!Array.isArray(r.use_cases) || r.use_cases.length < 2) e.push('use_cases needs at least 2 entries');
  if (!Array.isArray(r.checks) || r.checks.length < 3) e.push('checks needs at least 3 entries');
  if (!Array.isArray(r.libraries) || r.libraries.some(l => !l?.name || !l?.why))
    e.push('libraries must be a list of {name, why}; use [] when none are needed');
  if (!tax.confidence.includes(r.confidence)) e.push('confidence must be measured, observed or inferred');
  if (typeof r.prompt === 'string' && VAGUE.test(r.prompt.trim()))
    e.push('prompt opens with a generic instruction; start with what to build and its exact structure');
  if (typeof r.prompt === 'string' && (r.prompt.match(/\d/g) || []).length < 6)
    e.push('prompt needs concrete numbers (sizes, durations, breakpoints)');
  if (!Array.isArray(r.sources) || !r.sources.length) e.push('sources needs at least one entry');
  else
    for (const s of r.sources) {
      if (!s.site || !tax.access.includes(s.access)) {
        e.push('each source needs a site and a valid access value');
        continue;
      }
      if (s.access !== 'chat-screenshot' && (s.url || (s.access !== 'login-screen' && !/^client-site-\d+$/.test(s.site)))) {
        try {
          if (new URL(s.url).protocol !== 'https:') throw 0;
        } catch {
          e.push(`source url is not a valid https address: ${s.url}`);
        }
      }
      if (checkEvidence) {
        if (!s.evidence?.length) e.push(`source ${s.site} has no evidence reference`);
        for (const x of s.evidence || []) {
          const m = checkEvidence(s.access === 'chat-screenshot' ? 'chat-screenshot' : s.site, x);
          if (m) e.push(`evidence: ${m}`);
        }
      }
    }
  const all = JSON.stringify({ ...r, sources: undefined });
  for (const [re, what] of PRIVATE) if (re.test(all)) e.push(`contains ${what}; remove it`);
  return e;
}
