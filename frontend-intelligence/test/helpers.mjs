import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
export const ROOT = path.resolve(
  import.meta.dirname ?? path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Z]:)/i, '$1')),
  '..',
);
export const tmp = t => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'fi-test-'));
  t.after(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
};
export const put = (dir, files) => {
  for (const [f, body] of Object.entries(files)) {
    const p = path.join(dir, f);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, typeof body === 'string' ? body : JSON.stringify(body));
  }
  return dir;
};
const pad = (s, n) => (s + ' ').repeat(Math.ceil(n / (s.length + 1))).trim();
export const record = (id, category, over = {}) => ({
  id,
  name: `${id.replace(/-/g, ' ')} pattern`,
  category,
  styles: ['minimal'],
  interactions: ['hover'],
  animations: ['fade'],
  tech: ['css'],
  industries: ['general'],
  project_types: ['marketing-site'],
  complexity: 2,
  use_cases: ['first use', 'second use'],
  avoid_when: 'Avoid when the content is a single short line.',
  purpose: pad('Explains what the block is for', 60),
  anatomy: pad('Heading then body then action', 100),
  layout: pad('Twelve column grid with gutters', 70),
  typography_color: pad('Sans heading on a neutral surface', 70),
  spacing: pad('Even vertical rhythm', 40),
  motion: 'Short opacity fade only',
  hover: 'Border darkens on hover',
  responsive: pad('Stacks to one column on phones', 50),
  implementation: pad('Semantic markup with utility styles', 100),
  customize: pad('Swap tokens before changing markup', 60),
  a11y_perf: pad('Visible focus and small payload', 50),
  libraries: [],
  prompt: pad('Build a 1200px section with 24px gaps, 16px radius and 200ms fades', 430),
  checks: ['one', 'two', 'three'],
  confidence: 'measured',
  sources: [{ site: 'example.com', url: 'https://example.com/', access: 'public', evidence: ['home#B1'] }],
  ...over,
});
