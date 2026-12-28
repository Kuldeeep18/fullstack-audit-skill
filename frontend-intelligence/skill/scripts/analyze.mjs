// Read-only project scan: stack, styling, tokens, routes, components and a starter brief for `recommend`.
import fs from 'node:fs';
import path from 'node:path';

const SKIP = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'out',
  'coverage',
  'vendor',
  '.venv',
  'venv',
  '__pycache__',
  '.turbo',
  '.cache',
  '.agents',
  '.claude',
  'target',
]);
const LIBS = {
  nextjs: 'next',
  react: 'react',
  vue: 'vue',
  svelte: 'svelte',
  angular: '@angular/core',
  astro: 'astro',
  tailwind: 'tailwindcss',
  gsap: 'gsap',
  'framer-motion': ['framer-motion', 'motion'],
  lenis: ['lenis', '@studio-freight/lenis'],
  threejs: ['three', '@react-three/fiber'],
  spline: '@splinetool/react-spline',
  lottie: ['lottie-react', 'lottie-web', '@lottiefiles/dotlottie-react'],
  swiper: 'swiper',
  embla: ['embla-carousel-react', 'embla-carousel'],
  radix: ['radix-ui', '@radix-ui/react-dialog', '@radix-ui/react-slot'],
  'headless-ui': '@headlessui/react',
  recharts: 'recharts',
  chartjs: ['chart.js', 'react-chartjs-2'],
  apexcharts: ['apexcharts', 'react-apexcharts'],
  echarts: ['echarts', 'echarts-for-react'],
  d3: 'd3',
  leaflet: ['leaflet', 'react-leaflet'],
  mapbox: ['mapbox-gl', 'maplibre-gl'],
  bootstrap: ['bootstrap', 'react-bootstrap'],
  jquery: 'jquery',
  sonner: 'sonner',
  cmdk: 'cmdk',
  'dnd-kit': '@dnd-kit/core',
};
const KITS = {
  'Material UI': '@mui/material',
  'Chakra UI': '@chakra-ui/react',
  'Ant Design': 'antd',
  Mantine: '@mantine/core',
  daisyUI: 'daisyui',
  'styled-components': 'styled-components',
  Emotion: '@emotion/react',
  Sass: 'sass',
  'TanStack Table': '@tanstack/react-table',
  'AG Grid': 'ag-grid-react',
  'React Hook Form': 'react-hook-form',
  Zod: 'zod',
  'Lucide icons': 'lucide-react',
  'next-themes': 'next-themes',
};
const TYPE_HINTS = [
  ['crm', /\b(leads?|deals?|pipeline|contacts?|customers?|crm)\b/g],
  ['erp', /\b(inventory|purchase|invoices?|warehouse|stock|procurement|production|vendors?|erp)\b/g],
  ['ecommerce', /\b(cart|checkout|products?|collections?|wishlist|shop)\b/g],
  ['booking-service', /\b(bookings?|reservations?|rooms?|appointments?|availability)\b/g],
  ['real-estate', /\b(properties|property|listings?|plots?)\b/g],
  ['saas-landing', /\b(pricing|features|integrations|changelog)\b/g],
  ['docs', /\b(docs|guides?|api-reference)\b/g],
  ['creative-portfolio', /\b(work|projects?|case-stud(?:y|ies)|playground|portfolio)\b/g],
  ['dashboard', /\b(dashboard|analytics|reports?|admin)\b/g],
];

export function analyzeProject(root) {
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) throw new Error(`Not a folder: ${root}`);
  const files = [],
    walk = (d, depth) => {
      if (depth > 9 || files.length > 8000) return;
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        if (e.isSymbolicLink()) continue;
        const p = path.join(d, e.name);
        if (e.isDirectory()) {
          if (!SKIP.has(e.name) && !e.name.startsWith('.')) walk(p, depth + 1);
        } else files.push(path.relative(root, p).replace(/\\/g, '/'));
      }
    };
  walk(root, 0);
  const read = f => {
      try {
        return fs.readFileSync(path.join(root, f), 'utf8');
      } catch {
        return '';
      }
    },
    has = re => files.find(f => re.test(f)),
    deps = {};
  for (const f of files.filter(f => /(^|\/)package\.json$/.test(f)).slice(0, 12)) {
    try {
      const p = JSON.parse(read(f));
      Object.assign(deps, p.dependencies, p.devDependencies);
    } catch {
      /* unreadable manifest: skip it */
    }
  }
  const dep = v => [].concat(v).find(x => deps[x]),
    stack = Object.entries(LIBS)
      .filter(([, v]) => dep(v))
      .map(([k]) => k),
    kits = Object.entries(KITS)
      .filter(([, v]) => dep(v))
      .map(([k]) => k);
  if (has(/(^|\/)components\.json$/) && /"\$schema"|"tailwind"|"aliases"/.test(read(has(/(^|\/)components\.json$/))))
    kits.unshift('shadcn/ui');
  const css = files
    .filter(f => /\.(css|scss)$/.test(f))
    .slice(0, 40)
    .map(read)
    .join('\n');
  if (/@import\s+["']tailwindcss|@tailwind\s+base/.test(css) && !stack.includes('tailwind')) stack.push('tailwind');
  const framework = stack.includes('nextjs')
    ? `Next.js (${has(/(^|\/)app\/.*page\.[jt]sx?$/) ? 'App Router' : 'Pages Router'})`
    : deps.nuxt
      ? 'Nuxt'
      : stack.includes('astro')
        ? 'Astro'
        : deps['@remix-run/react'] || (deps['react-router'] && deps['@react-router/dev'])
          ? 'React Router framework'
          : stack.includes('angular')
            ? 'Angular'
            : stack.includes('svelte')
              ? 'Svelte'
              : stack.includes('vue')
                ? 'Vue'
                : stack.includes('react')
                  ? `React${deps.vite ? ' + Vite' : ''}`
                  : has(/(^|\/)artisan$/)
                    ? 'Laravel'
                    : has(/(^|\/)manage\.py$/)
                      ? 'Django'
                      : has(/wp-content|(^|\/)functions\.php$/)
                        ? 'WordPress'
                        : has(/\.html$/)
                          ? 'Static HTML'
                          : 'none detected';
  const routes = [
    ...new Set([
      ...files
        .filter(f => /(^|\/)app\/(.*\/)?page\.(jsx?|tsx?|mdx)$/.test(f))
        .map(
          f =>
            '/' +
            f
              .replace(/^.*?(?:^|\/)app\//, '')
              .replace(/\/?page\.\w+$/, '')
              .replace(/\([^)]*\)\/?/g, ''),
        ),
      ...files
        .filter(f => /(^|\/)pages\/.*\.(jsx?|tsx?|astro|vue)$/.test(f) && !/\/(_|api\/)/.test(f))
        .map(f => '/' + f.replace(/^.*?(?:^|\/)pages\//, '').replace(/(\/?index)?\.\w+$/, '')),
      ...(stack.includes('nextjs') ? [] : files.filter(f => /\.html$/.test(f)).map(f => '/' + f)),
    ]),
  ]
    .map(r => r.replace(/\/$/, '') || '/')
    .sort()
    .slice(0, 60);
  const tokens = {};
  for (const m of css.matchAll(/(--[\w-]+)\s*:\s*([^;{}]{1,70});/g))
    if (!/^--tw-/.test(m[1]) && Object.keys(tokens).length < 60) tokens[m[1]] ??= m[2].trim();
  const src = files.filter(f => /\.(jsx?|tsx?|vue|svelte|astro)$/.test(f)),
    sample = src.slice(0, 400).map(read).join('\n'),
    fonts = [
      ...new Set([
        ...[...sample.matchAll(/import\s*\{([^}]+)\}\s*from\s*["']next\/font\/google["']/g)].flatMap(m =>
          m[1].split(',').map(s => s.trim().replace(/_/g, ' ')),
        ),
        ...(/next\/font\/local/.test(sample) ? ['local font files (next/font/local)'] : []),
        ...[...css.matchAll(/font-family:\s*["']?([A-Z][\w ]+)/g)].map(m => m[1].trim()),
      ]),
    ].slice(0, 8);
  const components = files.filter(f => /(^|\/)components\/.+\.(jsx?|tsx?|vue|svelte|astro)$/.test(f)),
    readme = read(files.find(f => /^readme\.md$/i.test(f)) || '').slice(0, 4000);
  const isAdmin = r => /(^|\/)(admin|dashboard|app)(\/|$)/.test(r),
    publicRoutes = routes.filter(r => !isAdmin(r)),
    adminLed = routes.length > 2 && publicRoutes.length <= routes.length * 0.3,
    basis = adminLed ? routes : publicRoutes;
  const corpus = (basis.join(' ') + ' ' + components.filter(f => adminLed || !isAdmin(f)).join(' '))
      .replace(/[/_.[\]-]/g, ' ')
      .toLowerCase(),
    scores = TYPE_HINTS.map(([t, re]) => [
      t,
      (corpus.match(re) || []).length + 0.5 * (readme.toLowerCase().match(re) || []).length,
    ]).sort((a, b) => b[1] - a[1]),
    guess =
      scores[0][1] >= 3
        ? scores[0][0]
        : !adminLed && publicRoutes.some(r => /about|contact|services/.test(r))
          ? 'marketing-site'
          : scores[0][1] >= 2
            ? scores[0][0]
            : null;
  const conventions = {
    typescript: files.some(f => /(^|\/)tsconfig\.json$/.test(f)),
    css_modules: files.some(f => /\.module\.(css|scss)$/.test(f)),
    dark_mode: /\.dark\b|prefers-color-scheme|data-theme/.test(css) || kits.includes('next-themes'),
    reduced_motion: /prefers-reduced-motion/.test(css + sample),
    component_folders: [...new Set(components.map(f => f.replace(/\/[^/]+$/, '')))].slice(0, 12),
    component_count: components.length,
    agent_rules: files.filter(f => /^(CLAUDE|AGENTS|GEMINI|DESIGN|PRODUCT)\.md$|^\.cursor\/rules\//.test(f)),
  };
  const brief = {
    type: guess || 'FILL IN',
    description: 'FILL IN: what the product does, for whom, and the main action',
    industry: 'FILL IN',
    audience: 'FILL IN',
    styles: [],
    avoid: [],
    stack,
    motion: 'subtle',
    performance: 'normal',
    sections: [],
  };
  const text = `Framework: ${framework}\nStack: ${stack.join(', ') || 'none detected'}\nUI kits and helpers: ${kits.join(', ') || 'none'}\nConventions: ${conventions.typescript ? 'TypeScript' : 'JavaScript'}${conventions.css_modules ? ', CSS modules' : ''}${conventions.dark_mode ? ', dark mode' : ''}${conventions.reduced_motion ? ', reduced motion handled' : ''}\nComponents: ${components.length} in ${conventions.component_folders.join(', ') || 'no components folder'}\nRoutes (${routes.length}): ${routes.slice(0, 25).join(' ') || 'none found'}\nFonts: ${fonts.join(', ') || 'none found'}\nTokens: ${
    Object.entries(tokens)
      .slice(0, 18)
      .map(x => x.join(': '))
      .join('; ') || 'none found'
  }\nProject rules to read first: ${conventions.agent_rules.join(', ') || 'none'}\nLikely type: ${guess || 'unclear, ask or infer from the request'}\n\nStarter brief (save as brief.json, complete it, then run: recommend --brief brief.json)\n${JSON.stringify(brief, null, 2)}`;
  return {
    root,
    framework,
    stack,
    kits,
    conventions,
    routes,
    components: components.slice(0, 80),
    fonts,
    tokens,
    likely_type: guess,
    brief,
    files_scanned: files.length,
    text,
  };
}
