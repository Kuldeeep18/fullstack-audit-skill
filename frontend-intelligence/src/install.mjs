// Installs the skill folder for one or more agents. Only ever touches files it wrote itself.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const NAME = 'frontend-intelligence';
const SOURCE = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'skill');
const MANIFEST = '.fi-manifest.json';
const VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

// Folders follow github.com/vercel-labs/skills docs/agents.md (checked 2026-12-27).
const home = (...p) => path.join(os.homedir(), ...p);
export const TARGETS = {
  'claude-code': {
    label: 'Claude Code',
    project: ['.claude', 'skills'],
    global: () =>
      process.env.CLAUDE_CONFIG_DIR ? path.join(process.env.CLAUDE_CONFIG_DIR, 'skills') : home('.claude', 'skills'),
  },
  agents: {
    label: 'Cursor, OpenCode, Codex, Gemini CLI, Copilot, Windsurf and others that read .agents/skills',
    project: ['.agents', 'skills'],
    global: () => home('.agents', 'skills'),
  },
  antigravity: {
    label: 'Antigravity',
    project: ['.agents', 'skills'],
    global: () => home('.gemini', 'config', 'skills'),
  },
  kiro: { label: 'Kiro', project: ['.kiro', 'skills'], global: () => home('.kiro', 'skills') },
};
const ALIAS = {
  claude: 'claude-code',
  universal: 'agents',
  cursor: 'agents',
  opencode: 'agents',
  codex: 'agents',
  'gemini-cli': 'agents',
  gemini: 'agents',
  copilot: 'agents',
  'github-copilot': 'agents',
  windsurf: 'agents',
  cline: 'agents',
  roo: 'agents',
  amp: 'agents',
  zed: 'agents',
  'kiro-cli': 'kiro',
};

export function resolveTargets({ agent, global: isGlobal, dir } = {}) {
  const names = !agent
    ? ['claude-code', 'agents', ...(isGlobal ? ['antigravity'] : [])]
    : agent === 'all'
      ? Object.keys(TARGETS)
      : String(agent)
          .split(',')
          .map(s => s.trim())
          .filter(Boolean);
  if (!names.length) throw new Error('--agent needs a value');
  const seen = new Map();
  for (const n of names) {
    const key = Object.hasOwn(TARGETS, n) ? n : Object.hasOwn(ALIAS, n) ? ALIAS[n] : null;
    if (!key)
      throw new Error(
        `Unknown agent "${n}". Use one of: ${[...Object.keys(TARGETS), ...Object.keys(ALIAS)].join(', ')}, all`,
      );
    const base = isGlobal ? TARGETS[key].global() : path.join(path.resolve(dir || '.'), ...TARGETS[key].project),
      dest = path.join(base, NAME);
    if (seen.has(dest)) seen.get(dest).labels.push(TARGETS[key].label);
    else seen.set(dest, { dest, labels: [TARGETS[key].label] });
  }
  return [...seen.values()];
}

const walk = (d, base = d) =>
  fs
    .readdirSync(d, { withFileTypes: true })
    .flatMap(e =>
      e.isDirectory()
        ? walk(path.join(d, e.name), base)
        : [path.relative(base, path.join(d, e.name)).replace(/\\/g, '/')],
    );
const hash = f => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
const manifestOf = dest => {
  try {
    return JSON.parse(fs.readFileSync(path.join(dest, MANIFEST), 'utf8'));
  } catch {
    return null;
  }
};
const inside = (dest, rel) => {
  const p = path.resolve(dest, rel);
  return p.startsWith(path.resolve(dest) + path.sep) ? p : null;
};

export function installTo(dest, { force = false, dryRun = false, source = SOURCE } = {}) {
  const old = manifestOf(dest),
    exists = fs.existsSync(dest) && fs.readdirSync(dest).length > 0;
  if (exists && !old && !force)
    return {
      dest,
      status: 'refused',
      reason: `folder exists and was not created by this installer. --force writes into it and saves a .bak copy of: ${
        walk(source)
          .filter(
            rel => fs.existsSync(path.join(dest, rel)) && hash(path.join(dest, rel)) !== hash(path.join(source, rel)),
          )
          .slice(0, 8)
          .join(', ') || 'nothing (no file would be replaced)'
      }`,
    };
  const files = walk(source),
    res = {
      dest,
      status: old ? 'updated' : 'installed',
      from: old?.version,
      version: VERSION,
      written: 0,
      removed: 0,
      kept: [],
      backups: [],
    },
    next = {};
  const backup = (p, rel) => {
    let n = `${p}.bak`;
    for (let i = 2; fs.existsSync(n); i++) n = `${p}.bak${i}`;
    if (!dryRun) fs.copyFileSync(p, n);
    res.backups.push(rel);
  };
  for (const rel of files) {
    const to = path.join(dest, rel),
      h = hash(path.join(source, rel));
    next[rel] = h;
    if (fs.existsSync(to)) {
      const cur = hash(to);
      if (cur === h) continue;
      if (old && old.files[rel] !== cur && !force) {
        res.kept.push(rel);
        next[rel] = old.files[rel] ?? h;
        continue;
      }
      if (old?.files[rel] !== cur) backup(to, rel);
    }
    if (!dryRun) {
      fs.mkdirSync(path.dirname(to), { recursive: true });
      fs.copyFileSync(path.join(source, rel), to);
    }
    res.written++;
  }
  for (const [rel, h] of Object.entries(old?.files ?? {})) {
    if (next[rel]) continue;
    const p = inside(dest, rel);
    if (!p || !fs.existsSync(p)) continue;
    if (hash(p) !== h && !force) {
      res.kept.push(rel);
      continue;
    }
    if (hash(p) !== h) backup(p, rel);
    if (!dryRun) fs.unlinkSync(p);
    res.removed++;
  }
  if (!dryRun)
    fs.writeFileSync(path.join(dest, MANIFEST), JSON.stringify({ name: NAME, version: VERSION, files: next }, null, 1));
  if (dryRun) res.status = `would be ${res.status}`;
  return res;
}

export function uninstallFrom(dest, { dryRun = false } = {}) {
  const m = manifestOf(dest);
  if (!m)
    return {
      dest,
      status: fs.existsSync(dest) ? 'refused' : 'absent',
      reason: 'no install manifest here, so nothing was removed',
    };
  const res = { dest, status: dryRun ? 'would be removed' : 'removed', removed: 0, kept: [] };
  for (const [rel, h] of Object.entries(m.files)) {
    const p = inside(dest, rel);
    if (!p || !fs.existsSync(p)) continue;
    if (hash(p) !== h) {
      res.kept.push(rel);
      continue;
    }
    if (!dryRun) fs.unlinkSync(p);
    res.removed++;
  }
  if (!dryRun) {
    fs.unlinkSync(path.join(dest, MANIFEST));
    const prune = d => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) if (e.isDirectory()) prune(path.join(d, e.name));
      if (!fs.readdirSync(d).length) fs.rmdirSync(d);
    };
    prune(dest);
    if (fs.existsSync(dest)) res.kept = walk(dest);
  }
  return res;
}
