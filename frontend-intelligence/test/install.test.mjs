import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { installTo, resolveTargets, uninstallFrom } from '../src/install.mjs';
import { ROOT, put, tmp } from './helpers.mjs';
const has = (d, f) => fs.existsSync(path.join(d, f)),
  text = (d, f) => fs.readFileSync(path.join(d, f), 'utf8');

test('default project install covers Claude Code and .agents readers; aliases share one folder', () => {
  const d = resolveTargets({ dir: '/p' }).map(t => t.dest.replace(/\\/g, '/'));
  assert.equal(d.length, 2);
  assert.ok(
    d[0].endsWith('/p/.claude/skills/frontend-intelligence') &&
      d[1].endsWith('/p/.agents/skills/frontend-intelligence'),
  );
  assert.equal(resolveTargets({ agent: 'cursor,opencode,antigravity', dir: '/p' }).length, 1);
  assert.match(
    resolveTargets({ agent: 'antigravity', global: true })[0].dest.replace(/\\/g, '/'),
    /\.gemini\/config\/skills\/frontend-intelligence$/,
  );
  assert.throws(() => resolveTargets({ agent: 'nope' }), /Unknown agent/);
});
test('install, edit, update and uninstall never lose user work', t => {
  const src = put(tmp(t), { 'SKILL.md': 'v1', 'kb/a.json': 'a', 'old.md': 'old' }),
    dest = path.join(tmp(t), 'skills', 'frontend-intelligence');
  assert.equal(installTo(dest, { source: src, dryRun: true }).status, 'would be installed');
  assert.ok(!fs.existsSync(dest));
  assert.equal(installTo(dest, { source: src }).written, 3);
  put(dest, { 'kb/a.json': 'my edit', 'kb/custom/mine.json': '[]' });
  put(src, { 'SKILL.md': 'v2', 'kb/a.json': 'a2' });
  fs.unlinkSync(path.join(src, 'old.md'));
  const u = installTo(dest, { source: src });
  assert.equal(u.status, 'updated');
  assert.deepEqual(u.kept, ['kb/a.json']);
  assert.equal(text(dest, 'SKILL.md'), 'v2');
  assert.equal(text(dest, 'kb/a.json'), 'my edit');
  assert.ok(!has(dest, 'old.md') && has(dest, 'kb/custom/mine.json'));
  const r = uninstallFrom(dest);
  assert.equal(r.status, 'removed');
  assert.ok(!has(dest, 'SKILL.md') && has(dest, 'kb/a.json') && has(dest, 'kb/custom/mine.json'));
});
test('a folder the installer did not create is refused', t => {
  const d = put(tmp(t), { 'SKILL.md': 'someone else' }),
    src = put(tmp(t), { 'SKILL.md': 'x' });
  assert.equal(installTo(d, { source: src }).status, 'refused');
  assert.equal(uninstallFrom(d).status, 'refused');
  assert.equal(text(d, 'SKILL.md'), 'someone else');
});
test('force keeps a backup of every file it replaces', t => {
  const d = put(tmp(t), { 'SKILL.md': 'mine' }),
    src = put(tmp(t), { 'SKILL.md': 'x' });
  assert.match(installTo(d, { source: src }).reason, /SKILL\.md/);
  assert.deepEqual(installTo(d, { source: src, force: true }).backups, ['SKILL.md']);
  assert.equal(text(d, 'SKILL.md.bak'), 'mine');
  put(d, { 'SKILL.md': 'edited' });
  installTo(d, { source: src, force: true });
  uninstallFrom(d);
  assert.equal(text(d, 'SKILL.md.bak'), 'mine');
  assert.equal(text(d, 'SKILL.md.bak2'), 'edited');
});
test('a tampered manifest cannot delete files outside the folder', t => {
  const base = put(tmp(t), { 'outside.txt': 'keep', 'skill/SKILL.md': 'x' });
  put(base, { 'skill/.fi-manifest.json': { files: { '../outside.txt': 'whatever' } } });
  uninstallFrom(path.join(base, 'skill'));
  assert.ok(has(base, 'outside.txt'));
});
test('command line installs a working copy, and reports bad input', t => {
  const cli = path.join(ROOT, 'bin', 'cli.mjs'),
    dir = tmp(t),
    go = (...a) => spawnSync(process.execPath, [cli, ...a], { encoding: 'utf8' });
  const i = go('install', '--agent', 'claude-code', '--dir', dir);
  assert.equal(i.status, 0, i.stderr);
  const s = path.join(dir, '.claude', 'skills', 'frontend-intelligence', 'scripts', 'fi.mjs'),
    r = spawnSync(process.execPath, [s, 'help'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /recommend/);
  assert.equal(go('install', '--bogus').status, 1);
  assert.match(go('install', '--agent').stderr, /needs a value/);
  assert.match(go('install', '--dir', '--dry-run').stderr, /needs a value/);
  assert.match(go('install', '--global', '--dir', dir).stderr, /not both/);
  assert.match(go('install', '--force=false', '--dir', dir).stderr, /takes no value/);
  assert.match(go('install', '--agent', ',').stderr, /needs a value/);
  assert.match(go('install', '--agent', 'constructor', '--dir', dir).stderr, /Unknown agent/);
  assert.equal(go('search', 'constructor').stderr, '');
  put(dir, { 'b.json': '\uFEFF{"type":"CRM","styles":["Dark"]}', 'bad.json': '[]' });
  const rec = go('recommend', '--brief', path.join(dir, 'b.json'), '--motion', 'none');
  assert.match(rec.stdout, /Project type: crm \| motion budget: none.*styles: dark/);
  assert.equal(rec.stderr, '');
  assert.match(go('recommend', '--brief', path.join(dir, 'bad.json')).stderr, /JSON object/);
  assert.match(go('recommend', '--brief').stderr, /needs a file/);
  assert.equal(go('nonsense').status, 1);
  assert.equal(go().status, 0);
});
