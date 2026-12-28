#!/usr/bin/env node
import { installTo, resolveTargets, uninstallFrom, NAME } from '../src/install.mjs';
import { run } from '../skill/scripts/fi.mjs';

const argv = process.argv.slice(2),
  cmd = argv[0];
const HELP = `${NAME}: a frontend design and build skill for AI coding agents

  npx ${NAME} install [options]     add the skill to this project (or update it)
  npx ${NAME} uninstall [options]   remove it; files you changed or added are kept
      --agent a,b     claude-code, cursor, opencode, codex, gemini-cli, copilot, windsurf, antigravity, kiro, all
                      default: Claude Code plus every agent that reads .agents/skills
      --global        install for your user account instead of this project
      --dir path      project folder (default: current folder)
      --dry-run       show what would change
      --force         overwrite files you edited, or write into an existing folder (saves .bak copies)

  npx ${NAME} recommend | search | show | analyze | facets | stats | sites
                                    query the knowledge base without installing; run "help-kb" for options`;
const opts = a => {
  const o = {};
  for (let i = 0; i < a.length; i++) {
    const m = a[i].match(/^--?([\w-]+)(?:=(.*))?$/);
    if (!m) throw new Error(`Unexpected argument "${a[i]}"`);
    const k = { g: 'global', a: 'agent' }[m[1]] || m[1];
    if (!['agent', 'global', 'dir', 'dry-run', 'force'].includes(k)) throw new Error(`Unknown option --${k}`);
    if (['agent', 'dir'].includes(k)) {
      o[k] = m[2] ?? a[++i];
      if (!o[k] || (m[2] === undefined && o[k].startsWith('-'))) throw new Error(`--${k} needs a value`);
    } else {
      if (m[2] !== undefined) throw new Error(`--${k} takes no value`);
      o[k] = true;
    }
  }
  if (o.global && o.dir) throw new Error('Use either --global or --dir, not both');
  return o;
};

try {
  if (!cmd || ['help', '--help', '-h'].includes(cmd)) console.log(HELP);
  else if (cmd === 'help-kb') run(['help']);
  else if (cmd === 'install' || cmd === 'uninstall') {
    const o = opts(argv.slice(1));
    let bad = 0;
    for (const t of resolveTargets(o)) {
      const r =
        cmd === 'install'
          ? installTo(t.dest, { force: o.force, dryRun: o['dry-run'] })
          : uninstallFrom(t.dest, { dryRun: o['dry-run'] });
      if (r.status === 'refused') bad++;
      console.log(
        `${r.status.toUpperCase()}  ${t.dest}\n    for: ${t.labels.join('; ')}${r.reason ? `\n    ${r.reason}` : ''}${r.written !== undefined ? `\n    ${r.written} files written, ${r.removed} old files removed` : ''}${r.backups?.length ? `\n    saved as .bak before replacing: ${r.backups.slice(0, 8).join(', ')}${r.backups.length > 8 ? ` and ${r.backups.length - 8} more` : ''}` : ''}${r.kept?.length ? `\n    kept your versions of: ${r.kept.slice(0, 8).join(', ')}${r.kept.length > 8 ? ` and ${r.kept.length - 8} more` : ''}` : ''}`,
      );
    }
    if (cmd === 'install' && !bad && !o['dry-run'])
      console.log(
        `\nStart a new agent session, then ask for a page, dashboard or component, or name the ${NAME} skill directly.`,
      );
    process.exitCode = bad ? 1 : 0;
  } else process.exitCode = run(argv);
} catch (e) {
  console.error(`Error: ${e.message}`);
  process.exitCode = 1;
}
