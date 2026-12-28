# Frontend Intelligence

A skill that helps AI coding agents design and build better websites and apps. It studies your project, searches 975 documented UI components, recommends a set that fits, and builds it in your stack.

- [Quick start](#quick-start)
- [Install](#install)
- [Use it with your agent](#use-it-with-your-agent)
- [Commands](#commands)
- [Add your own components](#add-your-own-components)
- [Update and uninstall](#update-and-uninstall)
- [Troubleshooting](#troubleshooting)
- [What is inside](#what-is-inside)

## Quick start

You need [Node.js](https://nodejs.org) 18 or newer. In your project folder, run:

```bash
npx skills add https://github.com/Kuldeeep18/fullstack-audit-skill/tree/main/frontend-intelligence/skill
```

Start a new agent session in that project and ask for what you want:

> Build a CRM for a loan agency with leads, follow-ups and reports.

## Install

**Option 1: from GitHub.** Use the command above. It uses the open source [`skills`](https://github.com/vercel-labs/skills) installer, which asks which agents to install for. Add `--global` to install for all your projects.

**Option 2: from a clone.** This uses the installer in this package.

```bash
git clone https://github.com/Kuldeeep18/fullstack-audit-skill.git
cd fullstack-audit-skill/frontend-intelligence
node bin/cli.mjs install --dir "path/to/your/project"
```

**Option 3: from npm.** Available once the package is published:

```bash
npx frontend-intelligence install
```

Options for `install` in options 2 and 3:

| Option | What it does |
|---|---|
| `--agent a,b` | Choose agents: `claude-code`, `cursor`, `opencode`, `codex`, `gemini-cli`, `copilot`, `windsurf`, `antigravity`, `kiro` or `all`. Default: Claude Code plus every agent that reads `.agents/skills` |
| `--dir path` | Install into this project. Default: the current folder |
| `--global` | Install for all your projects. Cannot be combined with `--dir` |
| `--dry-run` | Show what would happen without writing anything |
| `--force` | Replace files you edited. Saves a `.bak` copy first |

Where the files go:

| Agent | Project folder | Global folder |
|---|---|---|
| Claude Code | `.claude/skills/` | `~/.claude/skills/` |
| Cursor, OpenCode, Codex, Gemini CLI, GitHub Copilot, Windsurf | `.agents/skills/` | `~/.agents/skills/` |
| Antigravity | `.agents/skills/` | `~/.gemini/config/skills/` |
| Kiro | `.kiro/skills/` | `~/.kiro/skills/` |

## Use it with your agent

Ask in plain words. The skill starts by itself for frontend work, or name it: "use the frontend-intelligence skill".

| You want | Example request |
|---|---|
| A whole site | "Build a landing page for a scheduling app. Dark, minimal, one strong animation." |
| A dashboard or CRM | "Build a CRM for loan agents with a leads table, filters and a follow-up calendar." |
| One section | "Add a pricing section that matches our existing design." |
| A redesign | "This page looks generic. Redesign it but keep our colours and components." |
| Something immersive | "Create a photographer portfolio with 3D and scroll storytelling." |
| Ideas only | "Suggest three hero styles for a bakery site. Do not write code yet." |

The agent then works in four steps:

1. **Understand:** reads your framework, design tokens, routes and conventions.
2. **Choose:** proposes a short plan with the picked components and reasons.
3. **Build:** writes the code in your stack with your existing components.
4. **Verify:** checks desktop, phone, keyboard and reduced motion in a browser.

For better results, say who the site is for, its main action, two or three style words, and how much motion you want (`none`, `subtle`, `rich` or `immersive`).

## Commands

Your agent runs these for you, and you can run them yourself. Use whichever form matches your install:

```bash
node .claude/skills/frontend-intelligence/scripts/fi.mjs <command>   # in a project with the skill (Claude Code)
node bin/cli.mjs <command>                                           # in a clone
npx frontend-intelligence <command>                                  # from npm, once published
```

The examples below show only the part after that.

| Command | What it does |
|---|---|
| `analyze [folder]` | Detects your framework, tokens, routes and conventions, and prints a starter brief |
| `recommend` | Picks a matching component for every section of a project |
| `search "words"` | Finds components |
| `show <id>` | Prints a full component record. Add `--prompt` for only its build prompt and checks |
| `facets` | Lists every category, style, industry and other filter value |
| `stats` | Prints totals |
| `sites` | Shows how much of each source website was studied |
| `validate` | Checks every record, including your own |
| `help` | Lists all options |

Add `--json` to any command for machine-readable output.

### recommend

```bash
recommend --type crm --industry finance-lending --styles light,data-dense
recommend --type saas-landing --styles dark --motion rich --desc "AI tool that schedules volunteers"
recommend --type ecommerce --sections "navigation,hero,product grid,reviews"
recommend --brief brief.json
```

| Option | Values |
|---|---|
| `--type` | `crm` `erp` `dashboard` `internal-tool` `saas-landing` `marketing-site` `agency-site` `creative-portfolio` `ecommerce` `real-estate` `booking-service` `local-business` `docs` `blog` `mobile-app` `game` |
| `--desc` | What the product does, in your words |
| `--industry`, `--styles`, `--avoid`, `--stack` | Comma-separated values from `facets` |
| `--sections` | Only these sections |
| `--motion` | `none` `subtle` `rich` `immersive` |
| `--performance strict` | Prefers simpler components |

A brief file holds the same fields:

```json
{ "type": "crm", "description": "CRM for loan agents", "industry": ["finance-lending"], "styles": ["light"], "motion": "subtle" }
```

Each pick is marked `strong`, `fair` or `weak` fit. Read the record before you rely on it. Words the tool does not know are reported, with the closest known ones.

### search and show

```bash
search "table with bulk actions" --type erp
search "hero" --style editorial --max-complexity 3 --limit 5
search "product viewer" --dimension 3d
show gantt-day-view-now-line-status-bars
show gantt-day-view-now-line-status-bars --prompt
```

Search filters: `--category` `--style` `--tech` `--animation` `--interaction` `--industry` `--type` `--dimension` (`2d`, `app`, `3d`, `motion`, `system`) `--site` `--max-complexity` (1 to 5) `--limit`.

`show --prompt` prints a prompt that you can paste into any AI tool, even one without this skill.

## Add your own components

Put your records as JSON files in `kb/custom/` inside the installed skill, then run `validate`. Updates by this package's installer never touch that folder. To capture a new website and document its patterns, follow `references/extending.md`. Capturing needs Playwright:

```bash
npm i -g playwright && npx playwright install chromium
```

## Update and uninstall

With this package's installer, run the same `install` command again to update. Files you edited are kept. To remove the skill:

```bash
node bin/cli.mjs uninstall --dir "path/to/your/project"
```

Uninstall removes only files the installer wrote. If you installed with `npx skills add`, use `npx skills update` and `npx skills remove frontend-intelligence` instead, and back up `kb/custom/` first.

## Troubleshooting

| Problem | Fix |
|---|---|
| The agent does not use the skill | Start a new session, then name the skill in your request |
| `folder exists and was not created by this installer` | Check what is in that folder. `--force` writes into it and keeps `.bak` copies |
| `is not in the vocabulary` | Use one of the suggested words, or run `facets` |
| A pick looks wrong | Add `--desc`, or use `search` and tell the agent which id to use |
| Nothing happens with `npx C:\full\path\file.tgz` | Use a relative path to the file |

## What is inside

| Part | Where |
|---|---|
| Core instructions | `skill/SKILL.md` |
| Build rules, app screens, multi-agent work, extending | `skill/references/` |
| Component records, one file per category | `skill/kb/components/` |
| Vocabulary and project blueprints | `skill/kb/` |
| 16 working examples without dependencies; open them in a browser | `skill/recipes/` |
| Search, recommendation and project analysis | `skill/scripts/fi.mjs` |
| Tools to research new websites | `skill/scripts/research/` |
| Research coverage and gaps | `skill/research/REPORT.md` |

Every record holds the purpose, structure, layout, type and colour, spacing, motion, hover, responsive behaviour, build approach, a build prompt and quality checks. `confidence` says whether the numbers were measured in a browser, seen in an image or inferred.

Records describe patterns so that you can design your own version. They contain no source code or images from the studied websites. Client websites appear as `client-site-NN`.

The skill and its installer collect no usage data. The third-party `skills` installer sends anonymous install counts; set `DISABLE_TELEMETRY=1` to turn that off.

## Develop

```bash
npm test           # engine, installer, knowledge base, research tools and examples
npm run validate   # check every record
```

Browser tests need Playwright installed globally and are skipped without it.

## License

MIT, see [LICENSE](LICENSE).
