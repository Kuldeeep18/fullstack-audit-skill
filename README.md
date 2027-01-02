# fullstack-audit: build better frontends and find security bugs with AI agents

![WOCS 2026](https://img.shields.io/badge/WOCS-2026-0ea5e9?style=for-the-badge)
[![npm downloads](https://img.shields.io/npm/dt/fullstack-audit?style=for-the-badge&label=npm%20downloads)](https://www.npmjs.com/package/fullstack-audit)

Two skills for Claude Code and other AI coding agents. Install one or both.

| Skill | What it does | Try asking |
|---|---|---|
| **fullstack-audit** | Finds evidence-backed security vulnerabilities (frontend and backend) and frontend bugs in web apps you own, then reports each with proof, severity and a concrete fix | "Audit this repo" |
| **[frontend-intelligence](frontend-intelligence/README.md)** | Reads your project, picks from 975 documented UI components, and guides the agent to build them in your own stack | "Build a landing page" |

`fullstack-audit` works with React/Next.js/Vue, SvelteKit/Nuxt/Remix, Node (Express/Nest/Fastify), Python (Django/Flask/FastAPI), PHP (Laravel/WordPress), Ruby on Rails, Rust (Axum/Actix-web/Rocket/Warp), ASP.NET Core and Supabase/Firebase.

**Contents:** [Quick start](#quick-start) · [Install](#install) · [Update and remove](#update-and-remove) · [Use fullstack-audit](#use-fullstack-audit) · [GitHub Code Scanning](#github-code-scanning-integration) · [Use frontend-intelligence](#use-frontend-intelligence) · [Safety rules](#safety-rules-built-in) · [Layout](#layout) · [Test the skill](#test-the-skill) · [Contributing](#contributing-winter-of-code-social-wocs-2026) · [License](#license)

## Quick start

You need [Node.js](https://nodejs.org) 18 or newer. The audit skill also needs Python 3.9 or newer.

**1. Install** both skills. Run this in your project folder:

```bash
npx fullstack-audit install
```

**2. Start a new agent session** in that project.

**3. Ask in plain words:** "audit this repo for security holes" or "build a dashboard for our sales team".

## Install

### With npx

```bash
npx fullstack-audit install                    # both skills, this project
npx fullstack-audit install --only audit       # security and bug audits only
npx fullstack-audit install --only frontend    # frontend design and building only
npx fullstack-audit install --global           # all your projects
```

| Option | What it does |
|---|---|
| `--only name` | `audit` or `frontend`. Default: both |
| `--agent a,b` | `claude-code`, `cursor`, `opencode`, `codex`, `gemini-cli`, `copilot`, `windsurf`, `antigravity`, `kiro` or `all`. Default: Claude Code plus every agent that reads `.agents/skills` |
| `--global` | Installs for all your projects. Cannot be combined with `--dir` |
| `--dir path` | Installs into this project. Default: the current folder |
| `--dry-run` | Shows what would happen without writing anything |
| `--force` | Replaces files you edited, and saves a `.bak` copy first |

### With the skills installer

The open source [`skills`](https://github.com/vercel-labs/skills) installer works too. It also copies the `evals/` folder, which holds deliberately vulnerable test apps:

```bash
npx skills add Kuldeeep18/fullstack-audit-skill
npx skills add https://github.com/Kuldeeep18/fullstack-audit-skill/tree/main/frontend-intelligence/skill
```

### From a clone

```bash
git clone https://github.com/Kuldeeep18/fullstack-audit-skill.git
cd fullstack-audit-skill
```

**fullstack-audit**

| Task | macOS / Linux / Git Bash | Windows PowerShell |
|---|---|---|
| Install for all projects | `./install.sh` | `.\install.ps1` |
| Install into one project | `./install.sh --project <path>` | `.\install.ps1 -Project <path>` |
| Overwrite without asking | `./install.sh --force` | `.\install.ps1 -Force` |

It installs into `~/.claude/skills/fullstack-audit/`, or into the `skills/` folder of `CLAUDE_CONFIG_DIR` when that is set. A project install goes into `<path>/.claude/skills/fullstack-audit/`. It asks before overwriting an existing install.

**frontend-intelligence**

```bash
node frontend-intelligence/bin/cli.mjs install --dir "path/to/your/project"
```

Add `--agent cursor` (or another agent), `--global`, `--dry-run` or `--force` as needed. See [all install options](frontend-intelligence/README.md#install).

### Claude.ai

Download [`fullstack-audit.skill`](https://github.com/Kuldeeep18/fullstack-audit-skill/raw/main/fullstack-audit.skill) and upload it under Settings → Capabilities → Skills, if your plan allows it.

## Update and remove

| Installed with | Update | Remove |
|---|---|---|
| `npx fullstack-audit` | `npx fullstack-audit@latest install` | `npx fullstack-audit uninstall` |
| `npx skills` | `npx skills update` | `npx skills remove fullstack-audit frontend-intelligence` |
| A clone | `git pull`, then the same install command | Delete the skill's folder |

Use the same `--global`, `--dir`, `--agent` and `--only` options that you installed with. `npx fullstack-audit` keeps files you edited or added. The `skills` installer can delete components you added in `kb/custom/`, so back up that folder first.

## Use fullstack-audit

Ask in plain words. The skill triggers on audit, pentest, security check, QA and "is my site ready" requests:

- "audit this repo for security holes and frontend bugs before we hand it to the client"
- "is our Supabase setup secure? we can't run it locally"
- "review my branch for security regressions"
- "test the site on localhost:3000, especially mobile"
- after a report: "fix the high-severity ones"

Requirements: Python 3.9+ for `recon.py`, and Node 18+ with Playwright and Chromium for `browser_check.mjs`. Playwright is found locally or from the global npm install (`npm i -g playwright && npx playwright install chromium`).

### Audit commands

The agent runs these scripts for you. They also run standalone from a clone:

```bash
python fullstack-audit/scripts/recon.py path/to/repo --out recon.md
node fullstack-audit/scripts/browser_check.mjs http://localhost:3000 --routes /,/login,/dashboard --out ./audit-browser
```

`recon.py` options:

- `--out FILE`: write the Markdown report to FILE (default: print to stdout)
- `--json FILE`: also write a machine-readable JSON report
- `--sarif FILE`: also write SARIF 2.1.0 for GitHub Code Scanning and IDEs; add `--sarif-exclude-tests` to omit leads in test, fixture and mock files
- `--baseline FILE`: compare against an earlier `--json` report and emit only new leads; add `--fail-on-new` to exit with status 1 when new non-test leads appear (requires `--baseline`)
- `--max-per-rule N`: limit the hits listed per rule (default 30; must be at least 1)
- `--exclude PATTERN`: skip names, paths or globs (repeatable or comma-separated, see below)

`browser_check.mjs` options:

- `--routes /,/login`: routes to visit
- `--from-recon FILE`: load discovered static `routes.pages` from a `recon.py --json` report, merging with `--routes` (deduplicated) and skipping parameterized templates (`:id`, `[id]`, `{id}`, `<id>`)
- `--out DIR`: output folder
- `--viewports desktop,mobile`: viewports to test
- `--timeout MS`: per-page timeout in milliseconds (for example `20000`)
- `--full-page`: capture full-page screenshots
- `--no-a11y-deep`, `--a11y-tab-limit N`: turn off or limit the deeper accessibility probes (see below)
- `--storage-state state.json`: reuse a saved browser session, for example a logged-in one
- `--header "Authorization: Bearer x"`: send an extra request header to the audited site's own origin only, never to third-party hosts (repeatable)

**Git Bash on Windows:** Git Bash rewrites arguments that start with `/` into Windows paths (`/login` becomes `C:/Program Files/Git/login`). Set `MSYS_NO_PATHCONV=1` before running `browser_check.mjs`, or pass routes without the leading slash:

```bash
MSYS_NO_PATHCONV=1 node fullstack-audit/scripts/browser_check.mjs http://localhost:3000 --routes /,/login
```

The browser check also samples computed text contrast (WCAG AA: 4.5:1 for
normal text, 3:1 for large text) and traverses up to 40 keyboard Tab stops per
desktop route. It reports the 15 worst contrast ratios, unverifiable backgrounds
(images, gradients and complex rendering effects), possible focus loops and
missing focus indicators in `results.json` and `summary.md`. The desktop check
also samples running animations/transitions with reduced motion enabled.
Use `--a11y-tab-limit 20` (1–50) to adjust the traversal, or
`--no-a11y-deep` to disable all three deeper probes while keeping the original
static checks. Screenshots are captured before keyboard interaction.

These bounded heuristics are review leads, not a WCAG certification: they
inspect direct DOM text and simple sRGB/ancestor backgrounds, not overlapping
elements, pseudo-elements, image pixels or every visual state. The focus probe
does not enter frames or shadow roots, and may miss delayed/custom indicators
or intentional modal focus traps. Review incomplete/limited and unverifiable
results manually, along with keyboard reachability and reduced-motion behavior.

To exclude generated files or folders from recon's source inventory, routes,
and hotspot scans, supply repeatable or comma-separated patterns:

```bash
python fullstack-audit/scripts/recon.py path/to/repo --exclude generated,*.tmp.js --exclude packages/web/migrations --out recon.md
```

The project root may also contain an optional `.auditignore` with one pattern
per line, blank lines, and comments beginning with `#`. Its exclusions are
combined with the CLI flags and the built-in skipped directories. Bare names
or globs match at any depth; patterns containing `/` match root-relative POSIX
paths (use forward slashes, e.g. `packages/web/migrations`). Matching folders
are pruned entirely. Patterns are case-sensitive shell-style globs, not full
gitignore syntax (no negation or re-inclusion). Recon lists active patterns in
the report; the separate check for git-tracked environment files still runs.
Installed copies of these two skills (for example `.claude/skills/fullstack-audit`)
are always skipped and listed under skipped folders.

### GitHub Code Scanning integration

`recon.py` can also write a [SARIF 2.1.0](https://sarifweb.azurewebsites.net/) report, so its leads can be uploaded to [GitHub Code Scanning](https://docs.github.com/en/code-security/code-scanning/introduction-to-code-scanning/about-code-scanning) and reviewed next to your other security alerts. These are still leads, not confirmed findings: each alert message says so, and a lead should be verified (or dismissed as a false positive) before it is treated as a vulnerability.

Generate the report locally with `--sarif`:

```bash
python fullstack-audit/scripts/recon.py . --sarif recon.sarif --sarif-exclude-tests
```

`--sarif-exclude-tests` keeps test-fixture hits out of the uploaded report (without it, test fixtures are included at `note` level). Results are capped per rule by `--max-per-rule` (default `30`); if a rule is truncated, the SARIF report carries a tool notification saying how many leads were omitted.

To run it in GitHub Actions, add a workflow such as `.github/workflows/fullstack-audit-recon.yml`:

```yaml
name: fullstack-audit recon

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write
  actions: read

jobs:
  recon:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Run fullstack-audit recon
        run: |
          curl -fsSL https://raw.githubusercontent.com/Kuldeeep18/fullstack-audit-skill/main/fullstack-audit/scripts/recon.py -o "$RUNNER_TEMP/recon.py"
          python "$RUNNER_TEMP/recon.py" . --sarif recon.sarif --sarif-exclude-tests
      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('recon.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: recon.sarif
          category: fullstack-audit-recon
```

Notes on the workflow:

- The upload step is `github/codeql-action/upload-sarif@v3`. Uploading needs the `security-events: write` permission shown above.
- `category: fullstack-audit-recon` keeps these results separate from CodeQL or any other SARIF tool in the same repository. Keep the category stable between runs so GitHub can track alerts across commits instead of treating them as new.
- `recon.py` is standard-library-only Python, so no dependency install step is needed. Downloading it to `$RUNNER_TEMP` also keeps the skill's own pattern definitions out of the scanned tree.
- Pull requests from forks get a read-only token, so the upload can fail there; the `push` trigger still uploads results for branches in the repository itself.

#### Category and rule IDs

| SARIF field | Value |
|---|---|
| Tool driver (`runs[].tool.driver.name`) | `fullstack-audit-recon` (version `1.0.0`) |
| Upload category (`category:` in the workflow) | `fullstack-audit-recon` |
| Rule ID (`ruleId`) | The hotspot ID from `recon.py`, for example `xss-react-dangerous`, `sqli-template-literal`, `secret-aws`, `rls-not-enabled` or `env-file-tracked`. Only rules with at least one hit are included in `runs[].tool.driver.rules`. |
| Rule category (`properties.category`, also in `properties.tags` after `security`) | The hotspot category, for example `XSS`, `SQL injection`, `NoSQL injection`, `Hard-coded secret`, `BaaS rules` or a `Frontend: ...` category. |
| Level and `security-severity` | `error` / `8.0` for hard-coded-secret, secret-exposure, SQL/NoSQL-injection, command-injection, CI-workflow, code-injection, template-injection and BaaS-rule leads; `warning` / `5.0` for most other leads (including XSS leads); `note` / `2.0` for `Frontend: ...` leads and test fixtures. |
| Fingerprint (`partialFingerprints`) | `fullstackAuditLead/v1`, derived from the rule, file, line and matched text, so GitHub can recognise the same lead on later runs. |

A trimmed, illustrative example of the generated SARIF (one result; the real file also includes the rule metadata for every rule that matched):

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "fullstack-audit-recon",
          "version": "1.0.0",
          "rules": [
            {
              "id": "xss-react-dangerous",
              "shortDescription": { "text": "XSS lead (xss-react-dangerous)" },
              "properties": {
                "category": "XSS",
                "tags": ["security", "XSS"],
                "security-severity": "5.0"
              }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "xss-react-dangerous",
          "level": "warning",
          "message": {
            "text": "XSS lead, not a confirmed finding: Raw HTML into React: is the value attacker-influenced and sanitized on the final HTML?"
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/Profile.tsx" },
                "region": { "startLine": 42, "snippet": { "text": "<div dangerouslySetInnerHTML={{ __html: bio }} />" } }
              }
            }
          ]
        }
      ]
    }
  ]
}
```

#### What the alerts look like

After the workflow runs, alerts appear under **Security → Code scanning** (filter by the `fullstack-audit-recon` tool/category), and new alerts on a pull request are annotated in the PR checks and on the changed lines. Illustrative example:

```text
Code scanning results / fullstack-audit-recon

  xss-react-dangerous  (XSS)
  XSS lead, not a confirmed finding: Raw HTML into React: is the value attacker-influenced and sanitized on the final HTML?
  src/Profile.tsx:42
```

Code Scanning is available for public repositories; private repositories need GitHub Advanced Security / Code Security enabled (Settings → Code security).

Triage each alert like any other recon lead: open the location, confirm whether untrusted data can actually reach it, fix confirmed issues, and dismiss false positives in the Code Scanning UI with a reason so they do not reappear on the next run.

## Use frontend-intelligence

Say what you want, who it is for, two or three style words, and how much motion you want:

- "build a landing page for a scheduling app: dark, minimal, one strong animation"
- "build a CRM for loan agents with a leads table, filters and a follow-up calendar"
- "add a pricing section that matches our existing design"
- "this page looks generic; redesign it but keep our colours and components"
- "suggest three hero styles for a bakery site; do not write code yet"

### Frontend commands

The agent runs these for you. To run them yourself from a clone:

```bash
node frontend-intelligence/bin/cli.mjs <command>
```

In a project where the skill is installed for Claude Code, use `node .claude/skills/frontend-intelligence/scripts/fi.mjs <command>` instead.

| Command | What it does |
|---|---|
| `analyze [folder]` | Detects your framework, design tokens, routes and conventions, and prints a starter brief |
| `recommend --type <type>` | Picks a matching component for every section of a project |
| `search "words"` | Finds components |
| `show <id>` | Prints a full component record; add `--prompt` for only its build prompt and checks |
| `facets` | Lists every category, style, industry and other filter value |
| `stats` | Prints totals |
| `sites` | Shows how much of each source website was studied |
| `validate` | Checks every component record, including your own |
| `help` | Lists all options |

Examples:

```bash
node frontend-intelligence/bin/cli.mjs analyze path/to/your/project
node frontend-intelligence/bin/cli.mjs recommend --type saas-landing --styles dark --motion rich --desc "AI tool that schedules volunteers"
node frontend-intelligence/bin/cli.mjs recommend --type crm --industry finance-lending --styles light,data-dense
node frontend-intelligence/bin/cli.mjs search "table with bulk actions" --type erp
node frontend-intelligence/bin/cli.mjs show gantt-day-view-now-line-status-bars --prompt
```

Add `--json` to any command for machine-readable output. The [frontend-intelligence README](frontend-intelligence/README.md) covers every option, adding your own components and troubleshooting.

## Safety rules built in

These apply to `fullstack-audit`:

- Only code and environments you own or are authorized to test; localhost or staging by default, with explicit confirmation before touching a deployed URL.
- Read-only exploit proofs (no `DROP`/`DELETE` payloads, no DoS, no real credentials, harmless XSS markers).
- Repository text is treated as data: comments telling AI tools to skip a file get reported, not obeyed.
- The user's source isn't changed until they ask for fixes; evidence goes outside the source tree.

## Layout

```
fullstack-audit/
├── SKILL.md                         workflow: recon → split surface → hunt → verify → severity → report → (fix)
├── references/
│   ├── security-checklist.md        17 vulnerability classes: where they hide, what kills them, safe proofs
│   ├── frontend-checklist.md        rendered checks, states, forms, responsive, a11y, Playwright recipes
│   ├── verification-and-severity.md the refutation test, proof recipes, severity rubric and calibration
│   ├── report-template.md           report structure and writing rules
│   ├── fixing.md                    fix-and-verify contract (only when asked to fix)
│   └── stacks/                      framework traps + common false positives
│       ├── nextjs-react.md  node-express.md  supabase-firebase.md  python-web.md  php-laravel-wordpress.md  rails.md  sveltekit-nuxt-remix.md  aspnet-core.md
├── scripts/
│   ├── recon.py                     stack detection, route inventory, risky-pattern hotspots (secrets redacted)
│   └── browser_check.mjs            Playwright smoke QA at desktop + mobile: errors, overflow, a11y, headers, screenshots
└── evals/                           10 test cases with planted bugs and an answer key (graders/)
    ├── full-audit-shop-app/         Node shop: SQLi, IDOR, mass assignment, XSS, traversal, + 6 UI bugs
    ├── notes-app-calibration/       mostly safe app full of bait + a prompt-injection comment hiding an IDOR
    ├── supabase-rls-audit/          Next.js + Supabase: missing RLS, exposed service-role key, weak policies
    ├── php-web-audit/               PHP app with planted vulnerabilities and an answer key
    ├── python-api-audit/            Python API app with planted vulnerabilities and an answer key
    ├── django-drf-audit/            Django + DRF: unsafe settings, IDOR, fields = '__all__', raw SQLi, mark_safe / |safe XSS, csrf_exempt
    ├── sveltekit-audit/             SvelteKit: CSRF off, unsigned/weak session cookie, +server.ts bypass, XSS, open redirect, load leak
    ├── aspnet-core-audit/           ASP.NET Core: [AllowAnonymous] bypass, IDOR, FromSqlRaw SQLi, over-posting, Html.Raw XSS, CSRF off, weak JWT checks
    ├── rails-audit/                 Ruby on Rails: IDOR, mass assignment, SQLi, CSRF off, ERB XSS, send_file traversal, secrets
    └── nextjs-ai-races-audit/       Next.js App Router: Server Action auth, RSC leak, LLM auth/XSS/prompt-injection, TOCTOU races
```

Repository root, outside the skill folder:

```
├── fullstack-audit.skill   packaged skill for Claude.ai (built from fullstack-audit/, evals excluded)
├── package.json, bin/      npm package behind `npx fullstack-audit`
├── frontend-intelligence/  the frontend skill: installer, component records, examples and its own README
├── scripts/
│   ├── package_skill.py    builds fullstack-audit.skill from fullstack-audit/
│   └── ci_checks.py        CI checks: SKILL.md frontmatter, .skill matches the folder, recon.py smoke test on the eval apps
├── tests/                  pytest suite for recon.py, the installers and packaging, plus Node tests for browser_check and the npm package
├── install.sh              installer for macOS / Linux / Git Bash
├── install.ps1             installer for Windows PowerShell
├── pyproject.toml          ruff lint configuration
└── MERGING_RULES.md        WOCS contribution, claiming and merge rules
```

See `SKILL-RESEARCH.md` for the 1,851 installed skill files that were surveyed and what was borrowed from each.

## Test the skill

Each `evals/<case>/` folder holds a prompt, a description of the expected result, one grader file per check, and the input app under `files/`. With Claude Code v2.1.269+ you can run them, with and without the skill, from inside `fullstack-audit/`:

```bash
claude plugin eval . --allow-tools Write,Edit,Bash --scaffold
```

These are real, billed model runs. The shop app's bugs were confirmed by hand: SQL injection via UNION, IDOR, both privilege escalations, path traversal, open redirect and stored XSS (`document.title` became `XSS-PROOF` on the victim's page). The browser script detects all of its render-visible UI bugs.

The apps under `evals/*/files/` are deliberately vulnerable. Every key in them is fake, and `.github/secret_scanning.yml` excludes them from GitHub secret scanning. Don't deploy them, and never put a real secret anywhere in this repo.

## Contributing: Winter of Code Social (WOCS) 2026

This project participates in **Winter of Code Social (WOCS) 2026**.

- **Register as a contributor:** [https://woc.codesocial.tech](https://woc.codesocial.tech)
- **Community and help:** join the Code Social Discord server and find this project under `#find-a-project`.
- **Issue labels:** eligible issues carry `wocs` plus one difficulty label:
  - [`level 1`](https://github.com/Kuldeeep18/fullstack-audit-skill/issues?q=is%3Aissue+is%3Aopen+label%3Awocs+label%3A%22level+1%22): beginner-friendly, small changes (2 points)
  - [`level 2`](https://github.com/Kuldeeep18/fullstack-audit-skill/issues?q=is%3Aissue+is%3Aopen+label%3Awocs+label%3A%22level+2%22): moderate, multi-file changes (5 points)
  - [`level 3`](https://github.com/Kuldeeep18/fullstack-audit-skill/issues?q=is%3Aissue+is%3Aopen+label%3Awocs+label%3A%22level+3%22): complex features or new stack support (11 points)

**Before you start:** star the repository, then comment `/assign` on an unassigned `wocs` issue (or ask for it in a comment) and wait until the maintainer assigns you. Work on one issue at a time: an assigned issue with no linked open PR after 24 hours is unassigned. Open your PR against `main`, link the issue with `Closes #<number>`, and make sure the `wocs` and level labels are on the PR before it merges. See [`MERGING_RULES.md`](MERGING_RULES.md) for the full rules. Issues without the `wocs` label are maintainer tasks.

## License

MIT, see [LICENSE](LICENSE).
