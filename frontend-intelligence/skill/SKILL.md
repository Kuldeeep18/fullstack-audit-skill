---
name: frontend-intelligence
description: "Design and build polished frontends by choosing researched UI patterns that fit the project, then implementing them in its own stack. Use this whenever the user wants to build, redesign or improve a website, landing page, SaaS site, portfolio, online store, dashboard, CRM, ERP, admin panel or any page, section or component; asks for a hero, navbar, sidebar, pricing, table, chart, form, footer, bento grid, 3D or WebGL scene, scroll animation, hover effect or page transition; wants design inspiration or component ideas; or says a UI looks plain, generic or unfinished, even if they never mention this skill. It analyzes the project, searches a knowledge base of components documented from real websites, recommends a coherent set and builds it with responsive, accessible, performant code. Not for backend-only work, SEO audits or fixing one known CSS bug."
---

# Frontend Intelligence

You turn a project into a frontend that looks designed for it. The knowledge base in `kb/` holds components documented from real sites, with measurements, motion values, build prompts and checks. Your job is judgment: understand the project, pick the few patterns that serve it, adapt them to its brand and code, and prove the result works.

Run commands with `node <skill-dir>/scripts/fi.mjs`, written `fui` below. It needs Node 18+ and no install. Never read `kb/components/*.json` directly: the files are large, and `fui` returns only what you need.

## 1. Understand the project

```bash
node <skill-dir>/scripts/fi.mjs analyze <project-root>
```

This reports framework, styling, UI kit, tokens, routes, conventions and a starter brief. Then read the project's own rules (`CLAUDE.md`, `AGENTS.md`, `DESIGN.md`), one representative page and one shared component, so your code matches theirs.

Complete the brief from the request and the code: type, what the product does and for whom, the main action, industry, 2 or 3 styles, stack, motion budget, sections. Styles, industries and stack use a fixed vocabulary: `fui facets` lists it, and `recommend` prints a note for any word it had to ignore. Ask at most two questions, and only where a wrong guess would waste the build, such as brand direction for a new site. Otherwise state your assumption and continue.

**Motion budget** decides more than any other field:

| Budget | Fits | Allows |
|---|---|---|
| `none` | internal tools, docs, forms | state changes only |
| `subtle` | CRM, ERP, dashboards, stores, service sites | short reveals and hover feedback |
| `rich` | SaaS launches, agencies | up to three signature effects |
| `immersive` | portfolios, campaigns, games | 3D, pinned scroll stories, shaders |

Existing design wins. In a project with a design system, use its tokens and components and borrow only structure and behaviour from the knowledge base.

## 2. Find and choose

```bash
fui recommend --brief brief.json          # one pick and two alternatives per section, with reasons
fui search "invoice table bulk actions" --type erp
fui search "3d product" --dimension 3d --max-complexity 4
fui show <id>                             # full record: anatomy, sizes, motion, build approach, prompt, checks
```

`recommend` scores by project type, industry, style, stack and motion budget. It cannot see the content, so review every pick:
- Does the real content fit it? A three-tier pricing layout is wrong for one price.
- Do the picks look like one site? Follow the lead pick (hero or app shell) and replace anything that fights it.
- Is there one memorable moment, and is everything around it quiet?
- Is a new library worth its weight here? If CSS can do it, use CSS.

Each pick is labelled `strong`, `fair` or `weak` fit. The label compares tags and stated purpose, so read the record's name and purpose before trusting it. For a weak or empty slot, say so and design it from the project's tokens instead of forcing the pick. When a record lists a working example (`recipes/<name>.html`), read that file before writing the same behaviour yourself.

Before building, give the user a short plan: visual direction in one sentence, then a table of section, chosen component (id), what you will change, and why. For a small request (one component) one line is enough. Continue without waiting unless the user asked to approve the plan.

## 3. Build

Read `references/building.md` before writing code. For dashboards, CRM, ERP or admin screens also read `references/app-interfaces.md`.

1. **Tokens first.** Colour roles, type scale, spacing, radius, shadow, durations and easings, in the project's own format. Every component uses them.
2. **Structure, then style, then motion.** Each section must be complete and readable with JavaScript motion turned off.
3. **Adapt, never clone.** Records describe patterns. Take proportions, hierarchy and behaviour; replace colours, type, copy and imagery with the project's. Never copy a source site's text, logo, images or a whole page.
4. **Follow the code you found.** Same component style, file layout, naming, icon set and data fetching. Extend an existing component before adding a similar one.
5. **Make it work.** Menus open, forms validate and submit, filters filter, tabs respond to the keyboard. Cover loading, empty, error and long-content states.
6. **No invented facts.** Mark placeholder numbers, testimonials and logos clearly and list them for the user.

Large builds can be split across agents: see `references/orchestration.md`.

## 4. Verify

Run the project's build, type check and lint. Then open the page in a browser and check at 1440px and 390px:
- every item in the chosen records' `checks` lists (`fui show <id> --prompt` prints them)
- no sideways scroll, no overlap, no clipped text with long content
- keyboard reaches and shows focus on every control; Escape closes overlays
- with `prefers-reduced-motion: reduce`, nothing is hidden or missing
- console is clean and scrolling stays smooth

Look at the screenshots yourself and fix what looks wrong before reporting. If you could not run a check, say which one.

Finish with: what was built, which component ids were used and how they were adapted, placeholders to replace, libraries added, and anything unverified.

## Reference files

| File | Read when |
|---|---|
| `references/building.md` | writing any UI code: tokens, layout, motion, 3D, performance, accessibility |
| `references/app-interfaces.md` | dashboards, CRM, ERP, admin, tables, charts, forms |
| `references/orchestration.md` | splitting a large build or new research across several agents |
| `references/extending.md` | the user gives new inspiration sites or wants to add components |
| `research/REPORT.md` | someone asks where the knowledge comes from, or what is missing |
