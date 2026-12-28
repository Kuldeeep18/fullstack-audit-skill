# Working with several agents

Use this when a build has five or more independent sections or pages, or when researching several sites. For one page or component, work alone: coordination costs more than it saves. If your tool has no sub-agents, run the roles below one after another.

## Building
1. **Lead** (you): analyze, brief, recommend, choose. Write the tokens and shared primitives (container, button, heading, card, field) yourself, before anyone starts. Shared files have one owner.
2. **Section builders**, one per section or screen, in parallel. Each owns separate files.
3. **Motion or 3D specialist**, after static sections exist, only for the signature moments.
4. **Reviewer** who did not build: opens the page at 1440px and 390px, runs the checks, tests keyboard and reduced motion, and reports defects with file and line.
5. **Lead** integrates, removes duplicates, evens out rhythm between sections, and runs build and lint.

Give each builder a brief it can work from alone:

```
Goal: <section> for <product and audience>. Main action: <action>.
Pattern: run `node <skill-dir>/scripts/fi.mjs show <id>` and adapt it. Changes wanted: <list>.
Tokens and primitives: <paths>. Use them; do not add colours, sizes or libraries.
Content: <real copy or marked placeholders>.
Files you own: <paths>. Do not edit others; report needs instead.
Conventions: <component style, naming, icons, data source>.
Done when: record checks pass, long text and empty data hold up, no console errors.
Return: files changed, what you adapted, anything unverified.
```

## Researching new sites
| Role | Output |
|---|---|
| Discovery | every URL, grouped by site and purpose, with dead, private and refused links listed |
| Capture | page evidence from `scripts/research/capture.mjs` |
| Site researchers, one per 1 to 3 sites | component records as JSON |
| Specialists for motion, 3D, navigation, forms, app screens | patterns missed across all sites |
| Checkers | each record compared with its evidence; unsupported claims removed |
| Consolidation | duplicates merged with every source kept |

Researchers and checkers must be different agents. See `extending.md` for the record format and commands.
