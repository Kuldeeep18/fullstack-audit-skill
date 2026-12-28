# Adding sites and components

Your own records go in `kb/custom/*.json`. Updates of the skill never touch that folder.

## Capture a site
Needs Playwright: `npm i -g playwright && npx playwright install chromium`.

```bash
node <skill-dir>/scripts/research/capture.mjs --out ./evidence https://example.com https://example.com/pricing
node <skill-dir>/scripts/research/digest.mjs ./evidence
```

Capture is read-only: it blocks every request that is not GET, clicks only menus, tabs and accordions, and stops when a site refuses automated access. Do not work around logins, bot checks or refusals; record those sites as not accessible. Capture only sites the user named.

Per page you get a JSON file, a text digest and screenshots at 1440px and 390px. The digest lists each block with box, type, grid, animation and phone layout, plus measured hover and click changes.

## Write a record
Look at the screenshots and take numbers from the digest. Run `fui show <id>` on a similar component to see the expected depth. Allowed values are in `kb/taxonomy.json`; required fields and minimum lengths are in `scripts/schema.mjs`.

- Describe the pattern, not the brand: no copied text, logos, names or contact details.
- `confidence`: `measured` when numbers come from the digest, `observed` from a screenshot, `inferred` when deduced.
- `prompt` must stand alone, with sizes, type and colour roles, states, motion values and phone behaviour.
- One record per pattern. If it exists already, add your site to that record's `sources`.

```bash
node <skill-dir>/scripts/fi.mjs validate --evidence ./evidence
```

Private or logged-in screens need the owner's permission and must not include customer data.
