# Report Template

Write the report so a developer can act on it without re-running your investigation, and a PR reviewer can trust it without re-testing. Use this structure; drop sections that are empty instead of padding them.

```markdown
# Audit Report: <app name>
Date: <yyyy-mm-dd> · Mode: <Full | Security | Frontend QA | Diff (<base>..HEAD)> · Commit: <short sha>

## Summary
- <one line: what was audited and the overall state>
- Security: <n> Critical, <n> High, <n> Medium, <n> Low
- Frontend: <n> P0, <n> P1, <n> P2, <n> P3
- Fix first: 1) <title>  2) <title>  3) <title>

## Threat model (short)
<5–10 lines: what the app is, users/roles, assets, attackers, trust boundaries, invariants>

## Security findings

### [CRITICAL] <Imperative title, e.g. "Any logged-in user can read every order via /api/orders/:id">
- **Location:** `src/routes/orders.js:42` in `getOrder()`
  > `const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id);`
- **CWE:** CWE-639 · **Confidence:** High (dynamic proof)
- **Who and how:** <attacker, entry point, steps; the attack path from source through the missing control to the sink>
- **Evidence:** <request/response pair with the control request; or the static trace with file:line for source, control, sink>
- **Impact:** <what the attacker gains, concretely>
- **Fix:** <specific change at the right layer, e.g. "scope the query to req.user.id: `WHERE id = ? AND user_id = ?`; apply the same to PATCH/DELETE in the same file">
- **Also affects:** <other file:line locations that share the root cause, if any>

(repeat per finding, ordered by severity)

## Frontend findings

### [P1] <What the user sees, e.g. "Checkout button disappears off-screen on mobile">
- **Where:** route `/checkout`, viewport 390x844; component `src/components/Cart.jsx:88`
- **Steps to reproduce:** 1) … 2) … 3) …
- **Expected / actual:** …
- **Evidence:** <screenshot path, console text, DOM state>
- **Fix:** …

## Leads not confirmed
| Lead | Why it might matter | What's missing to confirm |
|---|---|---|

## Dependency advisories (reachability unverified unless stated)
**Audit run:** <command and date, e.g. `npm audit --omit=dev`, or "not run: offline">
| Package | Version | Scope | Advisory | Fixed in | Reachable? |
|---|---|---|---|---|---|
| <package> | <installed version> | runtime / dev-only | <GHSA or CVE id, severity> | <fixed version> | unverified / yes: <file:line> / no: <why> |

## QA checks
| Route | Viewport | Identity | Not blank | No overlay | Console | Network | Interaction | Result |
|---|---|---|---|---|---|---|---|---|

## Coverage
- **Reviewed:** <components and the files read fully>
- **Skipped (and why):** <vendored code, generated files, out-of-scope folders>
- **Not tested:** <flows, viewports, browsers, features that needed services you didn't have>

## Remaining risk
<what an attacker or user could still hit that this audit could not rule out>

## Evidence
<path to the evidence folder: requests/responses, screenshots, recon output>
```

## Writing rules
- **Title:** state the consequence, not the bug class. "Any user can make themselves admin via PATCH /api/me" beats "Mass assignment vulnerability".
- **Location:** the exact sink line and the enclosing function. For a missing auth/authz check, the location is the route or handler that lacks the check.
- **Secrets:** never print a secret's full value. Show the file, line and a redacted prefix (`sk_live_ab…`).
- **Fixes:** concrete and minimal, in the codebase's own idiom. Name the helper or middleware to use when one exists.
- **No findings:** if a section has none, write "No confirmed findings" once and move on. Don't invent findings to fill it.
- **Chat summary:** a few lines with the severity counts, the top three fixes and the report path. Don't paste the whole report into chat.
