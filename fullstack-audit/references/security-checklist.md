# Security Checklist (web frontend and backend)

Use this as a map of where to look, not as a list to tick. For each class: where it hides, what makes it real, what defenses commonly kill it (check them before reporting), and how to prove it safely. CWE ids are the most common mapping; pick the single most specific one for each finding.

## Contents
1. Broken access control (IDOR, missing authz, mass assignment, tenancy)
2. Authentication and sessions
3. Injection (SQL, NoSQL, command, code, template)
4. Cross-site scripting
5. CSRF
6. SSRF
7. Files: path traversal and uploads
8. Open redirect
9. Secrets and sensitive data exposure
10. Misconfiguration (CORS, debug, headers, cookies)
11. Deserialization, XXE, prototype pollution
12. Concurrency, races, and business logic
13. Webhooks and third-party callbacks
14. Abuse limits (brute force, SMS/email pumping, expensive endpoints)
15. Dependencies and supply chain
16. Client-side specifics
17. AI / LLM integrations

---

## 1. Broken access control (usually the most valuable findings)
**CWE-639** (IDOR via user-controlled key), **CWE-862** (missing authorization), **CWE-306** (missing authentication), **CWE-915** (mass assignment), **CWE-285**.

Where it hides:
- Any route taking an object id (`/orders/:id`, `?userId=`, a body field `accountId`). Find the query and ask whether it is scoped to the caller (`WHERE id = ? AND user_id = ?`, `user.orders.find(id)`, an RLS policy, a policy class).
- Sibling routes: ownership is often checked on GET but not on PATCH, DELETE, export, duplicate, share, or "download invoice" routes.
- Admin and staff routes protected only by hiding links in the UI, or by a middleware that is registered after the route, or whose matcher misses the path.
- Role checks that read the role from the client (body, a JWT the server doesn't verify, a cookie the user can edit, `user_metadata`).
- Update handlers that spread the request body into the model (`Object.assign(user, req.body)`, `User.update(req.body)`, `$guarded = []`, DRF `fields='__all__'`): can the user set `role`, `isAdmin`, `balance`, `ownerId`, `emailVerified`, `tenantId`?
- Multi-tenant apps: every query scoped to the tenant? Caches keyed per tenant? Background jobs re-checking tenancy?
- GraphQL: resolvers for nested fields re-check authorization? Introspection exposing admin mutations is a lead, not a finding.

Real when: a lower-privileged caller can read or change an object or action that belongs to someone else, and you can show the line where the check is missing.

Kills it: an ownership check one frame up, RLS or row policies, a scoped repository (`currentUser.orders`), a global policy/guard that covers the route (verify the route is actually covered).

Prove it: create two test users; as user A, request user B's object id; show the 200 with B's data next to a 403/404 control on a properly protected sibling route.

## 2. Authentication and sessions
**CWE-287, 307, 521, 640, 347, 384, 613, 916**

- Passwords: hashed with bcrypt/argon2/scrypt? MD5/SHA-1/plain SHA-256 or reversible encryption is a finding (CWE-916). Compare with `==` on hashes in PHP (type juggling)?
- Login: unlimited attempts on a public login or OTP endpoint (CWE-307): report only with a realistic gain (short numeric OTP, no lockout).
- Password reset: token predictable (`Math.random`, timestamp, user id), not single-use, no expiry, not bound to the user, reset link built from the `Host` header (host header poisoning), response reveals whether the email exists (enumeration, Medium at most).
- JWT: `jwt.decode` used where `verify` is needed; algorithm not pinned (`none`, HS/RS confusion); hard-coded or weak secret; no `exp` or very long expiry; trusting claims a user can set.
- Sessions: session id not rotated at login (fixation); logout doesn't invalidate server-side; tokens stay valid after password change or user deletion.
- OAuth/SSO: missing `state` (login CSRF), `redirect_uri` validated with `startsWith`/substring, accepting an `id_token` without verifying signature, audience and issuer, account linking by unverified email.
- MFA: second step skippable by calling the post-MFA endpoint directly.
- Email verification bypass: can the user flip `emailVerified` through a profile update?

## 3. Injection
**CWE-89** SQL, **CWE-943** NoSQL, **CWE-78** OS command, **CWE-94/95** code eval, **CWE-1336** template injection

- SQL: string concatenation or template literals into queries; `sequelize.query` with interpolation; `knex.raw`, `whereRaw`, `DB::raw`, `$queryRawUnsafe`, `cursor.execute(f"...")`, `text(f"...")`, `.raw()`/`.extra()` in Django. Dynamic `ORDER BY`/column names cannot be parameterized: they need an allowlist.
- NoSQL: Mongo queries built from `req.body`/`req.query` objects (`{ password: { $ne: null } }`), `$where`, `mapReduce` with user strings. Express's query parser turns `?a[$ne]=1` into an object.
- Command: `exec`, `execSync`, `spawn(..., {shell: true})`, `os.system`, `subprocess(..., shell=True)`, PHP `shell_exec`/`system`/backticks, image or PDF tools invoked with user file names.
- Code: `eval`, `new Function`, `vm.runInContext` (not a sandbox), `setTimeout(string)`, Python `eval`/`exec`, PHP `eval`/`assert`/`preg_replace /e`.
- Templates: user input passed as the template itself (`render_template_string(user)`, `Handlebars.compile(user)`, `ejs.render(user)`, Twig/Blade from strings).

Kills it: parameterized queries (`?`, `$1`, `:name`, Prisma `$queryRaw` tagged templates), ORM query builders with values (not raw), schema validation that forces primitives (zod, Joi, pydantic) before the query, allowlists.

Prove it safely: a read-only boolean test (`' OR '1'='1` returns more rows than the control), a time-based check with a small delay, or an error-based difference. Never write, delete or drop.

## 4. Cross-site scripting
**CWE-79** (reflected, stored, DOM)

- Escape hatches: React `dangerouslySetInnerHTML`, Vue `v-html`, Angular `bypassSecurityTrust*`, Svelte `{@html}`, Blade `{!! !!}`, Jinja `|safe`/`Markup`, Django `mark_safe`, ERB `raw`/`html_safe`, PHP `echo` without `htmlspecialchars`/`esc_html`.
- DOM sinks: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, jQuery `.html()`/`$(userString)`, `location = userValue`, `element.src/href = userValue`.
- URLs: `href={user.website}` allows `javascript:` URLs unless validated; check the framework version's behavior before relying on it.
- Markdown/rich text: renderer configured to allow raw HTML, or sanitizer missing/misconfigured (DOMPurify absent, or applied before further transformation).
- Uploads: user-uploaded HTML or SVG served from the app's own origin with an inline content type is stored XSS.
- Reflected: server-rendered error pages or search pages echoing query params.

Impact depends on what script can do on that origin: session tokens in `localStorage` (readable by script), CSRF-able admin actions, an admin viewing user content (stored XSS into an admin panel is High). An `HttpOnly` cookie doesn't make XSS harmless: the script can still act as the user. Self-XSS (only the attacker sees it) is not a finding.

Kills it: framework auto-escaping on the actual path (verify no escape hatch), a sanitizer on the final HTML with a sane config, a strict CSP without `unsafe-inline` (reduces severity, doesn't remove the bug).

Prove it: a harmless marker payload such as `<img src=x onerror="document.title='XSS-PROOF'">`, then read `document.title` in the browser. Never use payloads that exfiltrate anything.

## 5. CSRF
**CWE-352**

Relevant when authentication rides on cookies. Check state-changing routes (POST/PUT/PATCH/DELETE, and any GET that changes state) for a CSRF token, an `Origin`/`Referer` check, or `SameSite=Lax/Strict` cookies. `SameSite=None` cookies, GET-based mutations, and `csrf_exempt` / `$except` lists are leads. JSON-only APIs are not automatically safe: check whether the server also accepts form-encoded or `text/plain` bodies. Bearer tokens in an `Authorization` header aren't CSRF-able. Report as High only for important actions (email/password change, payments, role changes). Logout or preference CSRF is Low or not a finding.

## 6. SSRF
**CWE-918**

Any server-side fetch whose URL or host the user influences: URL previews, image/PDF fetchers, webhooks the user configures, import-from-URL, OAuth/OIDC discovery URLs, "check my site" features, headless browser rendering. Check for: allowlists vs denylists, DNS rebinding (validate-then-fetch with a separate resolution), redirects followed to internal hosts, alternative IP encodings (`0x7f.1`, `[::]`, `0`), access to `169.254.169.254` (cloud metadata). Real impact needs something reachable: internal services, metadata credentials, or localhost admin panels. Prove only against a local listener you start yourself.

## 7. Files: path traversal and uploads
**CWE-22** traversal, **CWE-434** unrestricted upload, **CWE-73**

- Traversal: `path.join(base, userInput)` without `path.resolve` plus a `startsWith(base + sep)` containment check; `res.sendFile`/`send_file`/`readFile` with user names; URL-decoding after the check; zip extraction without per-entry containment (zip slip).
- Uploads: type checked from the client `Content-Type` or extension only; files stored inside the web root or served from the app origin; original filename used in the path; no size limit; image processing libraries on untrusted input.
- Prove it: read a harmless file inside the repo (for example `../package.json`), never system files.

## 8. Open redirect
**CWE-601**

`redirect(req.query.next)`, `res.redirect(returnUrl)`, `window.location = params.get('url')`, validation with `startsWith('/')` (bypassed by `//evil.com` or `/\evil.com`). Medium on its own. Higher when it leaks OAuth codes or tokens via the redirect.

## 9. Secrets and sensitive data exposure
**CWE-798** hard-coded credential, **CWE-200**, **CWE-209** error details, **CWE-532** secrets in logs, **CWE-213**

- Hard-coded secrets in source, config, Docker files, CI files, test fixtures, and git history (`git log -p -S 'sk_live'`). Value appears only in the finding's snippet, redacted in the report.
- Secrets bundled into the frontend: `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `EXPO_PUBLIC_*` env vars holding private keys; a server module imported into client code; source maps published in production exposing server code.
- `.env` files committed or served statically; `/.git/` served by the web server.
- APIs over-returning: user objects with `passwordHash`, `resetToken`, emails of other users, internal flags; server components passing whole records to client props (serialized into HTML).
- Errors returning stack traces, SQL or file paths in production.
- Logs containing passwords, tokens or full card data.
- **Not secrets (avoid false positives):** Firebase web config `apiKey`, Supabase anon/publishable key, Stripe publishable `pk_` key, Google Maps browser key (check referrer restriction instead), public OAuth client ids.

## 10. Misconfiguration
**CWE-942** CORS, **CWE-489** debug, **CWE-1004/614** cookie flags, **CWE-693**

- CORS: reflecting any `Origin` (or `origin: true`) together with `credentials: true` lets any website read authenticated responses (High when sensitive). `*` without credentials on a public API is fine. Regex origin checks missing anchors (`evil-example.com` matching `example.com`).
- Debug modes in production config: Django `DEBUG=True`, Flask/Werkzeug debugger (remote code execution if reachable), Laravel `APP_DEBUG=true`, Express showing stacks, GraphQL playground with introspection on admin schema.
- Default or seeded admin credentials that ship.
- Headers: missing CSP, `X-Frame-Options`/`frame-ancestors` (clickjacking on sensitive one-click actions), HSTS, `X-Content-Type-Options`. These are Low unless tied to a concrete exploit.
- Cookies: session cookies without `HttpOnly`, `Secure`, `SameSite`. Low alone; they raise the severity of XSS and CSRF findings.
- TLS verification disabled in outbound calls (`rejectUnauthorized: false`, `verify=False`): Medium when it carries credentials or payment data.

## 11. Deserialization, XXE, prototype pollution
**CWE-502, 611, 1321**

- Deserializing untrusted data: Python `pickle`/`yaml.load` without `SafeLoader`, PHP `unserialize`, Java/.NET native serialization, `node-serialize`.
- XML parsers with external entities enabled on uploaded or posted XML (`libxmljs` with `noent`, `lxml` with `resolve_entities=True`, older PHP `libxml_disable_entity_loader` absent).
- Prototype pollution: recursive merge or `set` with user-controlled keys (`__proto__`, `constructor.prototype`) into shared objects, then a gadget (auth check reading `user.isAdmin`, template options). Real only with a gadget you can name.

## 12. Concurrency, races, and business logic
**CWE-362** (race condition), **CWE-367** (TOCTOU), **CWE-840** (business logic), **CWE-841** (workflow bypass)

Where it hides:
- **Non-atomic balance, credit, wallet, and inventory updates:** reading a row (`SELECT balance`), checking `if (balance >= amount)`, and writing back a computed value (`account.balance -= amount; account.save()` or `UPDATE accounts SET balance = ?`) outside a transaction or without a row lock / conditional `WHERE balance >= amount`. Concurrent requests pass the check with the same stale balance and double-spend.
- **Single-use coupons, vouchers, gift cards, and promo codes:** checking `if (!coupon.used)` or `redemptions < maxUses` and then marking `used = true` / incrementing `redemptions` in a separate write without a database `UNIQUE` constraint, `SELECT ... FOR UPDATE`, or conditional `UPDATE coupons SET used = true WHERE code = ? AND used = false`.
- **Usage-limit, quota, and seat-cap bypasses:** checking `COUNT(*) < limit` (free-tier projects, API keys, team seats, referrals, votes, trial claims) before inserting without a lock, serializable transaction, or database-enforced constraint.
- **Client-trusted financial inputs and workflow skipping:** prices, totals, discounts, quantities or currency taken from the client; negative, zero, huge, or fractional-cent quantities; calling step 3 (confirm order) without step 2 (payment); user-supplied status transitions (`status: "paid"` in an update body).

Real when: two or more concurrent requests pass the same precondition and both mutate state (negative balance, duplicate coupon redemption, quota exceeded), or a caller manipulates prices/workflow steps, and you can cite the read, check, and non-atomic write lines with no serializing control between them.

Kills it (check before reporting):
- **Pessimistic row locks in a transaction:** `SELECT ... FOR UPDATE`, Django `select_for_update()` inside `transaction.atomic()`, SQLAlchemy `with_for_update()`, Laravel `lockForUpdate()`, TypeORM `pessimistic_write`.
- **Atomic conditional updates:** `UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1` (verifying affected row count), Django `F('balance') - amount` combined with `balance__gte=amount` (or DB `CHECK (balance >= 0)`), Prisma `{ decrement: amount }` / MongoDB `$inc` with a conditional filter (`findOneAndUpdate({ _id, balance: { $gte: amount } }, { $inc: { balance: -amount } })`), Redis `DECRBY` / Lua script.
- **Database constraints and idempotency keys:** `UNIQUE(user_id, coupon_id)` / `ON CONFLICT DO NOTHING` or a unique idempotency key rejecting duplicate writes.
- **`SERIALIZABLE` isolation** with retry handling on serialization conflicts.

Prove it safely (localhost or staging only): first run two sequential requests to confirm the second is rejected (control), then fire 5–10 parallel requests (`Promise.all` in Node.js or `asyncio.gather` in Python — see `verification-and-severity.md` §4) and show multiple successes or a balance/quota violation. Never race-test production.

## 13. Webhooks and third-party callbacks
**CWE-345, 347**

- Webhook endpoints (Stripe, PayPal, Twilio, GitHub, Clerk, Shopify) must verify the provider signature on the **raw** body, with a timing-safe comparison, and reject replays (timestamp tolerance, event-id dedupe). A common bug is `express.json()` parsing the body first, so the verification was commented out "to make it work".
- Payment success decided from a client redirect (`/success?paid=true`) instead of the verified webhook or an API lookup.

## 14. Abuse limits
**CWE-770, 799, 400**

Report only with a concrete gain: brute-forcing short OTPs or reset codes, SMS/email pumping that costs money (unauthenticated "send code" endpoints), enumeration at scale, expensive endpoints (AI calls, PDF generation, image resizing) callable anonymously without limits, unbounded `limit=` or file sizes. Generic "no rate limiting" without an asset at stake is not a finding.

## 15. Dependencies and supply chain
**CWE-1395, 829**

- Run `npm audit --omit=dev` / `pnpm audit` / `yarn npm audit`, `pip-audit`, `composer audit`, `bundle audit` when available, then check whether the vulnerable function is actually reachable. Report unverified advisories separately as "dependency advisories".
- Framework versions with known critical issues worth checking explicitly (for example Next.js middleware bypass CVE-2025-29927 in versions before 15.2.3 / 14.2.25 / 13.5.9 / 12.3.5 when auth lives only in middleware).
- CI: `pull_request_target` workflows that check out PR code with secrets, event text (`${{ github.event.issue.title }}`, `${{ github.head_ref }}`) inside `run:`/`script:` (quoting does not help, pass it through `env:`), unpinned third-party actions with write tokens, secrets echoed in logs.
- Scripts loaded from third-party CDNs without SRI on payment or login pages.

## 16. Client-side specifics
- Auth tokens stored in `localStorage`/`sessionStorage`: not a finding alone, but it raises any XSS to token theft. Note it as context or Low.
- `postMessage` handlers without an `event.origin` check that act on the data (CWE-346), or `postMessage(data, '*')` sending secrets.
- Client-side-only authorization: route guards, hidden buttons, feature flags. The finding is on the API that doesn't enforce it.
- Sensitive data cached by a service worker or shared CDN cache (authenticated pages cached publicly: `Cache-Control: public` or framework caching on personalized responses).
- Third-party scripts with full page access on login/payment pages.

## 17. AI / LLM integrations
**CWE-74, 94, 79, 89, 285, 770** (OWASP LLM01, LLM02, LLM05, LLM06, LLM10)

Where it hides: chat endpoints, RAG pipelines, support/email summarizers, SQL/code assistants, and tool-calling agents.

- **Indirect prompt injection**: untrusted content (uploaded files, web pages, emails, support tickets, database rows, RAG chunks) concatenated into prompts alongside system instructions. Treat external data as untrusted input—never let text inside retrieved documents authorize actions or override system instructions.
- **Excessive agency and unsafe tool execution**: LLM-selected tool calls invoking state-changing APIs, shell/Python REPL tools (`PythonREPLTool`, `ShellTool`), or raw SQL agents (`create_sql_agent`) without strict tool allowlists, argument schema validation, human confirmation for destructive operations, and server-side per-user authorization inside every tool handler.
- **Insecure output handling**: passing model output directly into `innerHTML`, `dangerouslySetInnerHTML`, `mark_safe` / `Markup` / `| safe`, raw Markdown-to-HTML renderers, SQL strings, shell commands, or `eval`/`exec` without escaping, sanitizing, or parameterizing.
- **System-prompt and cross-tenant PII leakage**: secrets, internal rules, or other users' embeddings returned when vector stores lack `tenant_id`/`user_id` filters, caches aren't scoped per tenant, or verbose tool errors reflect prompt context.
- **Token and cost abuse limits**: unauthenticated or unthrottled AI endpoints, missing `max_tokens`/input-size caps, or unlimited agent loop iterations that allow credit exhaustion.

Kills it: read-only allowlisted tools that enforce caller ownership/tenancy inside the tool backend, HTML/Markdown sanitizers (or framework auto-escaping) on rendered output, parameterized queries instead of generated raw SQL, and authenticated rate-limited routes with bounded `max_tokens`.
