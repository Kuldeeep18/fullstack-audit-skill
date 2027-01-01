# Node.js backends (Express, Fastify, NestJS, Hono, Koa)

## Authentication and authorization
- **Middleware order:** in Express, `app.use(auth)` registered after a route doesn't protect that route. Routers mounted before the auth middleware are public. List every `app.use`/`router.use` in order, then every route, and mark which ones the auth runs before.
- **Per-route auth:** `router.get('/x', requireAuth, handler)` on some routes but not on siblings. Compare every method on each resource.
- **Ownership:** handlers that look up by `req.params.id` without also filtering by `req.user.id` (or tenant). Check update, delete, export and download routes, not just reads.
- **Role checks:** `req.body.role`, `req.headers['x-role']`, a decoded-but-unverified JWT, or a cookie the client can edit used for authorization.
- **NestJS:** controllers or handlers without `@UseGuards`, a global guard with `@Public()` on sensitive routes, `ValidationPipe` without `whitelist: true` / `forbidNonWhitelisted` (mass assignment through DTOs).
- **Fastify:** `preHandler`/`onRequest` hooks registered in an encapsulated plugin don't apply outside it.

## JWT and sessions
- `jwt.decode()` where `jwt.verify()` is needed; `verify` without `algorithms: [...]`; secret hard-coded or a short string; `ignoreExpiration: true`; very long `expiresIn`; no way to revoke.
- `express-session`/`cookie-session`: hard-coded `secret`; cookie options missing `httpOnly`, `secure`, `sameSite`; session not regenerated on login (`req.session.regenerate`).
- Passport: `failureRedirect` loops, `serializeUser` storing the whole user object (stale roles).

## Injection
- **SQL:** template literals or `+` in `db.query`, `pool.query`, `sequelize.query` (safe only with `replacements`/`bind`), `knex.raw` (safe only with `?` bindings), Prisma `$queryRawUnsafe`/`$executeRawUnsafe` (`$queryRaw` tagged templates are safe), TypeORM `query()` with interpolation, `.orderBy(req.query.sort)` without an allowlist.
- **NoSQL (Mongo/Mongoose):** `Model.find(req.body)`, `findOne({ email: req.body.email, password: req.body.password })` where body values can be objects (`{"$ne": null}`), `$where`, `$expr` with user input. The default Express query parser (`qs`) turns `?x[$gt]=` into objects. Defense: schema validation forcing strings, `mongo-sanitize`, Mongoose `sanitizeFilter`.
- **Command:** `child_process.exec/execSync` with any user input; `spawn` with `shell: true`; user-controlled arguments that start with `-` (option injection) even without a shell.
- **Code:** `eval`, `new Function`, `vm` (not a security boundary), `require(userPath)`.
- **Templates:** `res.render(userControlledTemplateName)`, `ejs.render(userString)`, Handlebars/Pug compile of user strings.

## Files
- `res.sendFile(path.join(dir, req.query.file))` without `root` option or a resolve + `startsWith(dir + path.sep)` containment check. `res.download` the same.
- `express.static` serving the project root, `.env`, or `uploads/` with user HTML/SVG from the app origin.
- `multer`: `file.originalname` used in the stored path; type checked by `file.mimetype` (client-supplied); no `limits.fileSize`.
- Zip extraction (`adm-zip`, `unzipper`) without per-entry path checks.

## Outbound requests (SSRF)
- `axios/fetch/got/request(userUrl)` in URL preview, webhook test, import, or proxy features. Check allowlists, redirect following (`maxRedirects`), and DNS resolution timing.

## Misconfiguration
- `cors({ origin: true, credentials: true })` or a callback that always returns true: any site can read authenticated responses. `origin: '*'` with credentials is rejected by browsers, but reflected origins are not.
- Error handler sending `err.stack` or raw DB errors to clients in production.
- `app.set('trust proxy', true)` combined with IP-based rate limits (spoofable `X-Forwarded-For`).
- `helmet` absent: Low, context only.
- Body parser with no size limit on public endpoints, or `extended: true` parsing deeply nested objects.
- `NODE_TLS_REJECT_UNAUTHORIZED=0` or `rejectUnauthorized: false` in production code.

## Webhooks
- Stripe/GitHub/Shopify signature verification needs the **raw body**. If `express.json()` runs globally first, the signature check usually fails, and a common "fix" was disabling it. Look for `constructEvent` wrapped in a try/catch that ignores the error, or verification behind an env flag.
- Timing-unsafe comparison of HMACs (`===` instead of `crypto.timingSafeEqual`): Low on its own.

## Prototype pollution
- Custom deep merge / `lodash.merge` (old versions) / `set(obj, userPath, value)` with keys from `req.body` or query. Needs a gadget, for example a later `if (user.isAdmin)` reading an inherited property.

## Frontend-facing bugs owned by the backend
- Inconsistent error shapes (`{error}` vs `{message}`) that crash the client's error handling.
- Missing CORS preflight handling for PUT/DELETE causing "works in Postman, fails in browser".
- Returning 200 with an error body, so the frontend shows success.

## Hono

- **Middleware order:** `app.use('/api/*', auth)` only guards that path prefix, and middleware registered after a route does not guard it. Check mounted sub apps and sibling routes for the same gap.
- **CORS reflection:** `cors({ origin: (origin) => origin, credentials: true })`, or an origin function that echoes the request origin without an allowlist, lets any site read authenticated responses. Plain `cors()` allows `*`, so flag it where credentials or sensitive data are involved rather than on a public read only API.
- **Raw HTML:** `c.html(userInput)`, `raw(userInput)` inside an `html` template, or JSX `dangerouslySetInnerHTML` with user data. Values interpolated into an `html` template are escaped, so the finding needs the raw bypass or an unescaped string response.
- **Context trust:** identity taken from `c.req.header('x-user-id')`, a query value, or an unsigned cookie without session or token verification in middleware. `c.set('user', ...)` only helps when an earlier middleware verified it.
- **Body and errors:** `c.req.json()` or `c.req.parseBody()` on public routes with no size limit at the runtime or proxy layer, and `app.onError` returning `err.message` or a stack trace to clients.

## Koa

- **Middleware order:** auth registered after `router.routes()` does not protect those routes, and an error handler only catches errors from middleware registered after it. A missing `await next()` can also stop downstream middleware from running at all.
- **Proxy trust:** `app.proxy = true` without a trusted proxy in front makes `ctx.ip`, `ctx.protocol`, and `ctx.host` spoofable through forwarded headers. That matters for IP rate limits, secure cookie decisions, and absolute redirects.
- **Cookies:** `ctx.cookies.set(...)` for session data without `httpOnly`, `secure`, and `sameSite`. With `signed: true`, check `app.keys` for weak or default values and for old keys kept after rotation.
- **Body parser:** `koa-bodyparser` or `@koa/bodyparser` with no `jsonLimit` or `formLimit` on public routes, or `enableTypes` wider than the API needs. Multipart uploads through `@koa/multer` need the same stored name and size checks as Express.
- **Errors, redirects, and HTML:** error handling that sends `err.stack` to clients, `ctx.redirect(userUrl)` with no allowlist, and `ctx.body = userHtml` served as HTML.

## Common false positives
- Parameterized queries (`?`, `$1`) even when the SQL string is built with template literals for static parts only.
- `exec` with a constant command string.
- Auth missing on routes that are deliberately public (health checks, public product listings); confirm the data is meant to be public.
- Hono `html` templates without `raw(...)`, and JSX that escapes user values, are not XSS on their own.
- Koa `app.proxy = true` behind a trusted proxy that strips client forwarded headers, and Hono `cors()` on a public read only API with no credentials.
