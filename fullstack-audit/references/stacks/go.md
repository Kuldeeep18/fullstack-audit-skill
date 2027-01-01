# Go backends (net/http, Gin, Echo, Fiber, chi)

## Authentication and authorization
- **Start at the server.** Follow `main` (often under `cmd/`) into the router setup, middleware, handlers and service layer. Mark intentionally public routes such as login and health checks. For each protected method, trace where the principal comes from and where a failed check stops execution.
- **net/http.** Check the handler actually passed to `http.Server` or `ListenAndServe`. A wrapper around one mux doesn't cover a second listener. A nil handler uses `http.DefaultServeMux`. Check method handling on plain paths and Go 1.22+ patterns such as `GET /orders/{id}` (GET also matches HEAD). Return after `http.Error`.
- **Gin.** Compare `r.Group("/admin", requireAdmin)` with routes registered directly on `r`. Check when `Use` runs relative to group creation and registration. On denial, abort the chain and return from the middleware. A bare return can leave later handlers in the chain.
- **Echo.** Check `e.Pre` before routing, `e.Use`, `group.Use` and per-route middleware. Review skipper predicates and make sure a rejected request never reaches `next(c)`. A route on `e` can share a group's URL prefix without inheriting its guards.
- **Fiber.** Read registrations in order. Check prefix matching, group handlers, and every path that calls `c.Next()`. A guard registered after a handler that ends the request won't run for it.
- **chi.** Follow `Use` on the parent router, `Route`, `Group`, `With` and mounted handlers. `r.With(requireAdmin).Get(...)` covers that registration. Check sibling writes and exports separately.
- **Roles and ownership (IDOR).** A valid session establishes identity. Verify the role for administrative actions and scope each object lookup to the caller's tenant or owner. For example, compare `WHERE id = $1` with `WHERE id = $1 AND tenant_id = $2` where the tenant comes from verified context. Check rows affected on updates and deletes. Never take the caller's role from a body field or an untrusted header.

## JWT and sessions
- With `golang-jwt/jwt`, check `Parse` or `ParseWithClaims` for an expected algorithm bound to the key, e.g. `jwt.WithValidMethods([]string{"RS256"})`. Inspect the key callback and parser options together. Reject errors and invalid tokens, require the expected issuer, audience and expiry, and never authorize from `ParseUnverified` alone.
- Check cookie integrity, `Secure`, `HttpOnly`, `SameSite`, scope and lifetime. Rotate session IDs at login and privilege changes and invalidate sessions on logout. For cookie-authenticated writes check CSRF tokens or a verified origin policy, including form submissions.

## Input validation
- **Request boundaries.** Trace `PathValue`, `chi.URLParam`, `c.Param` or Fiber's `c.Params`, query strings, headers and forms. Check duplicate values, conversion errors, ranges and length limits. `FormValue` merges sources and ignores parse errors. Keep verified identity separate from bound fields.
- **JSON.** Cap the body before parsing (e.g. `http.MaxBytesReader`). Decode into a request-specific struct. Reject malformed data before using partially populated fields. For strict APIs use `DisallowUnknownFields` and check that a second decode returns `io.EOF`. Review duplicate keys and custom `UnmarshalJSON` methods. Avoid decoding untrusted `gob` streams.
- **Binding.** Inspect Gin's `ShouldBindJSON` error and `binding` tags. Echo's `Bind` can overwrite fields from earlier sources. Check explicit validation with the configured validator. In Fiber check the installed version's binding API (`BodyParser` in v2 or `Bind` in v3). Verify that `go-playground/validator` rules actually run. Map allowed fields to the model explicitly.

## Injection
- **SQL.** Follow `fmt.Sprintf` and concatenation into `Query`, `QueryRow`, `Exec` and their context variants. Preparing an already formatted query preserves the interpolation. Bind values using the driver's placeholders and map sort columns or table names to a fixed allowlist.
- **HTML.** `text/template` emits values without contextual HTML escaping. If `Execute(w, data)` writes user data into an HTML response, use `html/template` with trusted template source. Review casts to `template.HTML`, `JS` and `URL` separately.

## Files
- `filepath.Join(base, name)` cleans a path but doesn't enforce containment. Trace request values to opens, downloads and archive extraction. Check `filepath.IsLocal` for lexical containment and account for symlinks and races. Prefer rooted operations such as `os.OpenRoot` on Go 1.24+.
- Limit total upload size before multipart parsing. The memory threshold of `ParseMultipartForm` allows spill to disk. Generate storage names, verify content independently of the supplied MIME type, and serve untrusted files outside the application origin.

## Outbound requests and redirects
- **SSRF.** Follow preview, proxy and webhook URLs to `http.Get` or `Client.Do`. Check allowed schemes and destinations, addresses at dial time, every redirect, timeouts and response size limits.
- **Open redirects.** Check login return URLs passed to `http.Redirect` or framework helpers. Prefer known route names. A leading slash alone still accepts a network-path reference such as `//example.org`.

## Misconfiguration
- Review production recovery and error handlers for raw database errors, stack traces and request credentials in responses or logs.
- Check CORS origin reflection with credentials and the actual preflight policy. Browsers reject a literal wildcard origin with credentials. CORS alone doesn't prevent CSRF.
- Verify rate limits on login, reset and costly endpoints. Check whether proxy headers are trusted only from known proxies and whether limits hold across replicas.

## Common false positives
- A missing group guard in one file can be enforced by an outer handler, gateway or service. Verify the deployed entry point and whether the route is meant to be public.
- Formatting a log message or a bound parameter leaves the SQL structure intact. Trace the query argument separately.
- Plain-text mail templates, constant asset paths and filenames selected from a closed map need different treatment from browser HTML and user-chosen filesystem paths.
- A key callback can delegate algorithm enforcement to a configured parser. Check both before reporting.
