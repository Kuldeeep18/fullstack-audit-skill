# ASP.NET Core (MVC, Web API, Minimal APIs, Razor Pages, Blazor)

## Authentication and authorization
- **`[AllowAnonymous]` overrides:** a class-level `[Authorize]` (or global fallback policy) is bypassed by `[AllowAnonymous]` on an individual action, Minimal API endpoint (`.AllowAnonymous()`), or Razor Page. Verify every anonymous route is deliberately public and never mutates privileged state or returns PII.
- **Missing `[Authorize]`:** controllers, actions, and Minimal API handlers (`app.MapGet`/`MapPost`/etc.) without `[Authorize]` or `.RequireAuthorization()` are public unless a global `FallbackPolicy` is configured in `Program.cs`. Compare every HTTP method on each resource.
- **Policy / role enforcement:** check `[Authorize(Roles = "Admin")]` and custom `AuthorizationHandler` implementations for missing role claims, client-controlled role values (headers/body), or handlers that call `context.Succeed(requirement)` without checking ownership/tenant.
- **Ownership (IDOR):** actions accepting `id` / `userId` / `tenantId` from route, query, or body must filter queries by `User.FindFirstValue(ClaimTypes.NameIdentifier)` (or tenant claim), not just require login. Check `PUT`, `PATCH`, `DELETE`, export, and download endpoints.
- **Middleware order (`Program.cs`):** `app.UseAuthentication()` must run before `app.UseAuthorization()`, and both must run before `app.MapControllers()` / Minimal API endpoints / SignalR hubs. Calling `UseAuthorization()` before `UseAuthentication()` causes authenticated requests to fail or fall back to wrong schemes.

## Over-posting / mass assignment
- Binding EF Core entity types directly in MVC/API actions (`public IActionResult Update(User user)`) or Minimal API delegates lets attackers set privileged columns such as `IsAdmin`, `Role`, `Balance`, or `OwnerId`.
- **Defenses:** bind explicit request DTOs containing only allowed fields, or enforce `[Bind("Name,Email")]` / `[BindNever]` on server-owned properties. Also watch `TryUpdateModelAsync` without an explicit property allowlist.

## JWT and sessions / cookies
- **Weak JWT validation:** `TokenValidationParameters` with `ValidateIssuerSigningKey = false`, `ValidateIssuer = false`, `ValidateAudience = false`, or `ValidateLifetime = false`; hard-coded symmetric signing keys (`SymmetricSecurityKey`) committed in source or `appsettings.json`.
- **Cookie auth:** missing `HttpOnly = true`, `CookieSecurePolicy.Always`, or `SameSiteMode.Lax`/`Strict` on session or auth cookies; `ExpireTimeSpan` excessively long without sliding revocation/refresh controls.
- **ASP.NET Core Identity:** weakened password rules, disabled lockout on failed logins, account enumeration in password reset/login messages, or returning raw Identity error details to unauthenticated callers.

## Injection
- **SQL (EF Core / ADO.NET):**
  - `FromSqlRaw($"SELECT ... {userInput}")`, `ExecuteSqlRaw($"...")`, or string concatenation (`+`) into `FromSqlRaw` / `SqlCommand` / Dapper `QueryAsync` without parameters.
  - Safe alternatives: `FromSqlInterpolated($"...")` / `FromSql($"...")` (EF Core parameterizes interpolated arguments) or explicit `SqlParameter` / `@param` bindings.
- **XSS (Razor / Blazor):**
  - `@Html.Raw(value)` in `.cshtml` views, `new HtmlString(...)`, or `(MarkupString)value` in Blazor with attacker-influenced input (stored comments, query params, third-party APIs).
  - Unvalidated URLs in `href`/`src` (allowing `javascript:`) or redirecting to unvalidated `returnUrl` (use `LocalRedirect()` / `Url.IsLocalUrl()`).
- **Command / template / deserialization:** `Process.Start` with `UseShellExecute = true` or unsanitized arguments; `BinaryFormatter` (unsafe deserialization); `TypeNameHandling.All`/`Auto` in `Newtonsoft.Json`.

## CSRF and CORS
- **`[IgnoreAntiforgeryToken]`** on state-changing MVC actions or Razor Pages that use cookie authentication removes CSRF protection. Verify the endpoint is strictly token/bearer-authenticated (not cookies).
- **CORS:** `AllowAnyOrigin()` combined with `AllowCredentials()` (or `SetIsOriginAllowed(_ => true).AllowCredentials()`) lets any website make credentialed cross-origin requests and read responses. Confirm an explicit allowlist via `WithOrigins(...)`.

## Files and outbound requests (SSRF)
- Serving or saving uploads using raw `IFormFile.FileName` or `Path.Combine(uploadDir, userPath)` without resolving via `Path.GetFullPath(...)` and verifying the result starts with the base directory plus `Path.DirectorySeparatorChar`.
- `HttpClient.GetAsync(userUrl)` / `SendAsync` on user-supplied URLs (webhooks, link previews, imports) without scheme/host allowlists, redirect restrictions, and private-IP blocking.

## Misconfiguration
- `app.UseDeveloperExceptionPage()` enabled outside `app.Environment.IsDevelopment()`.
- Secrets in `appsettings.json` / `appsettings.Production.json` or committed `launchSettings.json`.
- Missing HTTPS redirection / HSTS in production, or disabled TLS certificate validation (`ServerCertificateCustomValidationCallback = (_, _, _, _) => true`).
- Missing rate limiting (`app.UseRateLimiter()` / `[EnableRateLimiting]`) on login, OTP, password reset, and LLM/costly endpoints.

## Frontend-facing bugs owned by the backend
- Returning `ProblemDetails` or plain strings inconsistently across controllers and Minimal APIs, breaking client error parsing.
- Missing CORS `WithMethods`/`WithHeaders` or preflight handling for `PUT`/`DELETE`/`Authorization` headers.
- Returning `200 OK` with `{ "error": ... }` payloads so frontend fetch checks treat failures as successes.

## Common false positives
- `FromSqlInterpolated($"SELECT * FROM Users WHERE Id = {id}")` and EF Core 7+ `FromSql($"...")` are parameterized and safe (do not confuse with `FromSqlRaw($"...")`).
- `[AllowAnonymous]` on `/health`, `/login`, `/register`, or intentionally public read endpoints (still verify rate limiting and no unintended PII exposure).
- `Html.Raw(...)` rendering compile-time constants or output already processed by a strict HTML sanitizer (e.g., HtmlSanitizer).
- Controller actions missing `[Authorize]` when `Program.cs` enforces a global `FallbackPolicy` requiring authenticated users (unless overridden by `[AllowAnonymous]`).
