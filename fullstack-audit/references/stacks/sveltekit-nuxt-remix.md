# SvelteKit, Nuxt and Remix (React Router framework mode)

All three run the same file on the server and in the browser, so most traps are about which side code and data actually end up on. Read every server entry point first: SvelteKit `+page.server.ts` / `+layout.server.ts` / `+server.ts` and `src/hooks.server.ts`, Nuxt `server/api/`, `server/routes/` and `server/middleware/`, Remix `loader` / `action` exports in `app/routes/`. A loader or `load` function is a public GET endpoint and an action is a public POST endpoint, whether or not the page links to them.

## Authentication and authorization
- **Layout checks don't protect endpoints:** auth checked in a SvelteKit `+layout.server.ts`, a Nuxt route middleware (`middleware/auth.ts`), or a Remix parent route loader does not run for sibling `+server.ts` endpoints, `server/api/` handlers, or resource routes (loader/action with no component). List every endpoint and mark where its own check is.
- **Page guards are not API guards:** Nuxt `definePageMeta({ middleware: 'auth' })` and client-side redirects only hide the page. The `server/api/` handler behind it still answers direct requests.
- **Hooks/middleware scope:** SvelteKit `hooks.server.ts` `handle` and Nuxt `server/middleware/` run for everything, which makes them the right place for session loading, but check the early returns: paths skipped for assets, health checks or webhooks are skipped for auth too.
- **Ownership:** loaders/actions/handlers that fetch by `params.id` without also filtering by the session user (or tenant). Check the action and the `+server.ts` DELETE/PUT, not just the page load.
- **Trusting `locals` / `event.context`:** values set by hooks from a cookie or header without verifying them (unsigned session cookie, `x-user-id` header) are attacker-controlled.
- **Remix nested routes:** a child loader runs even when the parent loader redirected or threw for an unauthenticated user, if the child doesn't check itself. Parent and child loaders also run in parallel, so the child cannot rely on the parent having authorized first.

## Server-only code and secrets
- **SvelteKit:** `$lib/server/` and `$env/static/private` / `$env/dynamic/private` must never be imported from a `.svelte` file or a universal `+page.ts` load. The build normally errors, so a hit means someone worked around it. Anything returned from `load` is serialized to the browser: returning a whole DB row leaks its extra columns.
- **Nuxt:** `runtimeConfig` keys are server-only, `runtimeConfig.public` is shipped to the client. A secret-looking key under `public:` is a leak. `useRuntimeConfig()` called in a component only sees `public`, so a secret read there is either empty or was moved into `public` to "fix" it.
- **Remix:** `.server.ts` modules stay off the client; a plain `.ts` util imported by both a loader and a component ships its contents, including any hard-coded key. Everything returned from a `loader` (via `json()` / `data()`) is visible in the page payload, so strip password hashes, tokens and internal flags before returning.
- **Env prefixes:** `PUBLIC_` (SvelteKit), `NUXT_PUBLIC_` and `VITE_` values are public by design. A secret renamed to fit the prefix is still a secret.

## Forms, actions and CSRF
- **SvelteKit form actions** get origin checking by default. `kit.csrf.checkOrigin: false` in `svelte.config.js` (or a wide `trustedOrigins`) removes it. `+server.ts` endpoints with cookie auth never had it: check for an origin or token check on state-changing handlers.
- **Nuxt `server/api/` handlers** have no built-in CSRF token. Cookie-authenticated POST/PUT/DELETE handlers need an origin check or a token; `routeRules` CORS settings do not provide one.
- **Remix actions** also have no built-in CSRF token. Same check, especially for actions that only read `formData` and act on the session cookie.
- **Validation:** actions/handlers that pass `formData` / `readBody(event)` / `request.formData()` straight into a model create/update (mass assignment of `role`, `ownerId`, `price`). Look for a schema (zod/valibot) or an explicit field pick-list.
- **Method confusion:** a SvelteKit `+server.ts` exporting only `GET` that still mutates, a Nuxt handler without a method suffix (`users.ts` answers every method, `users.get.ts` only GET), a Remix `loader` that writes.

## XSS and raw HTML
- Svelte `{@html value}` and Vue `v-html="value"` render unsanitized HTML. Safe only if the value is sanitized on the final HTML (DOMPurify) or is fully static.
- Remix/React `dangerouslySetInnerHTML` and `__html` in `meta`/`links` exports, same rule.
- User URLs in `href`/`src` (`javascript:` scheme), including URLs stored in the DB and rendered later.
- Markdown rendered with raw HTML enabled (`rehype-raw`, `marked` without sanitizing) in any of the three.

## Sessions and cookies
- Remix `createCookieSessionStorage` / `createCookie`: hard-coded `secrets`, cookie options missing `httpOnly`, `secure`, `sameSite`. An unsigned cookie (`createCookie` without `secrets`) holding a user id or role is forgeable.
- SvelteKit `cookies.set(...)` without `path: '/'` (cookie silently scoped to the current route) or with `httpOnly: false` on the session cookie. Session id not rotated on login.
- Nuxt `useCookie` / h3 `setCookie` with the same missing flags; auth state kept in `useState` or `localStorage` instead of an httpOnly cookie.
- Long-lived sessions with no server-side revocation, in all three.

## Injection, SSRF, files and redirects
- The usual Node traps apply inside loaders/actions/handlers: SQL template interpolation, `child_process` with user input, server-side `fetch(userUrl)` in a loader (SSRF, including cloud metadata), file paths built from `params`.
- Uploads in form actions / `readMultipartFormData` (Nuxt) / `unstable_parseMultipartFormData` (Remix): type checked by client-supplied MIME, original filename used in the stored path, no size limit.
- Open redirect after login or form submit: `redirect(formData.get('next'))`, SvelteKit `redirect(303, url.searchParams.get('next'))`, Nuxt `sendRedirect(event, query.next)`. Allowlist relative paths.
- `error()` / thrown `Response` bodies that echo DB errors or stack traces to the client.

## Misconfiguration
- Nuxt `routeRules` with `cors: true` plus credentialed requests, or `headers` that widen `Access-Control-Allow-Origin` to `*` on API routes.
- SvelteKit adapter or `prerender` settings that prerender a page whose `load` returns per-user data: the first visitor's data gets baked into static HTML for everyone.
- Remix `entry.server` / SvelteKit `handleError` returning raw error messages in production.
- Source maps or `.env` files served from `static/` (SvelteKit) or `public/` (Nuxt/Remix): everything in those folders is public.

## Common false positives
- `{@html}` / `v-html` with a constant string or DOMPurify-sanitized output.
- `runtimeConfig.public` holding a publishable/anon key that is meant to be public (Supabase anon key, Stripe publishable key); the protection is meant to be RLS or key restrictions.
- Auth missing on a loader/handler for deliberately public data (blog posts, product listings); confirm the data is meant to be public and the action side is still guarded.
- `checkOrigin: false` where the app uses bearer-token auth instead of cookies, so there is no ambient credential to forge.
- A `.server.ts` import in a loader/action file: that is exactly where it belongs.
