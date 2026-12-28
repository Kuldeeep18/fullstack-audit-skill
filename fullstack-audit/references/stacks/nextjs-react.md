# Next.js, React and SPA frameworks (Vue, Angular, Svelte)

## Next.js: server-side traps
- **Server Actions are public POST endpoints.** Any function in a `"use server"` file or marked `"use server"` can be called directly with crafted arguments, whatever page renders it. Each action needs its own authentication and authorization check inside the function. A protected page around it is not protection.
- **Route handlers** (`app/**/route.ts`, `pages/api/**`): check each exported method (GET, POST, PATCH, DELETE) separately for auth and ownership checks.
- **Middleware-only auth is fragile.** Check the `matcher` config: paths it doesn't match are unprotected. Static file and API paths are often excluded by the default matcher pattern. Next.js versions before 15.2.3 / 14.2.25 / 13.5.9 / 12.3.5 let the `x-middleware-subrequest` header skip middleware (CVE-2025-29927). Check `package.json`/lockfile when auth lives only in middleware.
- **Data passed to Client Components is serialized into the page HTML.** A Server Component that passes a whole user or DB record as props leaks every field (password hashes, emails, internal flags) to the browser. The same applies to `getServerSideProps`/`getStaticProps` return values in the Pages Router.
- **Env vars:** anything prefixed `NEXT_PUBLIC_` is inlined into the client bundle. Private keys there are exposed. Server modules imported into client components can drag secrets along; the `server-only` package prevents this, so its absence in modules that read secrets is a lead.
- **Caching personalized data:** `fetch` caching, `unstable_cache`, `"use cache"`, `revalidate` or a CDN `Cache-Control: public` on routes that read cookies/session can serve one user's data to another. Check that authenticated responses are dynamic or keyed per user.
- **`redirect(userInput)`** or `NextResponse.redirect(new URL(param, req.url))` with an absolute user URL is an open redirect.
- **Image optimizer:** `images.remotePatterns` / `domains` with broad wildcards lets anyone use your server to fetch and resize arbitrary hosts (abuse, sometimes SSRF). Setting `images.dangerouslyAllowSVG: true` without `contentDispositionType: 'attachment'` and a strict `contentSecurityPolicy` (e.g. `"default-src 'self'; script-src 'none'; sandbox;"`) allows attackers to serve active inline SVGs (stored XSS) through `/_next/image`.
- **Server Actions `allowedOrigins`:** `experimental.serverActions.allowedOrigins` (or `serverActions.allowedOrigins`) containing `'*'` or overly broad wildcard host patterns weakens Next.js's built-in Server Action CSRF origin defense.
- **Rewrites/proxies** to a host built from user input.
- **`headers()`/`cookies()` trust:** `x-forwarded-for`, `host` and similar headers are attacker-controlled unless your platform overwrites them; don't use them for auth decisions or reset links.

## React (any framework)
- **XSS escape hatches:** `dangerouslySetInnerHTML`, markdown renderers with raw HTML enabled (`rehype-raw`, `html: true`), `href`/`src` from user data (`javascript:` URLs; React versions differ in how they handle them, so verify the installed version's behavior rather than assuming), `ref.current.innerHTML`.
- **Client-side guards** (`if (!user.isAdmin) return null`) protect nothing. The finding is on the API that doesn't check.
- **Tokens in `localStorage`** raise any XSS to account takeover; note it as context.
- **Third-party scripts** on login/payment pages have full page access.

## Vue / Nuxt
- `v-html` with user data; `:href` with user URLs.
- Nuxt server routes (`server/api/**`): same auth/ownership checks as any API. `runtimeConfig.public` is exposed to the client; secrets belong in non-public `runtimeConfig`.
- `useFetch`/`useAsyncData` payloads are serialized into HTML: same over-fetching issue as Next.js.

## Angular
- `bypassSecurityTrustHtml/Url/ResourceUrl/Script` with user data.
- `innerHTML` binding is sanitized by default; direct DOM access through `ElementRef.nativeElement.innerHTML` is not.

## Svelte / SvelteKit
- `{@html}` with user data.
- `+page.server.ts` `load` returning whole records; form `actions` need their own auth checks (same as Server Actions).
- `$env/static/public` and `PUBLIC_` vars are client-visible.

## Frontend bug hot spots
- Hydration errors: `Date.now()`, `new Date().toLocaleString()`, `Math.random()`, `window`/`localStorage` access during server render, invalid HTML nesting (`<div>` inside `<p>`).
- `useEffect` without cleanup (listeners, intervals, subscriptions, `AbortController` for fetches).
- Stale closures in handlers and intervals; missing dependencies.
- `key={index}` on lists that reorder or delete.
- Error boundaries: missing `error.tsx` / `not-found.tsx` in App Router segments, so one throw blanks the whole page.
- Loading UI: `loading.tsx` or Suspense fallbacks missing on slow server data, so navigation looks frozen.
- Forms with Server Actions: `useFormStatus` not used, so the button stays enabled and double-submits.

## Common false positives
- `dangerouslyAllowSVG: true` paired with `contentDispositionType: 'attachment'` and a strict `contentSecurityPolicy: "default-src 'self'; script-src 'none'; sandbox;"` on `images` in `next.config.*`.
- `dangerouslySetInnerHTML` with a constant string or output of a sanitizer you've verified (DOMPurify on the final HTML).
- `NEXT_PUBLIC_SUPABASE_ANON_KEY`, `NEXT_PUBLIC_FIREBASE_API_KEY`, Stripe `pk_`: designed to be public.
- JSX text interpolation `{userInput}`: React escapes it.
