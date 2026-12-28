# Frontend Bug Checklist

Frontend bugs are what a real user hits. Prove each one in a rendered browser when the app runs; a passing build is not evidence that the UI works.

## Contents
1. Required rendered checks
2. Define the flow under test
3. Functional and state bugs
4. Error, empty and loading states
5. Forms
6. Responsive and touch
7. Accessibility
8. Performance basics
9. Framework-specific bugs
10. Interaction recipes (Playwright)

---

## 1. Required rendered checks (per route, per viewport)

`scripts/browser_check.mjs` automates most of these. Confirm the rest by hand.

| Check | Pass when |
|---|---|
| Page identity | URL and title match the intended page (not a login redirect or 404 you didn't expect) |
| Not blank | Body has meaningful text or content, not an empty shell or a spinner that never ends |
| No framework overlay | No Next.js, Vite or Webpack error overlay, no React error boundary fallback |
| Console health | No uncaught exceptions; each console error is explained or reported |
| Network health | No failed requests or unexpected 4xx/5xx for the app's own resources and APIs |
| Screenshot evidence | You looked at desktop and mobile screenshots and they support your claims |
| Interaction proof | At least one target-flow interaction was performed and the resulting state checked |

Use a desktop viewport (about 1366x768) and a mobile one (about 390x844) at minimum.

## 2. Define the flow under test

Before testing, write one line per flow: `entry route -> user action -> expected result`. For a general smoke test: `app loads -> first meaningful screen renders -> primary controls respond without runtime errors`. Infer the important flows from routes, nav links and the README: sign-up, login, the main create/edit form, list and detail pages, search, checkout or payment, settings, logout.

## 3. Functional and state bugs
- Buttons and links that do nothing, point to a 404, or navigate to the wrong place.
- State not updating after an action until a refresh (stale cache, missing invalidation).
- Data from one user or one item bleeding into another (shared module-level state, wrong cache key).
- Back/forward navigation breaking state, losing a form, or re-submitting.
- Deep links and refresh on a client-side route returning 404 (missing SPA fallback).
- Logout that leaves private data visible or still usable via back button.
- Date/time and number formatting wrong across time zones and locales.
- Race conditions: a slow earlier response overwriting a newer one (search-as-you-type is the classic).

## 4. Error, empty and loading states
- Failed API calls: does the UI show an error with a way to retry, or spin forever or crash?
- Per-status handling: 401 should lead to login, 403 to a permission message, 404 to a not-found state, 429 to a rate-limit message, 500 to a generic error.
- Empty states: no items, no results, new account with no data.
- Loading states for initial load, pagination and refresh; no layout jump when data arrives.
- One failing widget must not blank the whole page (error boundaries around independent sections).
- Unhandled promise rejections (`fetch().then()` with no `catch`, `async` handlers without `try`) show up as console errors.

## 5. Forms
- Empty submit, whitespace-only, very long input (10,000 characters), emoji and non-Latin text, leading or trailing spaces in email.
- Double-click submit: the button should disable while the request is in flight, otherwise duplicate orders or records.
- Validation errors shown inline next to the field, input preserved after an error.
- Client-only validation (the server accepts what the UI blocks): a security issue when it guards money, roles or limits; a data quality bug otherwise.
- Enter key submits; password managers and autofill work (`autocomplete` attributes, correct `type`).
- File inputs: size and type feedback, behavior on cancel.

## 6. Responsive and touch
- Horizontal scrolling at 390px wide: find the element whose right edge exceeds the viewport (fixed widths, long unbroken strings, tables, `100vw` plus padding).
- Text clipped or overlapping; fixed headers covering content or anchors; modals taller than the viewport with no scroll.
- Missing `<meta name="viewport" content="width=device-width, initial-scale=1">`.
- Touch targets: at least 24x24 CSS px (WCAG 2.2 AA), ideally 44x44.
- Hover-only menus or tooltips unusable on touch.
- Custom sliders, drag surfaces and carousels: mouse-only handlers, no `touch-action`, drag state not cleared on `pointercancel`.

## 7. Accessibility (WCAG 2.2 AA on key flows)
- Images without `alt` (decorative ones should have `alt=""`).
- Icon-only buttons and links with no accessible name (`aria-label` or visible text).
- Inputs without an associated `<label>` (placeholder is not a label).
- Clickable `div`/`span` without a role, tab stop and keyboard handler.
- Keyboard: can you complete the main flow with Tab, Shift+Tab, Enter, Space and Escape? Visible focus indicator? Focus trapped inside open modals and returned after close?
- Contrast below 4.5:1 for body text (3:1 for large text and UI components).
- Missing `lang` on `<html>`, missing or multiple `<h1>`, skipped heading levels, missing landmarks.
- Errors announced only by color; form errors not linked to fields (`aria-describedby`).
- Motion without a `prefers-reduced-motion` alternative.

## 8. Performance basics
- Largest images served at full resolution to mobile, no lazy loading below the fold, no width and height (layout shift).
- Huge JavaScript bundles from importing a whole library for one function.
- Re-render storms: typing in one input re-rendering a big list.
- Memory leaks: listeners, intervals, sockets and subscriptions not cleaned up when components unmount (grows with navigation).
- Report performance as a bug only with a visible effect or a measurement (Lighthouse, a trace, a timing), not as a guess.

## 9. Framework-specific bugs
**React / Next.js**
- `useEffect` with missing dependencies (stale values) or without cleanup.
- Keys from array index on lists that reorder, filter or delete (wrong item updated).
- Hydration mismatches: `Date.now()`, `Math.random()`, `window` or locale formatting during server render.
- Setting state after unmount; state updates in render.
- Client components importing server-only code; secrets in `NEXT_PUBLIC_*`.
- `next/image` without sizes on responsive layouts; `<a>` instead of `Link` causing full reloads (minor).

**Vue**: mutating props, losing reactivity by destructuring reactive objects, `v-if` with `v-for` on one element, missing `key`.

**Angular**: subscriptions never unsubscribed, change detection not triggered by mutations outside the zone.

**Svelte / SvelteKit**
- `$effect` or `onMount` registering listeners, intervals, or subscriptions without returning a cleanup function.
- Unkeyed `{#each}` blocks (`{#each items as item}` instead of `(item.id)`) causing stale DOM/state reuse on reorder, filter, or delete.
- Module-level `writable()` stores shared across SSR requests, leaking one user's state to another.
- Progressive-enhancement forms (`use:enhance`) without pending/disabled submit state, allowing double submission.

**Nuxt**
- `useFetch` / `useAsyncData` key collisions returning stale or wrong-entity data across dynamic route params.
- Module-level shared state instead of SSR-safe `useState()`, leaking state across requests.
- Hydration mismatches from `v-if` or browser-only globals (`window`, `localStorage`) outside `<ClientOnly>`.

**Remix / React Router**
- Forms missing `useNavigation().state` pending checks to disable submit buttons during submission.
- `useFetcher` race conditions or missing/stale error handling when multiple fetchers run concurrently.
- Client loaders or optimistic UI not rolling back when an `action` returns an error.

**Plain JS / jQuery**: event handlers bound twice after re-render, globals clobbered, `innerHTML` rebuilds losing focus and listeners.

## 10. Interaction recipes (Playwright, run outside the repo)

```js
// Failed API: does the UI recover?
await page.route('**/api/**', r => r.abort());           // or r.fulfill({ status: 500, body: '{}' })
await page.goto(url); await page.screenshot({ path: 'api-down.png' });

// Slow network: does the spinner end and is the button disabled?
await page.route('**/api/**', async r => { await new Promise(s => setTimeout(s, 3000)); await r.continue(); });

// Double submit
await page.fill('#email', 'test@example.com');
await Promise.all([page.click('button[type=submit]'), page.click('button[type=submit]')]);

// Keyboard-only walk through the page
for (let i = 0; i < 25; i++) {
  await page.keyboard.press('Tab');
  console.log(await page.evaluate(() => {
    const e = document.activeElement;
    return e ? `${e.tagName} ${e.getAttribute('aria-label') || e.textContent.trim().slice(0, 40)}` : 'none';
  }));
}

// Long text
await page.fill('input[name=name]', 'W'.repeat(5000));

// Capture console errors and failed requests for any flow
page.on('console', m => m.type() === 'error' && console.log('console:', m.text()));
page.on('pageerror', e => console.log('pageerror:', e.message));
page.on('requestfailed', r => console.log('failed:', r.url(), r.failure()?.errorText));
```

If a global Playwright install is the only one available, resolve it from `npm root -g` (the bundled `browser_check.mjs` shows how).
