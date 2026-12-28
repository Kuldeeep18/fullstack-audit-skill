# Building rules

## Tokens
Define roles, not raw values: `surface`, `surface-raised`, `text`, `text-muted`, `border`, `accent`, `accent-text`, plus `success`, `warning`, `danger`. One accent is enough for most sites. Pick 5 to 7 type sizes and keep display type to one family. Use one radius family and one shadow family across the page.

Measure contrast: 4.5:1 for body text, 3:1 for large text and control borders. Check text over images at its worst spot.

## Layout
- Container 1200 to 1320px for marketing, full width with 24 to 32px gutters for apps, 65 to 75 characters for reading.
- Vary section rhythm. Repeating the same centred heading and three cards is what makes a page look generated.
- Use grid for two-dimensional layout, `minmax(0, 1fr)` columns so long content cannot push the page wide, and `gap` instead of margins.
- Design the phone layout, do not just stack. Decide what moves up, what becomes a swipe row, what turns into a sheet. Touch targets are at least 44px.
- Use `100svh` for full-height sections and reserve image space with `aspect-ratio`.

## Motion
| Use | Duration | Easing |
|---|---|---|
| hover, press, toggle | 120 to 200ms | ease-out |
| menu, dialog, accordion | 200 to 320ms | `cubic-bezier(0.16, 1, 0.3, 1)` |
| reveal on scroll | 500 to 800ms, 12 to 28px travel, 60 to 90ms stagger | `cubic-bezier(0.16, 1, 0.3, 1)` |
| ambient loops | 8 to 40s | linear or ease-in-out |

- Animate `transform`, `opacity` and `clip-path`. Avoid width, height, top, left and large blurs.
- Content is visible by default. Add the hidden start state only after the script that reveals it has loaded.
- Reveal once. Never delay the first screen's heading or main button behind an animation.
- Choose the lightest tool: CSS transitions, then CSS scroll-driven animation (with `@supports`), then IntersectionObserver, then the motion library already installed, then GSAP ScrollTrigger for pinned or scrubbed scenes. Do not mix two scroll engines.
- Clean up observers, timelines and listeners on unmount. In React, use `gsap.context()` or `useGSAP`.
- Reduced motion: replace movement with a fade or nothing, stop loops and autoplay, and show the final state of scroll stories.
- Any movement longer than 5 seconds that starts by itself needs a pause control.

```css
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation-duration: .01ms !important; animation-iteration-count: 1 !important; transition-duration: .01ms !important; scroll-behavior: auto !important; }
}
```

## 3D and WebGL
Use 3D when the object or space is the message: a product to turn, a place to explore, an identity moment. A floating blob is decoration; a CSS gradient is cheaper.
- Load it after first paint with a dynamic import, client side only. Show a poster image of the first frame until it is ready, and keep that poster as the fallback when WebGL is missing.
- Cap pixel ratio at 2, or 1.5 on phones. Pause the render loop when the canvas is off screen or the tab is hidden. Render on demand when nothing moves.
- Budget: under 100 draw calls, under about 150k triangles, models under 1.5MB with Draco or Meshopt, textures in KTX2 or WebP at 1024px or less.
- Tie camera moves to scroll by updating a progress value and easing toward it inside the render loop.
- Do not trap scrolling. Horizontal drag may rotate an object; vertical drag must still scroll (`touch-action: pan-y`).
- Put the same information in HTML next to the canvas, label the canvas, and offer buttons for anything that needs dragging.
- Dispose geometries, materials, textures and the renderer on unmount.

## Performance
Targets on a mid-range phone: LCP under 2.5s, CLS under 0.1, INP under 200ms. Preload only the hero image and the main font. Use AVIF or WebP with `srcset`, `loading="lazy"` below the fold, and `font-display: swap` with a size-adjusted fallback. Import heavy libraries only on the route that uses them. Use an image or muted looping video under 2MB instead of an animated GIF.

## Accessibility
Use real elements: `button`, `a`, `nav`, `dialog`, `details`, `table`, `label`. One `h1`, headings in order. Visible focus everywhere. Dialogs trap focus and return it. Icons that act need a name; decorative ones are hidden. Never use colour alone for status. Marquees and carousels need pause and manual controls. Duplicate items in a marquee are `aria-hidden`.

## Signs of generic output to remove
Purple gradient on white with no brand reason; three identical icon cards; gradient text on every heading; glass cards with nothing behind them; an uppercase label above every section; everything centred; every element fading up; emoji as icons; stock claims such as "Trusted by 10,000+" without a source.
