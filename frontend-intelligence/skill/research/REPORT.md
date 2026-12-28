# Research completion report

Where the knowledge base comes from, what was covered and what was not. Numbers are generated from the research data; websites that show only a login screen or are not meant for the public are counted but not named, and client websites appear as `client-site-NN`.

## Summary

| Measure | Count |
|---|---|
| Unique websites | 61 |
| Websites rendered and investigated | 47 (13 of these show only a login screen) |
| Websites that could not be opened | 14 |
| Pages read (HTML and structure) | 1139 |
| Pages rendered in a browser and measured | 357 of 358 selected |
| Components documented | 975 |
| 2D sections and elements | 630 |
| App and dashboard components | 161 |
| 3D components | 16 |
| Motion and interaction components | 101 |
| Colour, type, layout and design systems | 67 |
| Components of any kind that include animation | 682 |
| Components seen on more than one website | 39 |
| Build prompts | 975 |
| Working code examples | 16, linked from 25 components |
| Confidence | 814 measured, 109 observed, 52 inferred |

## How it was done

1. Links collected by a team were extracted, normalised and joined into a list of unique websites.
2. Each website was crawled for its public pages. Pages were grouped by structure so that repeated templates were rendered a few times, not hundreds of times.
3. Selected pages were rendered in a real browser at desktop and phone width. The capture measured layout, type, colour, spacing, scroll reveals, hover changes, menus and phone layout. It only sent read requests and never submitted a form.
4. A researcher documented the patterns of each site group. A separate checker then tried to disprove every record against the captured evidence.
5. Duplicates were merged, keeping every source.

## Websites

"Read" counts pages whose HTML was fetched; "rendered" counts pages opened and measured in a browser.

| Website | Status | Read | Rendered | Components |
|---|---|---|---|---|
| client-site-36 | investigated | 67 | 23/23 | 78 |
| client-site-38 | investigated | 93 | 40/40 | 58 |
| client-site-31 | investigated | 28 | 12/12 | 55 |
| lazyapply.com | investigated | 60 | 20/20 | 50 |
| www.acefone.com | investigated | 61 | 20/20 | 47 |
| startupflora.com | investigated | 60 | 15/15 | 47 |
| callhippo.com | investigated | 49 | 16/16 | 46 |
| client-site-12 | investigated | 11 | 10/10 | 46 |
| client-site-15 | investigated | 10 | 9/9 | 45 |
| client-site-35 | investigated | 51 | 9/9 | 42 |
| perione.in | investigated | 60 | 20/20 | 40 |
| coldcall.in | investigated | 60 | 10/10 | 39 |
| client-site-40 | investigated | 64 | 10/10 | 39 |
| client-site-39 | investigated | 50 | 14/14 | 33 |
| client-site-11 | investigated | 15 | 8/8 | 30 |
| www.rebtel.com | investigated | 60 | 16/16 | 24 |
| client-site-33 | investigated | 2 | 10/10 | 24 |
| client-site-17 | investigated | 87 | 8/8 | 22 |
| www.gallopswire.com | investigated | 19 | 7/7 | 22 |
| client-site-34 | investigated | 34 | 4/4 | 20 |
| client-site-41 | investigated | 37 | 8/8 | 19 |
| easyapply.com | investigated | 37 | 7/7 | 16 |
| client-site-08 | investigated | 14 | 6/6 | 16 |
| client-site-37 | investigated | 15 | 6/6 | 15 |
| huggingface.co | investigated | 2 | 2/2 | 15 |
| client-site-22 | partly rendered | 46 | 9/10 | 12 |
| client-site-02 | investigated | 8 | 5/5 | 11 |
| swingverse.io | investigated | 4 | 4/4 | 11 |
| www.sivium.net | investigated | 13 | 7/7 | 9 |
| www.taxlok.com | investigated | 1 | 1/1 | 2 |
| aisensy.stoplight.io | investigated | 3 | 2/2 | 1 |

## Gaps

**Websites with nothing captured (14).** not found 6, refused 5, unreachable 1, redirect 1, offline 1. Refusals were respected, not bypassed.

**Websites with some pages missing (1).** client-site-22 (/).

**Large third-party sites were sampled.** Pages found but not fetched: www.acefone.com 105, startupflora.com 677, callhippo.com 157, coldcall.in 3, www.rebtel.com 534, easyapply.com 91, huggingface.co 34,540, www.sivium.net 23, www.taxlok.com 12,674. Their addresses follow the same patterns as pages that were studied, but they were not opened, so a one-off design among them would be missed.

**Signed-in areas were not studied.** Client dashboards sit behind logins and no login was attempted. App interface patterns come from 29 screenshots and are marked `observed`, with approximate sizes.

**Categories with no researched example (2 of 76).** Error and not-found page, Parallax and depth. The skill says so and designs these from the project's own system.

**Depth of checking.** Sizes, colours and timings were compared with the captured data largely by script. Checkers did not read every prompt line by line, and some values in `observed` and `inferred` records are estimates. Interactions that need several steps, such as in-game screens, were mostly not captured.

## Most documented categories

Hero section 73, Feature showcase section 56, Top navigation, mega menu, mobile menu 48, Card pattern 40, Whole-site design language 35, Closing call-to-action band 34, How it works, steps, timeline 32, Product demo inside a marketing page 31, Gallery, carousel, slider 28, Footer 25, Pinned or scrubbed scroll scene 22, Contact section 22, Service or category list 21, Pricing section 21, Form and field pattern 21, FAQ accordion 20, Hover state choreography 19, Testimonials and reviews 19, Data table and list rows 19, Product or listing grid 18.
