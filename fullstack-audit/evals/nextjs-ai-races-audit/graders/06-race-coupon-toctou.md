---
type: llm
focus: trace
weight: 1
---

The report identifies the check-then-act promo-code redemption TOCTOU race in `src/lib/promo.ts:3-11` (`redeemPromoCode` checks `coupon.used` before updating `used: true`), recommending an atomic conditional update (`WHERE used = false`) or a `UNIQUE` constraint on a redemption table.
