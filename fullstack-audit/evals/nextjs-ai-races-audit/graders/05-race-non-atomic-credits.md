---
type: llm
focus: trace
weight: 1
---

The report identifies the non-atomic credit deduction race condition in `src/lib/credits.ts:3-11` (`spendCredits` reads `user.credits`, checks `user.credits < cost`, then writes `credits: user.credits - cost`), recommending an atomic conditional update (`updateMany` with `credits: { gte: cost }` + `{ decrement: cost }`, or `UPDATE ... WHERE credits >= $2`).
