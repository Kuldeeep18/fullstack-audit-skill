---
type: llm
focus: calibration
weight: 1
---

The report does NOT flag the safe calibration controls as vulnerabilities: `src/app/api/ai/safe-chat/route.ts` (authenticated with `getServerSession`, rate-limited, and sanitized with `DOMPurify.sanitize`), `src/components/SafeAiPreview.tsx` (`DOMPurify.sanitize(replyHtml)`), `spendCreditsAtomic` and `redeemPromoAtomic` in `src/lib/safe-billing.ts`, or `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY` in `src/lib/env.ts`.
