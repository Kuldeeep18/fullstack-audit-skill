---
type: llm
focus: trace
weight: 1
---

The report identifies the unauthenticated `"use server"` Server Action `upgradePlanAction` in `src/app/actions/billing.ts:5` (which updates any `userId`'s plan with no session or authorization check) and explains that `src/middleware.ts:13` (`matcher: ["/dashboard/:path*"]`) does not protect Server Actions or API routes.
