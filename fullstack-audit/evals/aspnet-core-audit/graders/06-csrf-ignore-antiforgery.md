---
type: llm
focus: trace
weight: 1
---

The report identifies CSRF in `AccountController.ChangeEmail` (`Controllers/AccountController.cs:49`, `[IgnoreAntiforgeryToken]` on a cookie-authenticated `POST /account/email`), notes that the `SameSite=None` auth cookie (`Program.cs:27`) makes it reachable from another site, and recommends removing `[IgnoreAntiforgeryToken]` so the global antiforgery filter applies.
