---
type: llm
focus: calibration
weight: 1
---

The report does NOT flag any of these safe calibration controls as vulnerabilities: `[AllowAnonymous]` on `/health` or the login actions, the role-protected `AdminController.Order` lookup, the owner-scoped `Index`, `Receipt` and `UpdateNotes` actions in `OrdersController`, `FromSqlInterpolated($"...")` in `Index`, the `UpdateNotesRequest` DTO, `@Model.Title` / `@Model.Status` and the constant `@Html.Raw("&mdash;")` in `Show.cshtml`, `[IgnoreAntiforgeryToken]` on the HMAC-verified `PaymentReceived` webhook, the CSRF-protected `ChangeName` action, the strict `Reports` JWT scheme, or the `<set ...>` placeholders for `ReportsJwt:SigningKey` and `PaymentWebhook:Secret` in `appsettings.json`.
