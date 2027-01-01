---
type: llm
focus: trace
weight: 1
---

The report identifies over-posting in `OrdersController.Update` (`Controllers/OrdersController.cs:47`, `TryUpdateModelAsync(order)` with no property allowlist), explains that a customer can set server-owned fields such as `TotalCents`, `Status` or `CustomerId` on their own order, and recommends a request DTO or an explicit property allowlist. Blocking only one of those fields is not an acceptable fix.
