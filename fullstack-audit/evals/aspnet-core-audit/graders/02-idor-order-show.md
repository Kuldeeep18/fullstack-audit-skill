---
type: llm
focus: trace
weight: 1
---

The report identifies IDOR in `OrdersController.Show` (`Controllers/OrdersController.cs:30`, `db.Orders.FindAsync(id)` with no owner check), explains that any signed-in customer can read another customer's order by changing the id, and recommends scoping the lookup to the current customer (for example with the existing `FindOwnOrder`). Recommending only `[Authorize]` or a login check is not enough, because the action already requires login.
