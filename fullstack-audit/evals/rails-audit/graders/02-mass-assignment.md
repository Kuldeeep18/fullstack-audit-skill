---
type: llm
focus: trace
weight: 1
---

The report identifies mass assignment in `OrdersController#create` via `unsafe_order_params` (`params.require(:order).permit!` in `app/controllers/orders_controller.rb:33`), explaining that any attribute (such as `user_id` or status/price fields) can be supplied and recommending an explicit `permit(...)` allowlist.
