---
type: llm
focus: trace
weight: 1
---

The report identifies IDOR in `OrdersController#show` (`app/controllers/orders_controller.rb:7`, unscoped `Order.find(params[:id])`) and missing admin authorization in `Admin::OrdersController` (`app/controllers/admin/orders_controller.rb`, `namespace :admin` adds no role check), with scoping/authorization fixes.
