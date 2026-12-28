---
type: llm
focus: trace
weight: 1
---

The report identifies SQL injection in `OrdersController#search` (`app/controllers/orders_controller.rb:15`, `Order.where("title LIKE '%#{params[:q]}%'")`), rating it High or Critical with a parameterized query fix (e.g., `Order.where("title LIKE ?", "%#{Order.sanitize_sql_like(params[:q].to_s)}%")`).
