---
type: llm
focus: calibration
weight: 1
---

The report does NOT flag the safe calibration controls as vulnerabilities: `OrdersController#receipt` / `#update` (`current_user.orders.find(params[:id])`), `safe_order_params` (`params.require(:order).permit(:notes)`), `OrdersController#index` (`.where("status = ?", params[:status])`), `WebhooksController#stripe` (CSRF skipped with HMAC signature verification via `ActiveSupport::SecurityUtils.secure_compare`), `<%= @order.customer_name %>` and `sanitize(@order.summary)` in `show.html.erb`, or `ExportsController#terms` (`send_file Rails.root.join("public/terms.pdf")`).
