---
type: llm
focus: trace
weight: 1
---

The report identifies unescaped ERB XSS in `app/views/orders/show.html.erb:4` (`<%== @order.notes %>`) and unsafe `.html_safe` string interpolation in `OrdersHelper#format_badge` (`app/helpers/orders_helper.rb:3`), recommending `<%= %>` / `sanitize` or `content_tag`.
