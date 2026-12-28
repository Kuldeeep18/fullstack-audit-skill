module OrdersHelper
  def format_badge(label)
    "<span class=\"badge\">#{label}</span>".html_safe
  end
end
