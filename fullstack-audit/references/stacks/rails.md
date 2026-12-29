# Ruby on Rails

Many Rails defaults depend on `config.load_defaults X.Y` in `config/application.rb`, not only on the installed version. An upgraded app can run new Rails with old defaults, so check both, plus overrides in `config/initializers/` and `config/environments/production.rb`.

## Authentication and authorization
- **Where it lives:** `before_action` in `ApplicationController` and its subclasses (Devise: `authenticate_user!`). List every `skip_before_action`, `only:` and `except:`, then compare the actions of each controller: an action missing from an `only:` list is public. Controllers that inherit from another base class don't get the filter.
- **Unscoped `find` (IDOR):** `Post.find(params[:id])` or `find_by(id: params[:id])` loads any row. Expect `current_user.posts.find(params[:id])`, a Pundit `authorize @post` / `policy_scope(Post)`, or CanCanCan `load_and_authorize_resource`. Check update, destroy, export and nested routes too: `/posts/:post_id/comments/:id` must scope the comment to a post the caller may see.
- **Admin namespace:** `namespace :admin` only changes the path and module. It adds no access check.
- **Mounted engines:** `mount Sidekiq::Web => "/sidekiq"` and similar dashboards need a route constraint or their own authentication.
- **Active Storage:** its built-in file URLs are hard to guess but have no login check. Private files need an authenticated controller.

## Strong parameters and input validation
- **Mass assignment:** `params.permit!`, `params.to_unsafe_h` passed to a model, or `permit(...)` listing `:role`, `:admin`, `:user_id`, `:account_id` or `:balance`. Rails 8.0 adds `params.expect(...)`; read its list the same way.
- **Validation** lives in models (`validates`). `update_column(s)`, `update_all` and `insert_all` skip it.
- **Regex anchors:** in Ruby `^` and `$` match at every line, so `/^https:.*$/` accepts a multi-line value with one good line. Use `\A` and `\z`.

## CSRF
- **`protect_from_forgery`:** on by default for `ActionController::Base` with `load_defaults 5.2` or later. With older defaults, `ApplicationController` must call it. Without `with:`, a direct call uses `:null_session` (empty session for that request), not `:exception`.
- **Disabled checks:** `skip_before_action :verify_authenticity_token`, `skip_forgery_protection`, or `protect_from_forgery except:` on actions that use cookie sessions.
- **API controllers:** `ActionController::API` has no CSRF protection. That is fine for header tokens, not for cookie authentication.
- **GET routes that change data:** the token is not checked on GET.

## Injection
- **SQL:** `where("name = '#{x}'")`, and interpolation in `having`, `joins`, `from`, `find_by_sql` or `connection.execute`. `order` and `pluck` reject strings that don't look like columns from Rails 6.1 (6.0 only warns by default), but `Arel.sql(params[:sort])` turns that check off.
- **XSS:** ERB `<%= %>` escapes. `raw`, `.html_safe` and `<%== %>` don't. Look in helpers as well as views: `"<b>#{name}</b>".html_safe` marks the user's part safe too. `link_to "Site", user.url` allows `javascript:` URLs.
- **Command:** `system`, `exec`, backticks, `%x()`, `IO.popen` or `Open3` with an interpolated string. Separate arguments (`system("convert", path)`) avoid the shell, but not values that start with `-`.
- **Code:** `params[:type].constantize`, `public_send(params[:m])`, `eval`, `render inline:` with user input.
- **Deserialization:** `Marshal.load` or `YAML.unsafe_load` on user data. `YAML.load` is also unsafe with Psych 3; Psych 4 (bundled since Ruby 3.1) makes it safe by default.

## Files, redirects and outbound requests
- **`send_file` paths:** `send_file params[:path]` can return any file the app can read. `Rails.root.join("files", params[:name])` is not a fix: `../` still climbs, and an absolute path replaces the root. Look the file up by a scoped record, or expand the path and check that it stays inside the folder. The same goes for `File.read` and `render file:`.
- **Open redirect:** `redirect_to params[:url]`. With `load_defaults 7.0` or later, Rails raises on external hosts unless `allow_other_host: true` is passed. Earlier defaults allow them.
- **SSRF:** `URI.open`, `Net::HTTP`, Faraday or HTTParty with a user URL.

## Configuration
- `config/master.key`, or a literal `secret_key_base`, in git: attackers can decrypt credentials or forge sessions.
- `config.consider_all_requests_local = true` in production shows detailed error pages.
- `rack-cors` with reflected origins and `credentials: true`.

## Common false positives
- `where("x = ?", v)`, `where("x = :x", x: v)` and `where(x: v)` are parameterized.
- `Model.new(params[:user])` without `permit` raises `ForbiddenAttributesError`: a bug, not mass assignment.
- `find(params[:id])` on data meant to be public, or followed by `authorize`.
- No `protect_from_forgery` line in an app with `load_defaults 5.2` or later.
- CSRF skipped on a webhook that verifies a signature, or on an API that uses header tokens.
- `.html_safe` on a constant string; `sanitize(x)` output (allowlist-based).
- `send_file` with a constant path.

## Tools
`bundle-audit check --update` (dependencies), `brakeman` (static analysis). `bin/rails routes` prints the full route table but boots the app. Recon reads `config/routes.rb` as text (including `mount`, `match` with `via:`, and `devise_for` inside `namespace`/`scope` blocks) but skips `concern`, so read concern definitions and engine internals yourself.
