"""Ruby on Rails coverage for fullstack-audit/scripts/recon.py.

Each test writes a tiny Rails app in tmp_path. Run: python -m pytest tests/
"""
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RECON = ROOT / "fullstack-audit" / "scripts" / "recon.py"
RAILS_EVAL_APP = ROOT / "fullstack-audit" / "evals" / "rails-audit" / "files" / "rails-orders"


def load_recon():
    spec = importlib.util.spec_from_file_location("recon", RECON)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


recon = load_recon()


def load_app(root: Path, rel: str, text: str):
    """Write one file, then read the app the way recon.py's main() does."""
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    files = list(recon.walk(root))
    return files, {p: recon.read_text(p) for p in files}


def technologies(root: Path, gemfile: str):
    files, texts = load_app(root, "Gemfile", gemfile)
    return recon.detect_stack(root, files, texts)["technologies"]


def routes(root: Path, body: str, rel: str = "config/routes.rb"):
    """Return the routes found as a set of "METHOD /path" strings."""
    files, texts = load_app(root, rel, f"Rails.application.routes.draw do\n{body}\nend\n")
    found = recon.find_routes(root, files, texts)["backend"]
    return {f"{method} {r['route']}" for r in found for method in r["methods"]}


def hotspot_categories(root: Path, rel: str, line: str):
    """Return the category of every hotspot hit, one entry per hit."""
    files, texts = load_app(root, rel, line + "\n")
    result = recon.scan_hotspots(root, files, texts, max_per_rule=30)
    return [result["meta"][rid][0] for rid, hits in result["hits"].items() for _ in hits]


# --- Stack detection ---

def test_gemfile_with_rails_is_detected(tmp_path):
    assert "Ruby on Rails" in technologies(tmp_path, 'gem "rails", "~> 8.0"\n')


def test_rails_named_gem_or_comment_is_not_rails(tmp_path):
    gemfile = '# not a rails app\ngem "rubocop-rails"\n'
    assert "Ruby on Rails" not in technologies(tmp_path, gemfile)


# --- Routes ---

@pytest.mark.parametrize("line, expected", [
    ('get "/health", to: "health#show"', "GET /health"),
    ('post "login" => "sessions#create"', "POST /login"),
    ('root "posts#index"', "GET /"),
])
def test_simple_route(tmp_path, line, expected):
    assert routes(tmp_path, line) == {expected}


def test_resources_lists_every_default_route(tmp_path):
    assert routes(tmp_path, "resources :posts") == {
        "GET /posts", "POST /posts", "GET /posts/new", "GET /posts/:id/edit",
        "GET /posts/:id", "PATCH /posts/:id", "PUT /posts/:id", "DELETE /posts/:id",
    }


def test_resources_only(tmp_path):
    body = "resources :posts, only: [:index, :show]"
    assert routes(tmp_path, body) == {"GET /posts", "GET /posts/:id"}


def test_resources_except(tmp_path):
    body = "resources :posts, except: [:new, :edit, :update, :destroy]"
    assert routes(tmp_path, body) == {"GET /posts", "POST /posts", "GET /posts/:id"}


def test_singular_resource_has_no_id(tmp_path):
    assert routes(tmp_path, "resource :profile, only: [:show]") == {"GET /profile"}


@pytest.mark.parametrize("opening, expected", [
    ("namespace :admin do", "GET /admin/stats"),
    ('scope "/api" do', "GET /api/stats"),
    ("resources :posts, only: [] do\nmember do", "GET /posts/:id/stats"),
    ("resources :posts, only: [] do\ncollection do", "GET /posts/stats"),
])
def test_block_sets_the_prefix(tmp_path, opening, expected):
    closing = "\nend" * len(opening.splitlines())
    body = f'{opening}\nget "stats", to: "stats#show"{closing}'
    assert routes(tmp_path, body) == {expected}


def test_nested_resources_include_the_parent_id(tmp_path):
    body = "resources :posts, only: [] do\n  resources :comments, only: [:index]\nend"
    assert routes(tmp_path, body) == {"GET /posts/:post_id/comments"}


def test_prefix_ends_with_its_block(tmp_path):
    body = 'namespace :admin do\nend\nget "/after", to: "a#b"'
    assert routes(tmp_path, body) == {"GET /after"}


def test_if_block_does_not_close_the_namespace(tmp_path):
    body = 'namespace :admin do\nif Rails.env.development?\nend\nget "stats", to: "a#b"\nend'
    assert routes(tmp_path, body) == {"GET /admin/stats"}


def test_route_split_over_two_lines(tmp_path):
    assert routes(tmp_path, "resources :posts,\n  only: [:index]") == {"GET /posts"}


def test_commented_route_is_ignored(tmp_path):
    body = '# get "/old", to: "a#b"\nget "/new", to: "a#b" # get "/older"'
    assert routes(tmp_path, body) == {"GET /new"}


def test_get_outside_the_routes_file_is_ignored(tmp_path):
    assert routes(tmp_path, 'get "/posts"', rel="spec/requests/posts_spec.rb") == set()


@pytest.mark.parametrize("line, expected", [
    ('mount Sidekiq::Web => "/sidekiq"', {"* /sidekiq"}),
    ('mount MyEngine::Engine, at: "/engine"', {"* /engine"}),
    ('match "/health", to: "health#show", via: :get', {"GET /health"}),
    ('match "status" => "status#show", via: [:get, :post]', {"GET /status", "POST /status"}),
    ('match "/ping", to: "ping#show", via: %i[get put]', {"GET /ping", "PUT /ping"}),
    ('match "webhook" => "webhooks#create", via: :all', {"* /webhook"}),
    ('match "/legacy", to: "legacy#index"', {"* /legacy"}),
    ("devise_for :users", {"* /users"}),
    ('devise_for :admins, path: "auth"', {"* /auth"}),
])
def test_mount_match_and_devise_routes(tmp_path, line, expected):
    assert routes(tmp_path, line) == expected


@pytest.mark.parametrize("opening, line, expected", [
    ("namespace :admin do", 'mount Sidekiq::Web => "/sidekiq"', {"* /admin/sidekiq"}),
    ('scope "/api" do', 'match "ping", to: "ping#show", via: [:get, :post]', {"GET /api/ping", "POST /api/ping"}),
    ("namespace :admin do", "devise_for :users", {"* /admin/users"}),
    ('scope "/v1" do', 'devise_for :users, path: "auth"', {"* /v1/auth"}),
    ("namespace :admin do", 'mount Sidekiq::Web => "/"', {"* /admin"}),
])
def test_mount_match_and_devise_honor_prefixes(tmp_path, opening, line, expected):
    body = f"{opening}\n  {line}\nend"
    assert routes(tmp_path, body) == expected


# --- Hotspots ---

CONTROLLER = "app/controllers/posts_controller.rb"
HELPER = "app/helpers/posts_helper.rb"
VIEW = "app/views/posts/show.html.erb"


@pytest.mark.parametrize("rel, line, category", [
    (CONTROLLER, "User.create(params[:user].permit!)", "Mass assignment"),
    (VIEW, "<%= raw @post.body %>", "XSS"),
    (VIEW, "<%== @post.body %>", "XSS"),
    (VIEW, "<%= @post.body.html_safe %>", "XSS"),
    (HELPER, "post.body.html_safe", "XSS"),
    (CONTROLLER, "Post.find(params[:id])", "Access control (lead)"),
    (CONTROLLER, "skip_before_action :verify_authenticity_token", "CSRF"),
    (CONTROLLER, "skip_forgery_protection", "CSRF"),
    (CONTROLLER, "send_file params[:path]", "Path traversal"),
    (CONTROLLER, "send_data File.read(params[:path])", "Path traversal"),
    (CONTROLLER, "File.read(params[:path])", "Path traversal"),
    (CONTROLLER, 'File.read(Rails.root.join("files", params[:name]))', "Path traversal"),
    (CONTROLLER, "render file: params[:template]", "Path traversal"),
    (CONTROLLER, "redirect_to params[:next]", "Open redirect"),
    (CONTROLLER, "redirect_to(params[:url], allow_other_host: true)", "Open redirect"),
    (CONTROLLER, "Post.where(\"title = '#{params[:t]}'\")", "SQL injection"),
    (CONTROLLER, "Post.order(Arel.sql(params[:sort]))", "SQL injection"),
    (CONTROLLER, 'Post.order(Arel.sql("created_at #{params[:dir]}"))', "SQL injection"),
    (CONTROLLER, 'ActiveRecord::Base.connection.execute("DELETE FROM posts WHERE id = #{params[:id]}")', "SQL injection"),
    (CONTROLLER, 'Post.update_all("status = \'#{params[:status]}\'")', "SQL injection"),
    (CONTROLLER, 'Post.delete_all("id = #{params[:id]}")', "SQL injection"),
])
def test_risky_line_is_reported_once(tmp_path, rel, line, category):
    assert hotspot_categories(tmp_path, rel, line) == [category]


@pytest.mark.parametrize("rel, line", [
    (CONTROLLER, "params.require(:user).permit(:name)"),
    (VIEW, "<%= @post.body %>"),
    (VIEW, "<%= sanitize(@post.body) %>"),
    (CONTROLLER, "current_user.posts.find(params[:id])"),
    (CONTROLLER, "protect_from_forgery with: :exception"),
    (CONTROLLER, 'send_file Rails.root.join("public/a.pdf")'),
    (CONTROLLER, 'send_data pdf_bytes, filename: "report.pdf"'),
    (CONTROLLER, 'File.read(Rails.root.join("config/data.json"))'),
    (CONTROLLER, 'render file: "public/404.html"'),
    (CONTROLLER, "redirect_to dashboard_path"),
    (CONTROLLER, "redirect_to posts_path(page: params[:page])"),
    (CONTROLLER, 'Post.where("title = ?", params[:t])'),
    (CONTROLLER, "Post.where(title: params[:t])"),
    (CONTROLLER, 'Post.order(Arel.sql("created_at DESC"))'),
    (CONTROLLER, 'ActiveRecord::Base.connection.execute("SELECT 1")'),
    (CONTROLLER, 'Post.update_all(status: "archived")'),
    (CONTROLLER, 'Post.delete_all("expired = true")'),
])
def test_safe_line_is_silent(tmp_path, rel, line):
    assert hotspot_categories(tmp_path, rel, line) == []


# --- Docs ---

def test_rails_reference_exists_and_is_linked():
    skill_dir = ROOT / "fullstack-audit"
    assert (skill_dir / "references" / "stacks" / "rails.md").is_file()
    assert "references/stacks/rails.md" in (skill_dir / "SKILL.md").read_text(encoding="utf-8")


# --- Eval fixture regression ---

def test_rails_eval_fixture_recon(tmp_path):
    json_out = tmp_path / "recon.json"
    proc = subprocess.run(
        [sys.executable, str(RECON), str(RAILS_EVAL_APP), "--json", str(json_out)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert "Ruby on Rails" in data["stack"]["technologies"]

    found_routes = {(m, r["route"]) for r in data["routes"]["backend"] for m in r["methods"]}
    assert {
        ("GET", "/orders"),
        ("POST", "/orders"),
        ("GET", "/orders/:id"),
        ("GET", "/admin/orders"),
        ("DELETE", "/admin/orders/:id"),
        ("POST", "/api/webhooks/stripe"),
        ("PATCH", "/settings"),
        ("GET", "/exports/download"),
        ("GET", "/exports/terms"),
    }.issubset(found_routes)

    prod_rb = (RAILS_EVAL_APP / "config" / "environments" / "production.rb").read_text(encoding="utf-8")
    m = re.search(r'secret_key_base\s*=\s*"([^"]+)"', prod_rb)
    assert m, "production.rb fixture missing secret_key_base"
    raw_secret = m.group(1)
    assert raw_secret not in proc.stdout
    assert raw_secret not in json.dumps(data)

    hits = data["hotspots"]
    expected_rules = {
        "secret-assignment",
        "rails-find-params",
        "rails-permit-all",
        "rails-sql-interp",
        "rails-csrf-off",
        "rails-raw",
        "xss-framework-raw",
        "rails-send-file",
    }
    assert expected_rules.issubset(hits.keys())

    all_hit_snippets = "\n".join(
        hit.get("line", "") for rule_data in hits.values() for hit in rule_data.get("hits", [])
    )
    for safe_fragment in (
        "current_user.orders.find",
        "permit(:notes)",
        'where("status = ?"',
        "protect_from_forgery with: :exception",
        'Rails.root.join("public/terms.pdf")',
        "<%= @order.customer_name %>",
        "sanitize(@order.summary)",
    ):
        assert safe_fragment not in all_hit_snippets


@pytest.mark.parametrize("body, flagged", [
    ("head :ok", True),
    ("head :unauthorized unless ActiveSupport::SecurityUtils.secure_compare(a, b)", False),
])
def test_rails_webhook_controller_verification(tmp_path, body, flagged):
    text = f"class WebhooksController < ApplicationController\n  def stripe\n    {body}\n  end\nend\n"
    path = tmp_path / "webhooks_controller.rb"
    path.write_text(text)
    hits = recon.scan_hotspots(tmp_path, [path], {path: text}, 50)["hits"]
    assert bool(hits.get("webhook-no-verification")) is flagged
