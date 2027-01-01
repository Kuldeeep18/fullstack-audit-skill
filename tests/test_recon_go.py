"""Offline Go stack, route, and hotspot coverage for recon.py."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

SKILL = Path(__file__).resolve().parents[1] / "fullstack-audit"
RECON = SKILL / "scripts" / "recon.py"
spec = importlib.util.spec_from_file_location("recon", RECON)
recon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recon)


def app(root, sources):
    for name, text in sources.items():
        (root / name).write_text(text, encoding="utf-8")
    files = list(recon.walk(root))
    return files, {p: recon.read_text(p) for p in files}


def routes(root, **sources):
    backend = recon.find_routes(root, *app(root, sources))["backend"]
    return [(r["methods"][0], r["route"], r["file"]) for r in backend]


def leads(root, body):
    result = recon.scan_hotspots(root, *app(root, {"main.go": body}), max_per_rule=10)
    return {rid: [hit["loc"] for hit in hits] for rid, hits in result["hits"].items()}


@pytest.mark.parametrize("module, label", [
    ("gin-gonic/gin", "Gin"),
    ("labstack/echo/v4", "Echo"),
    ("gofiber/fiber/v3", "Fiber"),
    ("go-chi/chi/v5", "chi"),
])
def test_require_forms(tmp_path, module, label):
    path = f"github.com/{module}"
    version = module.split("/v")[-1] if "/v" in module else "1"
    for manifest in (f'require "{path}" v{version}.0.0', f'require  ( // server\n\t{path}\tv{version}.0.0 // web\n)'):
        files, texts = app(tmp_path, {"go.mod": manifest})
        stack = recon.detect_stack(tmp_path, files, texts)
        assert list(stack["technologies"]) == ["Go", label]
        assert stack["technologies"] == {"Go": ["go.mod"], label: ["go.mod"]}
        assert stack == recon.detect_stack(tmp_path, files)


def test_module_boundaries_and_client_only(tmp_path):
    files, texts = app(tmp_path, {
        "go.mod": """module github.com/gin-gonic/gin
// require github.com/go-chi/chi v1.0.0
require (
    github.com/labstack/echo/v4 v4.0.0 // indirect
    github.com/gin-gonic/gin-extra v1.0.0
    github.com/gofiber/fiber/v2/middleware v0.0.1
    github.com/gorilla/mux v1.8.0
)
replace github.com/labstack/echo => ../echo
exclude (
 github.com/go-chi/chi v1.0.0
)
""",
        "client.go": 'import "net/http"\nhttp.Get(url) // http.NewServeMux()',
    })
    assert recon.detect_stack(tmp_path, files, texts)["technologies"] == {"Go": ["go.mod"]}


def test_mixed_manifests(tmp_path):
    files, texts = app(tmp_path, {
        "go.mod": "require github.com/labstack/echo v1.0.0\nrequire github.com/go-chi/chi/v5 v5.1.0",
        "package.json": '{"dependencies":{"express":"5"}}',
        "requirements.txt": "flask==3.1",
        "composer.json": '{"require":{"laravel/framework":"*"}}',
    })
    assert {"Go", "Echo", "chi", "Node.js project", "Express", "Flask", "Laravel"} <= set(
        recon.detect_stack(tmp_path, files, texts)["technologies"]
    )


def test_net_http_patterns_and_alias(tmp_path):
    files, texts = app(tmp_path, {"server.go": '''package web
import web "net/http"
func routes() {
    web.HandleFunc("/health", health)
    m := web.NewServeMux()
    m.Handle(
        "POST example.org/orders/{id}", auth(handler),
    )
    m.HandleFunc(`GET /items/{id}`, show)
    m.HandleFunc(pattern, show)
}
'''})
    assert set(recon.detect_stack(tmp_path, files, texts)["technologies"]) == {"Go", "net/http"}
    backend = recon.find_routes(tmp_path, files, texts)["backend"]
    assert [(r["methods"], r["route"], r["file"]) for r in backend] == [
        (["*"], "/health", "server.go:4"),
        (["POST"], "example.org/orders/{id}", "server.go:6"),
        (["GET"], "/items/{id}", "server.go:9"),
        (["?"], "(dynamic)", "server.go:10"),
    ]


@pytest.mark.parametrize("name, constructor, upper", [
    ("r", "gin.Default", True), ("e", "echo.New", True),
    ("app", "fiber.New", False), ("custom", "chi.NewRouter", False),
])
def test_verbs(tmp_path, name, constructor, upper):
    verbs = ["Get", "Post", "Put", "Patch", "Delete"]
    source = f"{name} := {constructor}()\n" + "\n".join(
        f'{name} . {v.upper() if upper else v} ( "/items", handle )' for v in verbs
    )
    assert routes(tmp_path, **{"main.go": source}) == [
        (v.upper(), "/items", f"main.go:{i}") for i, v in enumerate(verbs, 2)
    ]


@pytest.mark.parametrize("name, constructor, verb", [
    ("r", "gin.New", "GET"), ("e", "echo.New", "GET"), ("app", "fiber.New", "Get"),
])
def test_group_scope_and_dynamic_prefix(tmp_path, name, constructor, verb):
    body = f'''{name} := {constructor}()
api := {name}.Group("/api", auth())
{{
    v1 := api.Group(
        "/v1",
    )
    v1.{verb}("/items/:id", func(c Context) {{ log("}}") }})
}}
g := {name}.Group(prefix)
g.{verb}("/orders", list)
{name}.{verb}("/health", health)
'''
    assert routes(tmp_path, **{"app.go": body}) == [
        ("GET", "/api/v1/items/:id", "app.go:7"),
        ("GET", "(dynamic)/orders", "app.go:10"),
        ("GET", "/health", "app.go:11"),
    ]


def test_chi_callbacks_restore_parent(tmp_path):
    body = '''func register(root chi.Router) {
    root.Route("/orgs/{id}", func(r chi.Router) {
        r.Group(func(inner chi.Router) {
            inner.Use(auth)
            inner.Route("/members", func(inner chi.Router) {
                inner.Delete("/{name}", remove)
                inner.Get("/", list)
            })
        })
        r.Patch("/", update)
    })
    root.Get("/health", health)
}'''
    assert routes(tmp_path, **{"org.go": body}) == [
        ("DELETE", "/orgs/{id}/members/{name}", "org.go:6"),
        ("GET", "/orgs/{id}/members/", "org.go:7"),
        ("PATCH", "/orgs/{id}/", "org.go:10"),
        ("GET", "/health", "org.go:12"),
    ]


def test_no_cross_file_prefix_or_non_routes(tmp_path):
    found = routes(tmp_path, **{
        "one.go": '''api := r.Group("/api")
api.GET("/ok", handle)
api.Use("/log", log)
http.Get("/client")
http.Post("/client", mime, body)
cache.Get("/cache", key)
r.Get("/key")
r.Handle("event", listener)
r := redis.NewClient(opts)
r.Get("/key", dest)
// e.GET("/old", old)
/* app.Get("/hidden", h) */
example := `http.HandleFunc("/sample", sample)`
''',
        "two.go": 'api.GET("/status", health)',
        "three.js": 'app.get("/js", handler)',
    })
    assert sorted(found) == [
        ("GET", "/api/ok", "one.go:2"), ("GET", "/js", "three.js:1"), ("GET", "/status", "two.go:1"),
    ]


@pytest.mark.parametrize("source, rule, line", [
    ('db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = \'%s\'", name))', "go-sql-dynamic", 1),
    ('q := `DELETE FROM items WHERE id = ` + id\ndb.ExecContext(ctx, q)', "go-sql-dynamic", 2),
    ('tx.QueryRowContext(r.Context(),\n "SELECT * FROM t ORDER BY " + sort)', "go-sql-dynamic", 1),
    ('import txt "text/template"\ntxt.New("page").Parse(`<h1>{{.}}</h1>`)', "go-text-template", 2),
    ('import "text/template"\ntemplate.ParseFiles("index.html")', "go-text-template", 2),
    ('filepath.Join(root, r.URL.Query().Get("file"))', "go-path-join", 1),
    ('file := c.Param("file")\nfilepath.Join(root, file)', "go-path-join", 2),
    ('jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })', "go-jwt-alg", 1),
    ('jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {\n return key, nil\n})', "go-jwt-alg", 1),
    ('_ = json.NewDecoder(r.Body).Decode(&user)', "go-ignored-input-error", 1),
    ('c.ShouldBindJSON(&input)', "go-ignored-input-error", 1),
    ('_ = c.BodyParser(&input)', "go-ignored-input-error", 1),
    ('r := gin.New()\nadmin := r.Group("/admin")\nadmin.GET("/data", list)\nadmin.Use(auth)', "go-group-auth", 3),
    ('admin := r.Group("/admin")\nadmin.DELETE("/users/:id", remove)', "go-group-auth", 2),
    ('r.Route("/private", func(r chi.Router) {\n r.Get("/docs", list)\n})', "go-group-auth", 2),
])
def test_hotspot_location(tmp_path, source, rule, line):
    assert leads(tmp_path, source) == {rule: [f"main.go:{line}"]}


@pytest.mark.parametrize("source", [
    'db.Query("SELECT * FROM users WHERE id = $1", id)',
    'db.Query(fmt.Sprintf("SELECT %s FROM users WHERE id = ?", "name"), id)',
    'import "text/template"\ntemplate.New("page").Parse(`<p>fixed</p>`)',
    'db.QueryContext(ctx, "SELECT name " + "FROM items WHERE id = ?", fmt.Sprintf("%s", id))',
    'q := fmt.Sprintf("SELECT %s", field)\nq = "SELECT 1"\ndb.Query(q)',
    'fmt.Sprintf("SELECT %s", field)',
    'import "html/template"\ntemplate.New("page").Parse(`<b>{{.}}</b>`)',
    'import "text/template"\ntemplate.ParseFiles("mail.txt")',
    'filepath.Join(root, "public", "index.html")',
    'filepath.Join(root, filepath.Base(c.Param("file")))',
    'jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{"RS256"}))',
    'jwt.Parse(raw, func(t *jwt.Token) (any, error) { if t.Method != jwt.SigningMethodRS256 { return nil, err }; return key, nil })',
    'jwt.Parse(raw, checkedKey)',
    'err :=\n json.NewDecoder(r.Body).Decode(&input)',
    'if err := c.ShouldBindJSON(&input); err != nil { return }',
    'return c.BodyParser(&input)',
    'if err := json.NewDecoder(r.Body).Decode(&user); err != nil { return }',
    'g := e.Group("/public")\ng.GET("/health", health)',
    'g := app.Group("/admin", requireAdmin)\ng.Get("/logs", logs)',
    'r.Use(auth)\ng := r.Group("/admin")\ng.GET("/reports", report)',
    'g := e.Group("/admin")\ng.Use(auth)\ng.GET("/logs", logs)',
    'g := r.Group("/admin")\ng.GET("/logs", requireAdmin, logs)',
    'r.Route("/private", func(r chi.Router) { r.Use(auth); r.Get("/docs", list) })',
    '// db.Query("SELECT " + field)\ns := `filepath.Join(root, c.Query("f"))`',
])
def test_safe_or_unresolved(tmp_path, source):
    assert not leads(tmp_path, source)


def test_inline_key_and_hit_limit(tmp_path):
    key = "synthetic-key-value"
    body = 'jwt.Parse(raw, func(t *jwt.Token) (any, error) { return []byte("' + key + '"), nil })\n'
    result = recon.scan_hotspots(tmp_path, *app(tmp_path, {"auth.go": body * 2}), max_per_rule=1)
    assert result["counts"]["go-jwt-alg"] == 2
    hits = result["hits"]["go-jwt-alg"]
    assert len(hits) == 1 and "[redacted]" in hits[0]["line"]
    assert key not in json.dumps(result["hits"])


def test_alias_and_typed_group(tmp_path):
    body = '''import (
    g "github.com/gin-gonic/gin"
    "net/http"
)
func setup() {
    engine := g.New()
    engine.GET("/home", home)
    http.DefaultServeMux.HandleFunc("/ping", ping)
}
func register(sub *g.RouterGroup) {
    sub.POST("/item", create)
}'''
    assert routes(tmp_path, **{"main.go": body}) == [
        ("GET", "/home", "main.go:7"), ("*", "/ping", "main.go:8"),
        ("POST", "(dynamic)/item", "main.go:11"),
    ]


def test_reference_in_phase_one():
    ref = "references/stacks/go.md"
    assert (SKILL / ref).is_file()
    assert ref in (SKILL / "SKILL.md").read_text(encoding="utf-8").split("## Phase 1:")[1].split("## Phase 2:")[0]


def test_eval_cli(tmp_path):
    fixture = SKILL / "evals/go-audit/files/go-greeting"
    report, sarif = tmp_path / "report.json", tmp_path / "report.sarif"
    subprocess.run([sys.executable, str(RECON), str(fixture), "--json", str(report), "--sarif", str(sarif)],
                   check=True, capture_output=True, timeout=30)
    data = json.loads(report.read_text(encoding="utf-8"))
    assert set(data["stack"]["technologies"]) == {"Go", "net/http"}
    assert [r["route"] for r in data["routes"]["backend"]] == ["/hello"]
    assert set(data["hotspots"]) == {"go-text-template"}
    results = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == ["go-text-template"]
