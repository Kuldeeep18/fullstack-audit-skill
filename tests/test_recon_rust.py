"""Rust web detection coverage for fullstack-audit/scripts/recon.py."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RECON = ROOT / "fullstack-audit" / "scripts" / "recon.py"


def load_recon():
    spec = importlib.util.spec_from_file_location("recon", RECON)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def scan(root: Path):
    recon = load_recon()
    files = list(recon.walk(root))
    texts = {path: recon.read_text(path) for path in files}
    return recon, files, texts


def test_cargo_detection_handles_workspace_alias_optional_target_and_comments(tmp_path):
    write(
        tmp_path,
        "Cargo.toml",
        """
[workspace]
members = [
    "app",
]

[workspace.dependencies]
web = {
    package = "axum",
    version = "0.7",
    note = "braces } { and comment marker # stay in the value",
    features = [
        "macros",
        "json",
    ],
}
""",
    )
    write(
        tmp_path,
        "app/Cargo.toml",
        """
[package]
name = "app"
version = "0.1.0"
[dependencies]
web = { workspace = true }
db = {
    package = "sqlx", # alias and multiline table
    version = "0.8",
    note = "inline braces { } do not close the table",
    optional = true,
    features = [
        "runtime-tokio",
        "postgres",
    ],
}
# warp = "1" must not count
unrelated = "rocket"
[target.'cfg(windows)'.dependencies]
rocket = "0.5"
""",
    )
    recon, files, texts = scan(tmp_path)
    stack = recon.detect_stack(tmp_path, files, texts)
    assert {"Axum", "SQLx", "Rocket"} <= set(stack["technologies"])
    assert "Warp" not in stack["technologies"]
    assert stack["technologies"]["Axum"] == ["app/Cargo.toml"]


def test_unresolved_workspace_dependency_is_not_guessed(tmp_path):
    write(tmp_path, "Cargo.toml", "[dependencies]\nweb = { workspace = true }\n")
    recon, files, texts = scan(tmp_path)
    assert "Axum" not in recon.detect_stack(tmp_path, files, texts)["technologies"]


@pytest.mark.parametrize(
    "inline_toml, table_toml, expected",
    [
        (
            '[dependencies]\naxum = "0.7"\n',
            '[dependencies.axum]\nversion = "0.7"\n',
            {"Axum": ["Cargo.toml"]},
        ),
        (
            '[dev-dependencies]\ntokio = { version = "1", features = ["full"] }\n',
            '[dev-dependencies.tokio]\nversion = "1"\nfeatures = ["full"]\n',
            {"Tokio": ["Cargo.toml"]},
        ),
        (
            '[build-dependencies]\nsqlx = "0.8"\n',
            '[build-dependencies.sqlx]\nversion = "0.8"\n',
            {"SQLx": ["Cargo.toml"]},
        ),
        (
            "[target.'cfg(windows)'.dependencies]\nrocket = \"0.5\"\n",
            "[target.'cfg(windows)'.dependencies.rocket]\nversion = \"0.5\"\n",
            {"Rocket": ["Cargo.toml"]},
        ),
        (
            '[target."cfg(all(unix, target_feature = \\"sse4.2\\"))".dev-dependencies]\n'
            'web = { package = "actix-web", version = "4" }\n',
            '[target."cfg(all(unix, target_feature = \\"sse4.2\\"))".dev-dependencies.web]\n'
            'package = "actix-web"\nversion = "4"\n',
            {"Actix-web": ["Cargo.toml"]},
        ),
        (
            '[target.x86_64-unknown-linux-gnu.build-dependencies]\nsea-orm = "1"\n',
            '[target.x86_64-unknown-linux-gnu.build-dependencies.sea-orm]\nversion = "1"\n',
            {"SeaORM": ["Cargo.toml"]},
        ),
        (
            "[dependencies]\nweb = { package = 'axum', version = \"0.7\" }\n",
            "[dependencies.web]\npackage = 'axum'\nversion = \"0.7\"\n",
            {"Axum": ["Cargo.toml"]},
        ),
        (
            '[dependencies]\n"actix-web" = "4"\n',
            '[dependencies."actix-web"]\nversion = "4"\n',
            {"Actix-web": ["Cargo.toml"]},
        ),
        (
            '[dependencies]\naxum = { package = "serde", version = "1" }\n',
            '[dependencies.axum]\npackage = "serde"\nversion = "1"\n',
            {},
        ),
        (
            '[dependencies]\naxum = { workspace = false, version = "0.7" }\n',
            '[dependencies.axum]\nworkspace = false\nversion = "0.7"\n',
            {"Axum": ["Cargo.toml"]},
        ),
    ],
)
def test_cargo_dependency_subtables_match_inline_equivalents(
    tmp_path, inline_toml, table_toml, expected
):
    inline_root = tmp_path / "inline"
    table_root = tmp_path / "table"
    write(inline_root, "Cargo.toml", inline_toml)
    write(table_root, "Cargo.toml", table_toml)

    recon, inline_files, inline_texts = scan(inline_root)
    inline_stack = recon.detect_stack(inline_root, inline_files, inline_texts)
    recon, table_files, table_texts = scan(table_root)
    table_stack = recon.detect_stack(table_root, table_files, table_texts)

    assert inline_stack["technologies"] == expected
    assert table_stack["technologies"] == expected


def test_cargo_dependency_subtables_support_workspace_inheritance_and_comments(tmp_path):
    write(
        tmp_path,
        "Cargo.toml",
        """
[workspace]
members = ["app"]

[workspace.dependencies.web]
package = "axum" # alias in workspace sub-table
version = "0.7"
note = "workspace = true"

[workspace.dependencies]
db = { package = "sqlx", version = "0.8" }
""",
    )
    write(
        tmp_path,
        "app/Cargo.toml",
        """
[dependencies.web]
workspace = true # resolved from workspace sub-table
features = [
    "macros",
    # package = "warp"
]

[dependencies.db]
workspace = true

[dependencies.missing]
workspace = true

[dependencies.tokio]
version = "1"
note = 'package = "warp" and workspace = true'

[dependencies.rocket]
features = [
    "json",
    # commented out entry
]
package = "serde" # alias shadows crate key

[target.'cfg(unix)'.dev-dependencies.axum]
version = "0.7"
optional = true

[dependencies]
tera = "1"
""",
    )
    recon, files, texts = scan(tmp_path)
    stack = recon.detect_stack(tmp_path, files, texts)
    assert stack["technologies"] == {
        "Axum": ["app/Cargo.toml"],
        "SQLx": ["app/Cargo.toml"],
        "Tera": ["app/Cargo.toml"],
        "Tokio": ["app/Cargo.toml"],
    }
    _, app_entries = recon._cargo_manifest(texts[tmp_path / "app/Cargo.toml"])
    assert len(app_entries) == 7
    assert (
        sum(1 for section, key, _ in app_entries if section == "dependencies" and key == "web")
        == 1
    )


def test_cargo_dependency_subtables_ignore_unrelated_tables_and_nested_sections(tmp_path):
    write(
        tmp_path,
        "Cargo.toml",
        """
[package.metadata.dependencies.axum]
version = "0.7"

[workspace.metadata.dependencies.rocket]
version = "0.5"

[dependencies.web.extra]
package = "warp"

[target.dependencies]
sqlx = "0.8"

[target.'cfg(unix)'.dependencies.web.extra]
package = "tokio"

[patch.crates-io.diesel]
path = "../diesel"

[profile.dev.package.tera]
opt-level = 3

[[dependencies.askama]]
version = "0.12"

[features]
default = ["jsonwebtoken"]
""",
    )
    recon, files, texts = scan(tmp_path)
    assert recon.detect_stack(tmp_path, files, texts)["technologies"] == {}


def test_cargo_dependency_subtable_transitions_and_empty_eof_table(tmp_path):
    write(
        tmp_path,
        "Cargo.toml",
        """[dependencies.web]
package = "rocket"
version = "0.5"

[dependencies]
axum = "0.7"

[dependencies.tokio]""",
    )
    recon, files, texts = scan(tmp_path)
    assert recon.detect_stack(tmp_path, files, texts)["technologies"] == {
        "Axum": ["Cargo.toml"],
        "Rocket": ["Cargo.toml"],
        "Tokio": ["Cargo.toml"],
    }


def test_cargo_subtables_ignore_headers_inside_multiline_values_and_hashes_in_multiline_strings(
    tmp_path,
):
    write(
        tmp_path,
        "Cargo.toml",
        '''[dependencies.axum]
note = """
[dependencies.warp]
text # comment before closing """ # trailing comment
package = "serde"

[dependencies.rocket]
note = \'\'\'
[dependencies.diesel]
text # literal comment before closing \'\'\' # trailing comment
package = "serde"

[dependencies.sqlx]
note = """extra quote"""" # trailing comment
package = "serde"

[dependencies.tokio]
features = [
    ["x"]
]
package = "serde"

[dependencies.tera]
meta = [
    [dependencies.askama]
]
package = "serde"
''',
    )
    recon, files, texts = scan(tmp_path)
    assert recon.detect_stack(tmp_path, files, texts)["technologies"] == {}


def test_cargo_subtables_handle_quoted_hash_header_workspace_array_spaced_dots_and_commented_eof(
    tmp_path,
):
    write(
        tmp_path,
        "Cargo.toml",
        """[[workspace]]
name = "not-a-workspace-root"

[workspace.dependencies.web]
package = "rocket"
version = "0.5"

[target.'cfg(feature = "a#b")'.dependencies.axum] # inline comment
version = "0.7"

[ dependencies . sqlx ]
version = "0.8"

[dependencies.tokio] # trailing comment
# comment-only body at EOF""",
    )
    recon, files, texts = scan(tmp_path)
    is_workspace, _ = recon._cargo_manifest(texts[tmp_path / "Cargo.toml"])
    assert is_workspace is False
    assert recon.detect_stack(tmp_path, files, texts)["technologies"] == {
        "Axum": ["Cargo.toml"],
        "SQLx": ["Cargo.toml"],
        "Tokio": ["Cargo.toml"],
    }


def test_routes_cover_axum_nesting_actix_scopes_and_rocket_mounts(tmp_path):
    write(
        tmp_path,
        "src/main.rs",
        """
use axum::{routing::{get, post}, Router};
use actix_web::web;
use rocket::{get, post};
let app = Router::new().nest("/api", Router::new()
    .route(
        "/users",
        get(list_users).post(create_user),
    )
    .route("/users", get(list_users).post(create_user)));
let actix = web::scope("/api").service(web::scope("/v1")
    .service(web::resource("/users")
        .route(web::get().to(list_users))
        .route(web::post().to(create_user))));
#[actix_web::get("/health")]
async fn health() {}
let health_routes = web::scope("/health-api").service(health);
let dynamic = Router::new().nest(api_prefix, Router::new().route("/dynamic", get(list_users)));
let dynamic_actix = web::scope(api_prefix).service(web::resource("/dynamic").route(web::get().to(list_users)));
let sample = r###"router.route(\"/not-a-route\", get(fake));"###;
#[get("/")]
async fn home() {}
#[post("/users")]
fn create_user() {}
fn rocket() { Rocket::build().mount("/admin", routes![home, create_user]); }
// router.route("/commented", get(handler));
""",
    )
    recon, files, texts = scan(tmp_path)
    routes = recon.find_routes(tmp_path, files, texts)
    rust = [route for route in routes["backend"] if route["file"].endswith(".rs")]
    assert {"backend", "pages", "server_actions"} == set(routes)
    assert {route["kind"] for route in rust} == {
        "axum route",
        "actix-web route",
        "rocket route",
    }
    assert {("/api/users", ("GET", "POST"))} <= {
        (route["route"], tuple(route["methods"]))
        for route in rust
        if route["kind"] == "axum route"
    }
    assert {("/api/v1/users", ("GET", "POST"))} <= {
        (route["route"], tuple(route["methods"]))
        for route in rust
        if route["kind"] == "actix-web route"
    }
    assert {("/health-api/health", ("GET",))} <= {
        (route["route"], tuple(route["methods"]))
        for route in rust
        if route["kind"] == "actix-web route"
    }
    assert {("/dynamic", ("GET",))} <= {
        (route["route"], tuple(route["methods"]))
        for route in rust
        if route["kind"] == "axum route"
    }
    assert {("/dynamic", ("GET",))} <= {
        (route["route"], tuple(route["methods"]))
        for route in rust
        if route["kind"] == "actix-web route"
    }
    assert "/not-a-route" not in {route["route"] for route in rust}
    assert {("/admin", ("GET",)), ("/admin/users", ("POST",))} <= {
        (route["route"], tuple(route["methods"]))
        for route in rust
        if route["kind"] == "rocket route"
    }
    assert len(rust) == len(
        {(r["kind"], r["route"], tuple(r["methods"]), r["file"]) for r in rust}
    )
    assert all(set(route) == {"kind", "route", "methods", "file"} for route in rust)


def test_axum_route_accepts_raw_string_path(tmp_path):
    write(tmp_path, "src/main.rs", 'Router::new().route(r#"/users"#, get(list_users));')
    recon, files, texts = scan(tmp_path)
    rust = [
        r
        for r in recon.find_routes(tmp_path, files, texts)["backend"]
        if r["file"].endswith(".rs")
    ]
    assert [(r["kind"], r["route"]) for r in rust] == [("axum route", "/users")]


def test_route_attribute_aliases_disambiguate_mixed_framework_imports(tmp_path):
    write(
        tmp_path,
        "src/routes.rs",
        """
use actix_web::{get as actix_get, web};
use rocket::{get as rocket_get, routes};
#[actix_get("/health")]
async fn health() {}
#[rocket_get("/home")]
async fn home() {}
fn build() {
    web::scope("/api").service(health);
    Rocket::build().mount("/admin", routes![home]);
}
""",
    )
    recon, files, texts = scan(tmp_path)
    rust = [
        r
        for r in recon.find_routes(tmp_path, files, texts)["backend"]
        if r["file"].endswith(".rs")
    ]
    assert ("actix-web route", "/api/health", ("GET",)) in {
        (r["kind"], r["route"], tuple(r["methods"])) for r in rust
    }
    assert ("rocket route", "/admin/home", ("GET",)) in {
        (r["kind"], r["route"], tuple(r["methods"])) for r in rust
    }


def test_ambiguous_route_attribute_is_not_assigned_to_a_framework(tmp_path):
    write(
        tmp_path,
        "src/routes.rs",
        """
#[cfg(feature = "actix")]
use actix_web::get as shared;
#[cfg(feature = "rocket")]
use rocket::get as shared;
#[shared("/health")]
fn health() {}
""",
    )
    recon, files, texts = scan(tmp_path)
    rust = [
        r
        for r in recon.find_routes(tmp_path, files, texts)["backend"]
        if r["file"].endswith(".rs")
    ]
    assert [(r["kind"], r["route"]) for r in rust] == [
        ("rust route attribute", "/health")
    ]


def test_route_report_keeps_existing_150_entry_display_cap(tmp_path):
    recon = load_recon()
    routes = {
        "backend": [
            {
                "kind": "axum route",
                "route": f"/r{i}",
                "methods": ["GET"],
                "file": "src/main.rs",
            }
            for i in range(151)
        ],
        "pages": [],
        "server_actions": [],
    }
    report = recon.render_md(
        tmp_path,
        {"technologies": {}, "versions": {}},
        {"total": 0, "skipped_seen": set(), "by_dir": recon.Counter()},
        routes,
        {"hits": {}, "counts": {}, "meta": {}},
        [],
        [],
    )
    assert report.count("| axum route | GET |") == 150
    assert "... 1 more" in report


@pytest.mark.parametrize(
    "line",
    [
        'let rows = sqlx::query(&format!("SELECT * FROM users WHERE id = {}", user_id));',
        'let rows = diesel::sql_query(format!("SELECT * FROM users WHERE id = {user_id}"));',
    ],
)
def test_formatted_sql_reaching_query_api_is_reported(tmp_path, line):
    write(tmp_path, "src/db.rs", line)
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"]["rust-sql-format"]
        == 1
    )


@pytest.mark.parametrize(
    "line",
    [
        'let rows = sqlx::query!("SELECT * FROM users WHERE id = {user_id}");',
        'let rows = sqlx::query("SELECT * FROM users WHERE id = ?").bind(user_id);',
        'let rows = sqlx::query(&format!("SELECT 1"));',
        '// sqlx::query(&format!("SELECT * FROM users WHERE id = {}", user_id));',
    ],
)
def test_parameterized_macro_and_commented_sql_are_silent(tmp_path, line):
    write(tmp_path, "src/db.rs", line)
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"].get(
            "rust-sql-format", 0
        )
        == 0
    )


@pytest.mark.parametrize(
    "rel, line, rule",
    [
        (
            "src/db.rs",
            'sqlx::query(\n    &format!(\n        "SELECT * FROM users WHERE id = {}",\n        user_id\n    )\n);',
            "rust-sql-format",
        ),
        (
            "src/process.rs",
            'Command::new("sh")\n    .arg("-c")\n    .arg(format!("convert {}", user_input));',
            "rust-cmd-shell",
        ),
        (
            "src/cors.rs",
            "CorsLayer::permissive()\n    .allow_credentials(true);",
            "rust-cors-permissive",
        ),
        (
            "src/auth.rs",
            "let validation = Validation {\n    validate_exp: false,\n};",
            "rust-jwt-weak",
        ),
        ("src/render.rs", "Html(\n    user_input\n)", "rust-html-raw"),
        (
            "src/files.rs",
            "std::fs::read(\n    root.join(user_path)\n);",
            "rust-path-join",
        ),
    ],
)
def test_rust_hotspots_scan_multiline_statements(tmp_path, rel, line, rule):
    write(tmp_path, rel, line)
    recon, files, texts = scan(tmp_path)
    assert recon.scan_hotspots(tmp_path, files, texts, 30)["counts"][rule] == 1


def test_raw_string_sql_format_is_reported_but_raw_string_lookalikes_are_not(tmp_path):
    write(
        tmp_path,
        "src/db.rs",
        """
let rows = sqlx::query(
    &format!(r##"SELECT * FROM users WHERE id = {user_id}; // ) } ] /* text */"##)
);
let note = r#"sqlx::query(&format!("SELECT * FROM users WHERE id = {user_id}"));"#;
""",
    )
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"]["rust-sql-format"]
        == 1
    )


@pytest.mark.parametrize(
    "rel, source, rule",
    [
        (
            "src/process.rs",
            'Command::new("sh")\n    .arg("-c")\n    .arg(format!(\n        "convert {}",\n        user_input\n    ));',
            "rust-cmd-shell",
        ),
        (
            "src/cors.rs",
            "CorsLayer::permissive()\n    .allow_credentials(\n        true\n    );",
            "rust-cors-permissive",
        ),
        (
            "src/auth.rs",
            "let validation = Validation {\n    validate_exp:\n        false,\n};",
            "rust-jwt-weak",
        ),
        (
            "src/render.rs",
            'Html(\n    format!(\n        "<p>{}</p>",\n        user_input\n    )\n)',
            "rust-html-raw",
        ),
        (
            "src/files.rs",
            "std::fs::read(\n    root\n        .join(\n            user_path\n        )\n);",
            "rust-path-join",
        ),
    ],
)
def test_rust_hotspots_match_bounded_multiline_patterns(tmp_path, rel, source, rule):
    write(tmp_path, rel, source)
    recon, files, texts = scan(tmp_path)
    result = recon.scan_hotspots(tmp_path, files, texts, 30)
    assert result["counts"][rule] == 1
    assert result["hits"][rule][0]["loc"].endswith(":1")


@pytest.mark.parametrize(
    "source, rule",
    [
        ('let note = "sqlx::query(&format!(\\"SELECT {id}\\"))";', "rust-sql-format"),
        (
            'let note = "Command::new(\\"sh\\").arg(\\"-c\\").arg(user_input)";',
            "rust-cmd-shell",
        ),
        (
            'let note = "CorsLayer::permissive().allow_credentials(true)";',
            "rust-cors-permissive",
        ),
        ('let note = "Validation { validate_exp: false }";', "rust-jwt-weak"),
        ('let note = "Html(user_input)";', "rust-html-raw"),
        ('let note = "std::fs::read(root.join(user_path))";', "rust-path-join"),
    ],
)
def test_rust_hotspots_ignore_lookalikes_inside_string_literals(tmp_path, source, rule):
    write(tmp_path, "src/notes.rs", source)
    recon, files, texts = scan(tmp_path)
    assert recon.scan_hotspots(tmp_path, files, texts, 30)["counts"].get(rule, 0) == 0


@pytest.mark.parametrize(
    "rel, source, rule",
    [
        (
            "src/db.rs",
            'sqlx::query(\n    "SELECT * FROM users WHERE id = ?"\n).bind(user_id);',
            "rust-sql-format",
        ),
        (
            "src/process.rs",
            'Command::new("sh")\n    .arg("-c")\n    .arg("echo fixed");',
            "rust-cmd-shell",
        ),
        (
            "src/cors.rs",
            "CorsLayer::new()\n    .allow_origin(Any);",
            "rust-cors-permissive",
        ),
        (
            "src/auth.rs",
            "let validation = Validation {\n    validate_exp: true,\n};",
            "rust-jwt-weak",
        ),
        ("src/render.rs", "Html(\n    escape(user_input)\n)", "rust-html-raw"),
        (
            "src/files.rs",
            "let candidate = root.join(user_path);\nstd::fs::read(candidate)?;",
            "rust-path-join",
        ),
    ],
)
def test_harmless_multiline_rust_patterns_are_silent(tmp_path, rel, source, rule):
    write(tmp_path, rel, source)
    recon, files, texts = scan(tmp_path)
    assert recon.scan_hotspots(tmp_path, files, texts, 30)["counts"].get(rule, 0) == 0


@pytest.mark.parametrize(
    "source",
    [
        "sqlx::query(\n" + "\n".join([""] * 20) + '\n&format!("SELECT {id}", id));',
        "sqlx::query(" + " " * 5001 + '&format!("SELECT {id}", id));',
    ],
)
def test_sql_hotspot_rejects_calls_beyond_window_caps(tmp_path, source):
    write(tmp_path, "src/db.rs", source)
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"].get(
            "rust-sql-format", 0
        )
        == 0
    )


def test_other_rust_hotspots_do_not_cross_more_than_20_lines(tmp_path):
    write(
        tmp_path,
        "src/cors.rs",
        "CorsLayer::permissive()" + "\n" * 20 + ".allow_credentials(true);",
    )
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"].get(
            "rust-cors-permissive", 0
        )
        == 0
    )


def test_shell_command_requires_shell_c_and_dynamic_command(tmp_path):
    write(
        tmp_path,
        "src/process.rs",
        """
Command::new("sh").arg("-c").arg(format!("convert {}", user_input));
Command::new("git").arg("status");
Command::new("sh").arg("-c").arg("echo fixed");
""",
    )
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"]["rust-cmd-shell"] == 1
    )


@pytest.mark.parametrize(
    "line",
    [
        "CorsLayer::permissive().allow_credentials(true);",
        "web::Cors::permissive().supports_credentials(true);",
    ],
)
def test_permissive_credentialed_cors_is_reported(tmp_path, line):
    write(tmp_path, "src/cors.rs", line)
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"][
            "rust-cors-permissive"
        ]
        == 1
    )


@pytest.mark.parametrize(
    "line",
    [
        "CorsLayer::new().allow_origin(Any);",
        "CorsLayer::permissive();",
    ],
)
def test_ordinary_or_noncredentialed_cors_is_silent(tmp_path, line):
    write(tmp_path, "src/cors.rs", line)
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"].get(
            "rust-cors-permissive", 0
        )
        == 0
    )


def test_jwt_rule_requires_explicit_validation_bypass(tmp_path):
    write(
        tmp_path,
        "src/auth.rs",
        """
validation.insecure_disable_signature_validation();
let claims = decode::<Claims>(token, &key, &validation);
let verified = decode::<Claims>(token, &key, &Validation::new(Algorithm::HS256));
""",
    )
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"]["rust-jwt-weak"] == 1
    )


def test_jwt_decode_alone_is_not_reported(tmp_path):
    write(
        tmp_path,
        "src/auth.rs",
        "let claims = decode::<Claims>(token, &key, &validation);\n",
    )
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"].get(
            "rust-jwt-weak", 0
        )
        == 0
    )


@pytest.mark.parametrize(
    "rel, line",
    [
        ("src/render.rs", "Html(user_input)"),
        ("templates/post.tera", "<p>{{ body | safe }}</p>"),
    ],
)
def test_dynamic_raw_html_sink_is_reported(tmp_path, rel, line):
    write(tmp_path, rel, line)
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"]["rust-html-raw"] == 1
    )
    if rel.endswith(".tera"):
        assert rel in {path.relative_to(tmp_path).as_posix() for path in files}


@pytest.mark.parametrize(
    "line",
    [
        "Html(escape(user_input))",
        'Html("constant markup")',
        "<p>{{ body }}</p>",
    ],
)
def test_escaped_or_constant_html_is_silent(tmp_path, line):
    rel = "templates/post.html" if "{{" in line else "src/render.rs"
    write(tmp_path, rel, line)
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"].get(
            "rust-html-raw", 0
        )
        == 0
    )


def test_path_join_requires_user_value_and_file_sink(tmp_path):
    write(
        tmp_path,
        "src/files.rs",
        """
let data = std::fs::read(root.join(user_path));
let safe = root.join("logo.png");
let unrelated = root.join(user_path);
""",
    )
    recon, files, texts = scan(tmp_path)
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"]["rust-path-join"] == 1
    )


def test_path_rule_does_not_follow_join_and_sink_across_statements(tmp_path):
    write(
        tmp_path,
        "src/files.rs",
        """
let candidate = root.join(user_path);
let resolved = candidate.canonicalize()?;
if resolved.starts_with(root.canonicalize()?) { std::fs::read(resolved)?; }
""",
    )
    recon, files, texts = scan(tmp_path)
    # The narrow heuristic reports only a join and file sink in one statement;
    # this silence does not mean the scanner proved the containment check safe.
    assert (
        recon.scan_hotspots(tmp_path, files, texts, 30)["counts"].get(
            "rust-path-join", 0
        )
        == 0
    )


def test_rust_lexer_handles_lifetimes_chars_raw_and_byte_strings():
    recon = load_recon()
    source = """
fn route<'a>(value: &'a str) {
    let close = ')';
    let slash = '/';
    let bytes = b')';
    let raw = r###"// not a comment /* ) } ]"###;
    let byte_raw = br##"/* not a comment // ) ]"##;
    /* ignored ) /* nested ] */ } */ // ignored ]
}
"""
    masked = recon._rust_mask_comments(source)
    assert 'r###"// not a comment /* ) } ]"###' in masked
    assert 'br##"/* not a comment // ) ]"##' in masked
    assert "ignored )" not in masked
    assert len(masked) == len(source)
    assert masked.count("\n") == source.count("\n")


def test_rust_matching_close_skips_lifetimes_chars_and_raw_strings():
    recon = load_recon()
    source = """call((PhantomData::<&'a str>, ')', b']', " ) ] ",
    r###") } ]"###, br##") ]"##, /* ) /* ] */ } */ nested())) after"""
    opening = source.index("(")
    closing = recon._rust_matching_close(source, opening)
    assert source[closing] == ")"
    assert source[closing + 1 :] == " after"


@pytest.mark.parametrize(
    "literal, expected",
    [
        ('r"zero // /* ) } ] "', "zero // /* ) } ] "),
        ('r#"one // /* ) } ] "#', "one // /* ) } ] "),
        ('r###"three hashes " #" // /* ) } ] "###', 'three hashes " #" // /* ) } ] '),
        (
            r'r##"escaped-looking \" quotes \"# remain content"##',
            r"escaped-looking \" quotes \"# remain content",
        ),
    ],
)
def test_rust_raw_string_hash_delimiters_and_contents(literal, expected):
    recon = load_recon()
    assert recon._rust_first_string(literal) == expected
    masked = recon._rust_mask_comments(f"let value = {literal}; // actual comment")
    assert "actual comment" not in masked
    if "// /* ) } ]" in literal:
        assert "// /* ) } ]" in masked


def test_unterminated_raw_string_fails_safely_and_does_not_extract_route():
    recon = load_recon()
    source = 'Router::new().route(r##"/users"#, get(list_users));'
    assert recon._rust_first_string('r##"/users"#') is None
    assert recon._rust_matching_close(
        source, source.index("(", source.index(".route"))
    ) == len(source)
    assert recon._rust_routes(source, "src/main.rs") == []


def test_rust_reference_exists_and_is_linked():
    skill = ROOT / "fullstack-audit"
    reference = skill / "references/stacks/rust-web.md"
    assert reference.is_file()
    assert "references/stacks/rust-web.md" in (skill / "SKILL.md").read_text(
        encoding="utf-8"
    )
