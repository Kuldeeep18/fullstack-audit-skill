"""Regression tests running recon.py against bundled eval apps (#122)."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECON = ROOT / "fullstack-audit" / "scripts" / "recon.py"
EVALS = ROOT / "fullstack-audit" / "evals"


def _run_recon(fixture: Path, tmp_path: Path):
    md_out = tmp_path / "recon.md"
    json_out = tmp_path / "recon.json"
    sarif_out = tmp_path / "recon.sarif"
    proc = subprocess.run(
        [
            sys.executable,
            str(RECON),
            str(fixture),
            "--out",
            str(md_out),
            "--json",
            str(json_out),
            "--sarif",
            str(sarif_out),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.returncode == 0
    return (
        md_out.read_text(encoding="utf-8"),
        json.loads(json_out.read_text(encoding="utf-8")),
        json.loads(sarif_out.read_text(encoding="utf-8")),
    )


def test_php_web_audit_eval_regression(tmp_path: Path):
    fixture = EVALS / "php-web-audit" / "files" / "partner-portal"
    md, data, sarif = _run_recon(fixture, tmp_path)

    assert "Laravel" in data["stack"]["technologies"]
    backend = {(r["kind"], r["route"]) for r in data["routes"]["backend"]}
    assert ("wordpress rest", "/export") in backend

    hotspots = data["hotspots"]
    for rid in (
        "sqli-raw-api",
        "sqli-php-interp",
        "xss-framework-raw",
        "path-php",
        "wp-nopriv",
        "deserialize",
        "mass-assignment",
        "upload",
        "debug-on",
        "secret-assignment",
    ):
        assert hotspots.get(rid, {}).get("count", 0) >= 1, rid

    path_locs = {h["loc"] for h in hotspots["path-php"]["hits"]}
    assert "app/Http/Controllers/UploadController.php:30" in path_locs

    # Safe calibration controls in OrderController.php must not fire SQLi or mass-assignment.
    sqli_locs = {h["loc"] for h in hotspots["sqli-raw-api"]["hits"]}
    assert "app/Http/Controllers/OrderController.php:15" in sqli_locs
    assert "app/Http/Controllers/OrderController.php:40" not in sqli_locs

    ma_locs = {h["loc"] for h in hotspots["mass-assignment"]["hits"]}
    assert "app/Http/Controllers/OrderController.php:53" not in ma_locs

    # Synthetic APP_KEY must be redacted across Markdown, JSON, and SARIF.
    raw_app_key = "base64:SYNTHETIC_DEMO_KEY_NOT_REAL_000000000000="
    assert raw_app_key not in md
    assert raw_app_key not in json.dumps(data)
    assert raw_app_key not in json.dumps(sarif)


def test_python_api_audit_eval_regression(tmp_path: Path):
    fixture = EVALS / "python-api-audit" / "files" / "invoice-api"
    _md, data, _sarif = _run_recon(fixture, tmp_path)

    routes = {r["route"] for r in data["routes"]["backend"]}
    for expected in ("/login", "/invoices", "/invoices/search", "/preview/reminder", "/import/invoices"):
        assert expected in routes

    hotspots = data["hotspots"]
    assert hotspots["sqli-python-format"]["count"] >= 1
    assert hotspots["ssti"]["count"] >= 1
    assert hotspots["deserialize"]["count"] >= 1

    # Parameterized query in invoices_over() must stay silent.
    sqli_locs = {h["loc"] for h in hotspots["sqli-python-format"]["hits"]}
    assert "invoices.py:31" in sqli_locs
    assert "invoices.py:44" not in sqli_locs


def test_django_drf_audit_eval_regression(tmp_path: Path):
    fixture = EVALS / "django-drf-audit" / "files" / "helpdesk"
    md, data, sarif = _run_recon(fixture, tmp_path)

    assert "Django" in data["stack"]["technologies"]
    assert "Django REST Framework" in data["stack"]["technologies"]

    backend = {(r["kind"], r["route"]) for r in data["routes"]["backend"]}
    for route in ("account/email/", "api/tickets/import/", "api/tickets/by-status/", "api/tickets/<int:pk>/"):
        assert ("django urls", route) in backend

    # Exact locations: each planted bug is found and its safe pair stays silent.
    hotspots = data["hotspots"]
    for rid, expected in {
        "debug-on": {"helpdesk/settings.py:6"},
        "secret-assignment": {"helpdesk/settings.py:8"},
        "idor-lookup": {"tickets/views.py:32"},
        "mass-assignment": {"tickets/serializers.py:9"},
        "sqli-python-format": {"tickets/views.py:48"},
        "xss-framework-raw": {"tickets/views.py:68", "tickets/templates/tickets/staff_ticket.html:6"},
    }.items():
        assert {h["loc"] for h in hotspots[rid]["hits"]} == expected, rid

    # The import line is a lead too, so check only the two views here.
    csrf_locs = {h["loc"] for h in hotspots["csrf-exempt"]["hits"]}
    assert "tickets/views.py:74" in csrf_locs
    assert not any(f"tickets/views.py:{line}" in csrf_locs for line in range(83, 89))

    # Synthetic SECRET_KEY must be redacted across Markdown, JSON, and SARIF.
    raw_key = "synthetic-django-key-for-eval-only-0000"
    assert raw_key in (fixture / "helpdesk" / "settings.py").read_text(encoding="utf-8")
    assert raw_key not in md
    assert raw_key not in json.dumps(data)
    assert raw_key not in json.dumps(sarif)


def test_sveltekit_audit_eval_regression(tmp_path: Path):
    fixture = EVALS / "sveltekit-audit" / "files" / "sveltekit-notes"
    _md, data, _sarif = _run_recon(fixture, tmp_path)

    assert "SvelteKit" in data["stack"]["technologies"]
    assert "Svelte" in data["stack"]["technologies"]

    backend = {(r["kind"], r["route"]) for r in data["routes"]["backend"]}
    assert ("sveltekit hooks", "/*") in backend
    assert ("sveltekit load/actions", "/login") in backend
    assert ("sveltekit load/actions", "/notes") in backend
    assert ("sveltekit endpoint", "/api/notes/[id]") in backend

    hotspots = data["hotspots"]
    assert hotspots["sveltekit-csrf-off"]["count"] == 1
    assert hotspots["xss-framework-raw"]["count"] == 2
    assert hotspots["cookie-weak-flags"]["count"] == 2
