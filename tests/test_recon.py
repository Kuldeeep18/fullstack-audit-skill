"""Tests for fullstack-audit/scripts/recon.py.

The secret-redaction tests are the important ones: recon output gets pasted
into audit reports, so a hard-coded credential from the scanned repo must
never appear in full in either the Markdown or the JSON output.
"""

import importlib.util
import json
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECON = ROOT / "fullstack-audit" / "scripts" / "recon.py"
EVALS = ROOT / "fullstack-audit" / "evals"
VULN_SHOP = EVALS / "full-audit-shop-app" / "files" / "vuln-shop"
NOTES_APP = EVALS / "notes-app-calibration" / "files" / "notes-app"
INVOICE_APP = EVALS / "supabase-rls-audit" / "files" / "invoice-app"

spec = importlib.util.spec_from_file_location("recon", RECON)
recon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recon)


def run_recon(app: Path, tmp_path: Path):
    """Run recon as a subprocess; return (markdown, parsed_json)."""
    json_out = tmp_path / "recon.json"
    proc = subprocess.run(
        [sys.executable, str(RECON), str(app), "--json", str(json_out)],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout, json.loads(json_out.read_text())


def fixture_secret() -> str:
    """Read the hard-coded key from the fixture instead of copying it here,
    so this test file never contains the secret itself."""
    src = (VULN_SHOP / "server.js").read_text()
    m = re.search(r'ADMIN_API_KEY\s*=\s*["\']([^"\']+)["\']', src)
    assert m, "ADMIN_API_KEY fixture changed; update this test"
    return m.group(1)


# --- stack detection -------------------------------------------------------

def test_stack_vuln_shop_is_node_http_and_sqlite(tmp_path):
    _, data = run_recon(VULN_SHOP, tmp_path)
    tech = data["stack"]["technologies"]
    assert "Node http server (no framework)" in tech
    assert "SQLite (node:sqlite)" in tech


def test_stack_invoice_app_is_nextjs_and_supabase(tmp_path):
    _, data = run_recon(INVOICE_APP, tmp_path)
    tech = data["stack"]["technologies"]
    assert "Next.js" in tech
    assert "Supabase" in tech


def test_stack_notes_app_is_node(tmp_path):
    _, data = run_recon(NOTES_APP, tmp_path)
    tech = data["stack"]["technologies"]
    assert "Node.js project" in tech


# --- secret redaction ------------------------------------------------------

def test_redact_never_returns_full_value():
    secret = fixture_secret()
    redacted = recon.redact(secret)
    assert secret not in redacted
    assert redacted.endswith("...[redacted]")
    # short values are redacted too
    assert recon.redact("hunter2") == "hu...[redacted]"
    # values short enough that a 2-char prefix would be the whole secret
    assert recon.redact("ab") == "...[redacted]"
    assert recon.redact("a") == "...[redacted]"
    assert recon.redact("") == "...[redacted]"


def test_secret_absent_from_markdown_and_json_output(tmp_path):
    secret = fixture_secret()
    md, data = run_recon(VULN_SHOP, tmp_path)
    assert secret not in md
    assert secret not in json.dumps(data)


# --- routes ----------------------------------------------------------------

def test_vuln_shop_route_inventory(tmp_path):
    _, data = run_recon(VULN_SHOP, tmp_path)
    backend = data["routes"]["backend"]
    assert len(backend) == 14
    routes = {(r["route"], tuple(r["methods"])) for r in backend}
    assert ("/api/login", ("POST",)) in routes
    assert ("/api/products", ("GET",)) in routes


# --- Supabase RLS gaps -----------------------------------------------------

def test_rls_gaps_flags_invoices_table(tmp_path):
    _, data = run_recon(INVOICE_APP, tmp_path)
    assert any(gap.startswith("invoices ") for gap in data["rls_gaps"])


# --- edge cases ------------------------------------------------------------

def test_empty_folder(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    md, data = run_recon(empty, tmp_path)
    assert data["routes"]["backend"] == []
    assert data["rls_gaps"] in (None, [])


def test_binary_and_minified_files_do_not_crash(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "blob.js").write_bytes(b"\x00\x01\x02\xff" * 512)
    (app / "bundle.js").write_text("var x=1;" * 2000)  # one huge line
    (app / "server.js").write_text("const http = require('node:http');\n")
    _, data = run_recon(app, tmp_path)
    assert "Node http server (no framework)" in data["stack"]["technologies"]


def test_node_modules_is_skipped(tmp_path):
    app = tmp_path / "app"
    nm = app / "node_modules" / "evil"
    nm.mkdir(parents=True)
    secret = "sk-live-1234567890abcdef1234567890"
    (nm / "index.js").write_text(f'const ADMIN_API_KEY = "{secret}";\n')
    (app / "server.js").write_text("const http = require('node:http');\n")
    md, data = run_recon(app, tmp_path)
    assert secret not in md
    assert secret not in json.dumps(data)
    walked = [p.relative_to(app) for p in recon.walk(app)]
    assert not any("node_modules" in p.parts for p in walked)


def test_json_output_has_schema_metadata(tmp_path):
    _, data = run_recon(VULN_SHOP, tmp_path)
    assert data["schema_version"] == "1.0"
    generated = datetime.fromisoformat(data["generated_at"])
    assert generated.utcoffset() is not None and generated.utcoffset().total_seconds() == 0
    assert "vuln-shop" in data["target"]
    for key in ("stack", "inventory", "routes", "hotspots"):
        assert key in data