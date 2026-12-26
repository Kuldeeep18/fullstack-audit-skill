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


# --- git_tracked_env: real env files vs. safe templates ---------------------------------

import pytest  # noqa: E402


@pytest.mark.parametrize("name, flagged", [
    (".env", True),
    (".env.local", True),
    (".env.production", True),
    (".env.staging", True),
    (".env.development.local", True),
    ("production.env", True),
    (".env.example", False),
    (".env.sample", False),
    (".env.template", False),
    (".env.schema", False),
    (".env.local.example", False),
    ("example.env", False),
    (".env.dist", False),
])
def test_env_file_vs_template(name, flagged):
    assert (recon.is_env_file(name) and not recon.is_env_template(name)) is flagged


def _git(repo: Path, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def test_git_tracked_env_flags_only_real_env_files(tmp_path):
    for name in (".env", ".env.production", ".env.example", ".env.sample", "app.py"):
        (tmp_path / name).write_text("X=1\n")
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / ".env.local").write_text("X=1\n")
    (tmp_path / ".env.staging").write_text("X=1\n")       # on disk but never committed
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".env", ".env.production", ".env.example", ".env.sample", "app.py", "config/.env.local")
    assert sorted(recon.git_tracked_env(tmp_path)) == [".env", ".env.production", "config/.env.local"]


def test_git_tracked_env_non_git_folder(tmp_path):
    (tmp_path / ".env").write_text("X=1\n")
    assert recon.git_tracked_env(tmp_path) == []


def test_git_tracked_env_without_git_installed(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()

    def no_git(*args, **kwargs):
        raise FileNotFoundError("git")

    monkeypatch.setattr(recon.subprocess, "run", no_git)
    assert recon.git_tracked_env(tmp_path) == []


def test_git_tracked_env_broken_repo(tmp_path):
    (tmp_path / ".git").mkdir()                            # looks like a repo, but git can't read it
    assert recon.git_tracked_env(tmp_path) == []


def test_detect_stack_python_and_js_ai_sdks(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text(
        "fastapi>=0.115.0\n"
        "openai>=1.50.0\n"
        "anthropic==0.40.0\n"
        "langchain>=0.3.0\n"
        "langchain-core>=0.3.0\n"
        "llama-index>=0.11.0\n"
        "google-genai>=1.0.0\n",
        encoding="utf-8",
    )
    pkg = tmp_path / "package.json"
    pkg.write_text(
        '{"dependencies": {"langchain": "^0.3.0", "@google/generative-ai": "^0.21.0"}}',
        encoding="utf-8",
    )
    files = [req, pkg]
    texts = {p: p.read_text(encoding="utf-8") for p in files}
    tech = recon.detect_stack(tmp_path, files, texts)["technologies"]

    for expected in (
        "FastAPI",
        "OpenAI SDK (py)",
        "Anthropic SDK (py)",
        "LangChain (py)",
        "LangChain Core (py)",
        "LlamaIndex (py)",
        "Google GenAI SDK (py)",
        "LangChain (JS)",
        "Google Gemini SDK (JS)",
    ):
        assert expected in tech


def test_llm_output_sink_positive_and_negative(tmp_path):
    bad_py = tmp_path / "assistant.py"
    bad_py.write_text(
        "from openai import OpenAI\n"
        "client = OpenAI()\n"
        "llm_output = client.chat.completions.create(model='gpt-4o', messages=[]).choices[0].message.content\n"
        "eval(llm_output)\n"
        "mark_safe(llm_output)\n"
        "cursor.execute(generated_sql)\n",
        encoding="utf-8",
    )
    bad_js = tmp_path / "chat.ts"
    bad_js.write_text(
        "import Anthropic from '@anthropic-ai/sdk';\n"
        "const model_output = await client.messages.create({});\n"
        "box.innerHTML = model_output;\n",
        encoding="utf-8",
    )
    safe_py = tmp_path / "safe_assistant.py"
    safe_py.write_text(
        "from openai import OpenAI\n"
        "from markupsafe import escape\n"
        "llm_output = client.chat.completions.create(model='gpt-4o', messages=[]).choices[0].message.content\n"
        "safe_html = escape(llm_output)\n"
        "cursor.execute('INSERT INTO logs (msg) VALUES (%s)', (llm_output,))\n",
        encoding="utf-8",
    )
    non_llm_py = tmp_path / "plain.py"
    non_llm_py.write_text("eval(user_expr)\n", encoding="utf-8")

    bad_hs = recon.scan_hotspots(
        tmp_path,
        [bad_py, bad_js],
        {bad_py: bad_py.read_text(encoding="utf-8"), bad_js: bad_js.read_text(encoding="utf-8")},
        50,
    )
    assert [h["loc"] for h in bad_hs["hits"]["llm-output-sink"]] == [
        "assistant.py:4",
        "assistant.py:5",
        "assistant.py:6",
        "chat.ts:3",
    ]

    safe_hs = recon.scan_hotspots(
        tmp_path,
        [safe_py, non_llm_py],
        {safe_py: safe_py.read_text(encoding="utf-8"), non_llm_py: non_llm_py.read_text(encoding="utf-8")},
        50,
    )
    assert safe_hs["hits"]["llm-output-sink"] == []


def test_llm_unsafe_tool_exec_positive_and_negative(tmp_path):
    risky = tmp_path / "agent.py"
    risky.write_text(
        "from langchain_experimental.tools import PythonREPLTool\n"
        "tool = PythonREPLTool()\n"
        "agent = create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)\n",
        encoding="utf-8",
    )
    safe = tmp_path / "safe_agent.py"
    safe.write_text(
        "from langchain_core.tools import tool\n"
        "agent = load_agent(llm, allow_dangerous_code=False)\n",
        encoding="utf-8",
    )

    risky_hs = recon.scan_hotspots(tmp_path, [risky], {risky: risky.read_text(encoding="utf-8")}, 50)
    assert [h["loc"] for h in risky_hs["hits"]["llm-unsafe-tool-exec"]] == [
        "agent.py:2",
        "agent.py:3",
    ]

    safe_hs = recon.scan_hotspots(tmp_path, [safe], {safe: safe.read_text(encoding="utf-8")}, 50)
    assert safe_hs["hits"]["llm-unsafe-tool-exec"] == []


def test_llm_unauthenticated_call_positive_and_negative(tmp_path):
    open_route = tmp_path / "open_ai.py"
    open_route.write_text(
        "from fastapi import FastAPI\n"
        "from openai import OpenAI\n"
        "app = FastAPI()\n"
        "client = OpenAI()\n"
        "@app.post('/chat')\n"
        "def chat():\n"
        "    return client.chat.completions.create(model='gpt-4o-mini', messages=[])\n",
        encoding="utf-8",
    )
    protected_route = tmp_path / "protected_ai.py"
    protected_route.write_text(
        "from fastapi import Depends, FastAPI\n"
        "from openai import OpenAI\n"
        "app = FastAPI()\n"
        "client = OpenAI()\n"
        "@app.post('/chat')\n"
        "def chat(user=Depends(get_current_user)):\n"
        "    return client.chat.completions.create(model='gpt-4o-mini', messages=[])\n",
        encoding="utf-8",
    )
    rate_limited_route = tmp_path / "limited_ai.py"
    rate_limited_route.write_text(
        "from flask import Flask\n"
        "from anthropic import Anthropic\n"
        "app = Flask(__name__)\n"
        "@app.route('/ask', methods=['POST'])\n"
        "@limiter.limit('10/minute')\n"
        "def ask():\n"
        "    return client.messages.create(model='claude-3-5-sonnet-latest', max_tokens=256, messages=[])\n",
        encoding="utf-8",
    )

    open_hs = recon.scan_hotspots(
        tmp_path, [open_route], {open_route: open_route.read_text(encoding="utf-8")}, 50
    )
    assert [h["loc"] for h in open_hs["hits"]["llm-unauthenticated-call"]] == ["open_ai.py:7"]

    ok_hs = recon.scan_hotspots(
        tmp_path,
        [protected_route, rate_limited_route],
        {
            protected_route: protected_route.read_text(encoding="utf-8"),
            rate_limited_route: rate_limited_route.read_text(encoding="utf-8"),
        },
        50,
    )
    assert ok_hs["hits"]["llm-unauthenticated-call"] == []
