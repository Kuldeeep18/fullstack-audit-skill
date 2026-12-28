"""Regression tests for secret detection and redaction hardening (#79)."""

import json
import subprocess
import sys
from pathlib import Path

RECON = Path(__file__).resolve().parent.parent / "fullstack-audit" / "scripts" / "recon.py"


def _run_recon(root: Path, tmp_path: Path):
    md_out = tmp_path / "recon.md"
    json_out = tmp_path / "recon.json"
    sarif_out = tmp_path / "recon.sarif"
    proc = subprocess.run(
        [
            sys.executable,
            str(RECON),
            str(root),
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
    return md_out.read_text("utf-8"), json.loads(json_out.read_text("utf-8")), json.loads(sarif_out.read_text("utf-8"))


def test_unquoted_env_lowercase_and_asia_keys_detected_and_redacted(tmp_path: Path):
    app = tmp_path / "app"
    app.mkdir()

    unquoted_stripe = "supersecretvalue12345"
    unquoted_api = "myveryrealunquotedsecret99"
    unquoted_db = "realpassword99"
    lower_jwt = "supersecretpassphrase"
    # Synthetic STS key (not a real AWS credential)
    asia_key = "ASIA" + "1234567890ABCDEF"
    akia_key = "AKIA" + "1234567890ABCDEF"

    (app / ".env").write_text(
        "\n".join([
            f"STRIPE_KEY={unquoted_stripe}",
            f"API_SECRET={unquoted_api}",
            f"DB_PASSWORD={unquoted_db}",
            "API_KEY=${FROM_ENV}",
            "NEXT_PUBLIC_API_KEY=$VAR_PLACEHOLDER",
            "# DB_PASSWORD=ignoredcommentsecret99",
        ]) + "\n",
        encoding="utf-8",
    )
    (app / ".env.example").write_text(
        "DATABASE_URL=postgres://user:mypassword@localhost/db\n",
        encoding="utf-8",
    )
    (app / "config.ts").write_text(
        "\n".join([
            f'const jwt_secret = "{lower_jwt}";',
            'const short_key = "user_name";',
            f'const tmpAws = "{asia_key}";',
            f'const permAws = "{akia_key}";',
            'const sv = process.env.PUBLIC_SUPABASE_SERVICE_ROLE_KEY;',
            'const nx = process.env.NUXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;',
        ]) + "\n",
        encoding="utf-8",
    )

    md, data, sarif = _run_recon(app, tmp_path)
    hotspots = data["hotspots"]

    # Unquoted .env + lowercase secret detected
    sa_hits = hotspots["secret-assignment"]["hits"]
    sa_locs = {h["loc"] for h in sa_hits}
    assert ".env:1" in sa_locs
    assert ".env:2" in sa_locs
    assert ".env:3" in sa_locs
    assert ".env:4" not in sa_locs
    assert ".env:5" not in sa_locs
    assert ".env:6" not in sa_locs
    assert "config.ts:1" in sa_locs
    assert "config.ts:2" not in sa_locs

    # Raw secrets must never leak into Markdown, JSON, or SARIF
    sarif_text = json.dumps(sarif)
    for raw in (unquoted_stripe, unquoted_api, unquoted_db, lower_jwt, asia_key, akia_key):
        assert raw not in md
        assert raw not in json.dumps(data)
        assert raw not in sarif_text

    # ASIA and AKIA both detected
    aws_locs = {h["loc"] for h in hotspots["secret-aws"]["hits"]}
    assert "config.ts:3" in aws_locs
    assert "config.ts:4" in aws_locs

    # .env.example tagged as template, not real .env
    db_hits = [h for h in hotspots["secret-db-url"]["hits"] if h["loc"].startswith(".env.example:")]
    assert len(db_hits) == 1
    assert db_hits[0]["env_file"] is False
    assert db_hits[0]["env_template"] is True
    assert "`[.env template]`" in md

    # Public client prefixes trigger supabase-service-role-client
    sr_locs = {h["loc"] for h in hotspots["supabase-service-role-client"]["hits"]}
    assert "config.ts:5" in sr_locs
    assert "config.ts:6" in sr_locs


def test_multi_secret_and_jwt_lines_never_leak_plaintext(tmp_path: Path):
    app = tmp_path / "app"
    app.mkdir()
    first = "firstRealSecretValue123"
    second = "secondRealSecretValue456"
    jwt_sign = "jwtSigningSecretValue789"
    jwt_verify = "jwtVerifySecretValue012"
    db_password = "dbPasswordValue345"
    assignment = "assignmentSecretValue678"
    rule_secret = "ruleLineSecretValue901"
    (app / "config.js").write_text(
        "\n".join([
            f'const a = {{ apiKey: "{first}", authToken: "{second}" }};',
            f'const token = jwt.sign(payload, "{jwt_sign}");',
            f"const decoded = jwt.verify(token, '{jwt_verify}');",
            f'const cfg = {{ databaseUrl: "postgres://user:{db_password}@localhost/db", apiKey: "{assignment}" }};',
            f'const apiKey = "{rule_secret}"; eval(userInput);',
        ]) + "\n",
        encoding="utf-8",
    )
    md, data, sarif = _run_recon(app, tmp_path)
    for raw in (first, second, jwt_sign, jwt_verify, db_password, assignment, rule_secret):
        assert raw not in md
        assert raw not in json.dumps(data)
        assert raw not in json.dumps(sarif)
    hotspots = data["hotspots"]
    assert "config.js:2" in {h["loc"] for h in hotspots["jwt-hardcoded-secret"]["hits"]}
    assert "config.js:3" in {h["loc"] for h in hotspots["jwt-hardcoded-secret"]["hits"]}
