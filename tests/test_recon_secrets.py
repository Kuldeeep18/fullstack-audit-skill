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
    # jwt_secret assignment is reported by the dedicated JWT rule (#106),
    # not duplicated under the generic assignment rule
    assert "config.ts:1" not in sa_locs
    jwt_locs = {h["loc"] for h in hotspots["secret-jwt-hardcoded"]["hits"]}
    assert "config.ts:1" in jwt_locs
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


def test_hardcoded_jwt_and_weak_hmac_secrets_detected_and_redacted(tmp_path: Path):
    """#106: short/weak JWT + HMAC keys slip past the 8-char assignment rule."""
    app = tmp_path / "app"
    app.mkdir()
    strong = "kX9$mQ2!vR7#zL4p"
    (app / "auth.js").write_text(
        "\n".join([
            'const a = jwt.sign(payload, "secret");',
            "const b = jwt.verify(token, 'supersecret');",
            'const c = jwt.sign(payload, process.env.JWT_SECRET);',
            "const d = jwt.verify(token, publicKey);",
            'const e = createHmac("sha256", "jwt_secret");',
            f'const f = jwt.sign(payload, "{strong}");',
            'const g = jwt.sign(payload, "your-jwt-secret-here");',
        ]) + "\n",
        encoding="utf-8",
    )
    (app / "config.py").write_text(
        "\n".join([
            'JWT_SECRET = "changeme"',
            "hmac_key = 'weakkey1'",
            "signing_secret = os.environ['SIGNING_SECRET']",
            "secretOrKey = 'keyboard cat'",
        ]) + "\n",
        encoding="utf-8",
    )
    (app / ".env").write_text("JWT_SECRET=secret\nHMAC_KEY=${FROM_ENV}\n", encoding="utf-8")

    md, data, sarif = _run_recon(app, tmp_path)
    hits = data["hotspots"]["secret-jwt-hardcoded"]["hits"]
    locs = [h["loc"] for h in hits]
    assert locs.count("auth.js:1") == 1
    for loc in ("auth.js:2", "auth.js:5", "auth.js:6", "config.py:1", "config.py:2", "config.py:4", ".env:1"):
        assert loc in locs, loc
    for loc in ("auth.js:3", "auth.js:4", "auth.js:7", "config.py:3", ".env:2"):
        assert loc not in locs, loc
    sarif_text = json.dumps(sarif)
    for raw in ("supersecret", strong, "weakkey1", "keyboard cat"):
        assert raw not in md
        assert raw not in json.dumps(data)
        assert raw not in sarif_text


def test_unquoted_env_secrets_redacted_in_rules_snippets(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    (app / ".env").write_text(
        "NEXT_PUBLIC_ADMIN_SECRET=unquotedrealvalue99\n"
        "VITE_PRIVATE_PASSWORD=mysecretpass99\n"
        "NEXT_PUBLIC_EXAMPLE_SECRET=your_placeholder_secret\n",
        encoding="utf-8",
    )

    md, data, sarif = _run_recon(app, tmp_path)
    pub_hits = data["hotspots"].get("public-env-secret", {}).get("hits", [])
    assert len(pub_hits) >= 2
    json_text = json.dumps(data)
    sarif_text = json.dumps(sarif)
    for raw in ("unquotedrealvalue99", "mysecretpass99"):
        assert raw not in md
        assert raw not in json_text
        assert raw not in sarif_text
    assert "unquot...[redacted]" in json_text
    assert "mysecr...[redacted]" in json_text


def test_provider_secret_prefixes_detected_and_redacted(tmp_path: Path):
    """#120: distinctive provider tokens detected regardless of variable name."""
    app = tmp_path / "app"
    app.mkdir()

    whsec = "whsec_" + "AbCdEfGh1234567890IjKlMnOpQrStUv=="
    sg = "SG." + "AbCdEfGh12345678" + "." + "ZyXwVuTs9876543210QpOnMl"
    hf = "hf_" + "AbCdEfGhIjKlMnOpQrSt1234"
    npm = "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    pypi = "pypi-AgEIcHlwaS5vcmc" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-" + "abcdef"
    sb = "sb_secret_" + "AbCdEfGhIjKlMnOpQrStUvWx"

    placeholder_whsec = "whsec_example_1234567890abcdef123456"
    placeholder_hf = "hf_" + "x" * 24

    (app / "tokens.ts").write_text(
        "\n".join([
            f'const webhook = "{whsec}";',
            f'const mail = "{sg}";',
            f'const model = "{hf}";',
            f'const registry = "{npm}";',
            f'const pkg = "{pypi}";',
            f'const supa = "{sb}";',
            f'const doc1 = "{placeholder_whsec}";',
            f'const doc2 = "{placeholder_hf}";',
        ]) + "\n",
        encoding="utf-8",
    )

    md, data, sarif = _run_recon(app, tmp_path)
    hotspots = data["hotspots"]

    expected = [
        ("secret-stripe-webhook", "tokens.ts:1"),
        ("secret-sendgrid", "tokens.ts:2"),
        ("secret-huggingface", "tokens.ts:3"),
        ("secret-npm", "tokens.ts:4"),
        ("secret-pypi", "tokens.ts:5"),
        ("secret-supabase-secret", "tokens.ts:6"),
    ]
    for rid, loc in expected:
        locs = {h["loc"] for h in hotspots[rid]["hits"]}
        assert loc in locs, (rid, locs)
        assert "tokens.ts:7" not in locs
        assert "tokens.ts:8" not in locs

    sarif_text = json.dumps(sarif)
    data_text = json.dumps(data)
    for raw in (whsec, sg, hf, npm, pypi, sb):
        assert raw not in md
        assert raw not in data_text
        assert raw not in sarif_text
