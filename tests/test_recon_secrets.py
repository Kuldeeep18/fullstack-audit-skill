"""Regression tests for secret detection and redaction hardening (#79)."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

RECON = Path(__file__).resolve().parent.parent / "fullstack-audit" / "scripts" / "recon.py"

spec = importlib.util.spec_from_file_location("recon", RECON)
recon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recon)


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


def _assert_absent(raw_values, *outputs):
    for raw in raw_values:
        for out in outputs:
            assert raw not in (out if isinstance(out, str) else json.dumps(out)), raw


def test_every_secret_on_a_line_is_redacted_in_all_outputs(tmp_path: Path):
    """#61: each hit redacted only its own value and printed its neighbours in full."""
    app = tmp_path / "app"
    app.mkdir()
    first, second = "firstRealValue123", "secondRealValue456"
    db_password, api_key = "dbPasswordValue345", "assignedValue678"
    (app / "config.js").write_text(
        f'const a = {{ apiKey: "{first}", authToken: "{second}" }};\n'
        f'const b = {{ url: "postgres://user:{db_password}@localhost/db", apiKey: "{api_key}" }};\n',
        encoding="utf-8",
    )

    md, data, sarif = _run_recon(app, tmp_path)
    _assert_absent((first, second, db_password, api_key), md, data, sarif)
    hotspots = data["hotspots"]
    # One hit per secret, as before: redaction must not change what is reported.
    assert [h["loc"] for h in hotspots["secret-assignment"]["hits"]] == ["config.js:1", "config.js:1", "config.js:2"]
    assert [h["loc"] for h in hotspots["secret-db-url"]["hits"]] == ["config.js:2"]
    assert hotspots["secret-assignment"]["hits"][0]["line"] == (
        'const a = { apiKey: "firstR...[redacted]", authToken: "second...[redacted]" };'
    )
    assert "@localhost" not in hotspots["secret-db-url"]["hits"][0]["line"]


def test_jwt_literal_secrets_are_redacted_in_all_outputs(tmp_path: Path):
    """#61: shapes jwt-hardcoded-secret matches but the secret-jwt-hardcoded regex misses."""
    app = tmp_path / "app"
    app.mkdir()
    secrets = {
        'jwt.sign(payload, "{}")': "plainSigningValue1",
        "jwt.verify(token, '{}')": "plainVerifyValue2",
        "jwt.sign(payload, `{}`)": "backtickValue3",
        'jwt.sign(buildPayload(user), "{}")': "nestedCallValue4",
        'this._jwt.sign(payload, "{}")': "prefixedObjectValue5",
        'jwt.sign(payload, "{}", {{ issuer: "acme" }})': "it's-quotedValue6",
    }
    (app / "auth.js").write_text(
        "".join(f"const t{i} = {code.format(raw)};\n" for i, (code, raw) in enumerate(secrets.items())),
        encoding="utf-8",
    )

    md, data, sarif = _run_recon(app, tmp_path)
    locs = {h["loc"] for h in data["hotspots"]["jwt-hardcoded-secret"]["hits"]}
    assert {f"auth.js:{n}" for n in range(1, 6)} <= locs
    _assert_absent([*secrets.values(), "quotedValue6"], md, data, sarif)
    assert "jwt.sign(payload" in md


def test_leads_recorded_after_the_file_loop_are_redacted(tmp_path: Path):
    """The SQL leads used the secrets of whichever file was scanned last, not their own."""
    app = tmp_path / "app"
    (app / "supabase" / "migrations").mkdir(parents=True)
    key = "sk_" + "live_" + "1234567890abcdef"
    (app / "supabase" / "migrations" / "1.sql").write_text(
        f"create view public.v as select '{key}' as k;\n", encoding="utf-8"
    )
    (app / "zz.js").write_text("export const a = 1;\n", encoding="utf-8")

    md, data, sarif = _run_recon(app, tmp_path)
    assert data["hotspots"]["supabase-view-no-security-invoker"]["hits"]
    _assert_absent((key,), md, data, sarif)


def test_one_line_private_key_body_is_redacted(tmp_path: Path):
    app = tmp_path / "app"
    app.mkdir()
    body = "MIIEsyntheticKeyBody0123456789"
    (app / "key.js").write_text(
        f'const pem = "-----BEGIN PRIVATE KEY-----\\n{body}\\n-----END PRIVATE KEY-----";\n', encoding="utf-8"
    )
    md, data, sarif = _run_recon(app, tmp_path)
    assert data["hotspots"]["secret-private-key"]["hits"]
    _assert_absent((body,), md, data, sarif)


@pytest.mark.parametrize("line, expected", [
    # Overlapping matches become one span, so no tail is left behind.
    ('password = "postgres://u:hunter22@db/app"', 'password = "postgr...[redacted]"'),
    # The value is redacted where it is a value, not inside the variable's name.
    ('jwt_secret = "secret"', 'jwt_secret = "se...[redacted]"'),
    # The signing key is the second argument, not the first quoted item.
    ('jwt.sign({ roles: [1, "admin"] }, "s3cr3t-k3y")', None),
    # Placeholders and references stay readable.
    ('apiKey: "your_api_key_here"', 'apiKey: "your_api_key_here"'),
    ('jwt.sign(payload, "your-jwt-secret-here")', 'jwt.sign(payload, "your-jwt-secret-here")'),
    ("jwt.sign(payload, process.env.JWT_SECRET)", "jwt.sign(payload, process.env.JWT_SECRET)"),
    ("const total = price * qty;", "const total = price * qty;"),
])
def test_redact_line(line, expected):
    shown = recon.redact_line(line)
    if expected is None:
        assert "s3cr3t-k3y" not in shown
    else:
        assert shown == expected


def test_redact_line_covers_known_values_from_the_rest_of_the_file():
    assert recon.redact_line('send("plainvalue99")', ["plainvalue99"]) == 'send("plainv...[redacted]")'
