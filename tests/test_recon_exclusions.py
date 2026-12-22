"""Regression coverage for custom recon exclusions."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

RECON = Path(__file__).resolve().parents[1] / "fullstack-audit" / "scripts" / "recon.py"
spec = importlib.util.spec_from_file_location("recon", RECON)
recon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recon)


def make_fixture(root):
    for name in (
        "src/app.js",
        "generated/bundle.js",
        "packages/web/generated/output.js",
        "packages/web/migrations/old.js",
        "packages/web/migrations-old/keep.js",
        "src/debug.tmp.js",
        "src/storybook.js",
        "node_modules/dependency.js",
    ):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("element.innerHTML = input;\n", encoding="utf-8")


def run_recon(root, tmp_path, *args):
    output = tmp_path / "report.json"
    result = subprocess.run(
        [sys.executable, str(RECON), str(root), "--json", str(output), *args],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout, json.loads(output.read_text(encoding="utf-8"))


def hotspot_paths(report):
    return {
        hit["loc"].rsplit(":", 1)[0]
        for rule in report["hotspots"].values()
        for hit in rule["hits"]
    }


def test_cli_exclusions_are_repeatable_and_comma_separated(tmp_path):
    root = tmp_path / "app"
    make_fixture(root)
    _, data = run_recon(
        root, tmp_path, "--exclude", "generated,*.tmp.js",
        "--exclude", "packages/web/migrations",
    )
    assert data["inventory"]["total"] == 3
    assert hotspot_paths(data) == {
        "src/app.js", "src/storybook.js", "packages/web/migrations-old/keep.js",
    }


def test_auditignore_combines_with_cli_and_ignores_comments(tmp_path):
    root = tmp_path / "app"
    make_fixture(root)
    (root / ".auditignore").write_text(
        "# generated output\n\ngenerated/\npackages/web/migrations/\n  *.tmp.js  \n",
        encoding="utf-8",
    )
    md, data = run_recon(root, tmp_path, "--exclude", "src/storybook.js")
    assert data["inventory"]["total"] == 2
    assert hotspot_paths(data) == {"src/app.js", "packages/web/migrations-old/keep.js"}
    assert "Custom exclusions:" in md
    assert data["inventory"]["exclude_patterns"] == [
        "generated", "packages/web/migrations", "*.tmp.js", "src/storybook.js",
    ]


def test_default_walk_still_skips_builtin_directories(tmp_path):
    root = tmp_path / "app"
    make_fixture(root)
    paths = {p.relative_to(root).as_posix() for p in recon.walk(root)}
    assert len(paths) == 7
    assert "node_modules/dependency.js" not in paths
    assert "generated/bundle.js" in paths
