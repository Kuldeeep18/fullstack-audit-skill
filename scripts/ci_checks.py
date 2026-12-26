#!/usr/bin/env python3
"""Repo checks that CI runs on every push and pull request.

Three things, all offline and stdlib-only so they run the same on a
laptop as in GitHub Actions:

1. ``fullstack-audit/SKILL.md`` frontmatter: ``name`` and
   ``description`` exist, ``name`` matches the folder name, and the
   description is under 1024 characters.
2. ``fullstack-audit.skill`` matches the ``fullstack-audit/`` folder
   (same files, same bytes, ``evals/`` excluded), so the packaged
   skill never drifts from the source. Editing ``SKILL.md`` without
   repackaging fails here.
3. Smoke test: ``recon.py`` runs clean on every eval app under
   ``fullstack-audit/evals/*/files/*`` and reports more than 0 files.

Run from the repo root: ``python scripts/ci_checks.py``
"""

import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = ROOT / "fullstack-audit"
SKILL_FILE = ROOT / "fullstack-audit.skill"
MAX_DESCRIPTION = 1024
TEXT_SUFFIXES = {
    ".cfg", ".conf", ".css", ".cs", ".go", ".html", ".ini", ".java", ".js",
    ".json", ".jsx", ".kt", ".md", ".mjs", ".php", ".py", ".rb", ".rs",
    ".rules", ".sh", ".sql", ".svelte", ".toml", ".ts", ".tsx", ".txt",
    ".vue", ".xml", ".yaml", ".yml",
}


def normalized_text_bytes(path):
    """Return platform-independent bytes for packaged text files."""
    data = path.read_bytes()
    if path.suffix.lower() in TEXT_SUFFIXES:
        return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return data


def parse_frontmatter(text):
    """Return the simple ``key: value`` frontmatter of a markdown file.

    Only flat string values are needed here, so this avoids a YAML
    dependency. Quoted values are unquoted; a missing or unterminated
    block returns an empty dict.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    fields = {}
    for line in lines[1:]:
        if line.strip() == "---":
            return fields
        key, sep, value = line.partition(":")
        if not sep or line[:1].isspace():
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        fields[key.strip()] = value
    return {}


def check_frontmatter(skill_dir=SKILL_DIR):
    """Validate SKILL.md frontmatter; return a list of problems."""
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        return [f"{skill_md} is missing"]
    fields = parse_frontmatter(skill_md.read_text(encoding="utf-8"))
    problems = []
    name = fields.get("name", "")
    description = fields.get("description", "")
    if not name:
        problems.append("SKILL.md frontmatter has no name")
    elif name != skill_dir.name:
        problems.append(
            f"SKILL.md name {name!r} does not match folder {skill_dir.name!r}"
        )
    if not description:
        problems.append("SKILL.md frontmatter has no description")
    elif len(description) >= MAX_DESCRIPTION:
        problems.append(
            f"SKILL.md description is {len(description)} characters, "
            f"must be under {MAX_DESCRIPTION}"
        )
    return problems


def source_files(skill_dir=SKILL_DIR):
    """Map of packaged path -> bytes for everything that ships.

    ``evals/`` is excluded, matching how the .skill package is built.
    OS junk and bytecode are excluded too, same as package_skill.py,
    so a stray .DS_Store locally doesn't fail the sync check.
    """
    files = {}
    for path in sorted(skill_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(skill_dir)
        if rel.parts[0] == "evals" or "__pycache__" in rel.parts:
            continue
        if rel.name in {".DS_Store", "Thumbs.db", "desktop.ini"}:
            continue
        if rel.name.startswith("._") or rel.suffix in {".pyc", ".pyo"}:
            continue
        files[f"{skill_dir.name}/{rel.as_posix()}"] = normalized_text_bytes(path)
    return files


def check_skill_sync(skill_dir=SKILL_DIR, skill_file=SKILL_FILE):
    """Verify the .skill zip matches the source folder byte for byte."""
    if not skill_file.is_file():
        return [f"{skill_file} is missing"]
    expected = source_files(skill_dir)
    try:
        with zipfile.ZipFile(skill_file) as archive:
            names = [n for n in archive.namelist() if not n.endswith("/")]
            packed = {}
            for name in names:
                data = archive.read(name)
                if Path(name).suffix.lower() in TEXT_SUFFIXES:
                    data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                packed[name] = data
    except zipfile.BadZipFile:
        return [f"{skill_file} is not a valid zip archive"]
    problems = []
    # A duplicated entry would hide the stale copy behind the fresh one
    # in the dict above, so flag it instead of silently passing.
    for name in sorted({n for n in names if names.count(n) > 1}):
        problems.append(f"{name} appears more than once in the .skill")
    for name in sorted(set(expected) - set(packed)):
        problems.append(f"{name} is in {skill_dir.name}/ but not in the .skill")
    for name in sorted(set(packed) - set(expected)):
        problems.append(f"{name} is in the .skill but not in {skill_dir.name}/")
    for name in sorted(set(expected) & set(packed)):
        if expected[name] != packed[name]:
            problems.append(
                f"{name} differs between {skill_dir.name}/ and the .skill "
                "(repackage it)"
            )
    return problems


def eval_apps(skill_dir=SKILL_DIR):
    """Every sample app the smoke test should run recon.py on."""
    apps = []
    for files_dir in sorted((skill_dir / "evals").glob("*/files")):
        apps.extend(p for p in sorted(files_dir.iterdir()) if p.is_dir())
    return apps


def smoke_recon(skill_dir=SKILL_DIR):
    """Run recon.py on each eval app; it must succeed and see files."""
    recon = skill_dir / "scripts" / "recon.py"
    problems = []
    apps = eval_apps(skill_dir)
    if not apps:
        return ["no eval apps found under fullstack-audit/evals/*/files/*"]
    for app in apps:
        with tempfile.TemporaryDirectory() as tmp:
            json_out = Path(tmp) / "recon.json"
            try:
                proc = subprocess.run(
                    [sys.executable, str(recon), str(app), "--json", str(json_out)],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                problems.append(f"recon.py timed out on {app.name}")
                continue
            if proc.returncode != 0:
                problems.append(
                    f"recon.py failed on {app.name}: {proc.stderr.strip()[:300]}"
                )
                continue
            try:
                data = json.loads(json_out.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                problems.append(f"recon.py wrote no valid JSON for {app.name}: {exc}")
                continue
            total = data.get("inventory", {}).get("total", 0)
            if not total:
                problems.append(f"recon.py reported 0 files for {app.name}")
    return problems


def main():
    checks = [
        ("SKILL.md frontmatter", check_frontmatter),
        (".skill package sync", check_skill_sync),
        ("recon.py smoke test", smoke_recon),
    ]
    failed = False
    for label, check in checks:
        problems = check()
        if problems:
            failed = True
            print(f"FAIL {label}")
            for problem in problems:
                print(f"  - {problem}")
        else:
            print(f"ok   {label}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
