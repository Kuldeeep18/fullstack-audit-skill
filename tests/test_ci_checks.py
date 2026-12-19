"""Tests for scripts/ci_checks.py (frontmatter and .skill sync)."""

import importlib.util
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "ci_checks", ROOT / "scripts" / "ci_checks.py"
)
ci_checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci_checks)


def make_skill(tmp_path, name="fullstack-audit", description="Audits web apps."):
    skill_dir = tmp_path / "fullstack-audit"
    (skill_dir / "references").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        f'---\nname: {name}\ndescription: "{description}"\n---\n\n# Skill\n',
        encoding="utf-8",
    )
    (skill_dir / "references" / "notes.md").write_text("notes\n", encoding="utf-8")
    evals = skill_dir / "evals" / "case" / "files" / "app"
    evals.mkdir(parents=True)
    (evals / "server.js").write_text("console.log(1);\n", encoding="utf-8")
    return skill_dir


def pack(skill_dir, skill_file, mutate=None):
    files = ci_checks.source_files(skill_dir)
    if mutate:
        files = mutate(files)
    with zipfile.ZipFile(skill_file, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return skill_file


def test_frontmatter_ok(tmp_path):
    assert ci_checks.check_frontmatter(make_skill(tmp_path)) == []


def test_frontmatter_name_must_match_folder(tmp_path):
    problems = ci_checks.check_frontmatter(make_skill(tmp_path, name="other"))
    assert any("does not match folder" in p for p in problems)


def test_frontmatter_description_length(tmp_path):
    skill_dir = make_skill(tmp_path, description="x" * 1024)
    problems = ci_checks.check_frontmatter(skill_dir)
    assert any("under 1024" in p for p in problems)


def test_frontmatter_missing(tmp_path):
    skill_dir = tmp_path / "fullstack-audit"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text("# no frontmatter\n", encoding="utf-8")
    problems = ci_checks.check_frontmatter(skill_dir)
    assert any("no name" in p for p in problems)
    assert any("no description" in p for p in problems)


def test_skill_sync_ok_and_evals_excluded(tmp_path):
    skill_dir = make_skill(tmp_path)
    skill_file = pack(skill_dir, tmp_path / "fullstack-audit.skill")
    assert ci_checks.check_skill_sync(skill_dir, skill_file) == []
    with zipfile.ZipFile(skill_file) as archive:
        assert not any("evals" in name for name in archive.namelist())


def test_skill_sync_catches_unrepackaged_edit(tmp_path):
    skill_dir = make_skill(tmp_path)
    skill_file = pack(skill_dir, tmp_path / "fullstack-audit.skill")
    (skill_dir / "SKILL.md").write_text(
        '---\nname: fullstack-audit\ndescription: "Changed."\n---\n',
        encoding="utf-8",
    )
    problems = ci_checks.check_skill_sync(skill_dir, skill_file)
    assert any("SKILL.md differs" in p for p in problems)


def test_skill_sync_catches_missing_and_extra_files(tmp_path):
    skill_dir = make_skill(tmp_path)

    def mutate(files):
        files.pop("fullstack-audit/references/notes.md")
        files["fullstack-audit/stale.md"] = b"old\n"
        return files

    skill_file = pack(skill_dir, tmp_path / "fullstack-audit.skill", mutate)
    problems = ci_checks.check_skill_sync(skill_dir, skill_file)
    assert any("notes.md is in" in p for p in problems)
    assert any("stale.md is in the .skill" in p for p in problems)


def test_eval_apps_found(tmp_path):
    skill_dir = make_skill(tmp_path)
    assert [p.name for p in ci_checks.eval_apps(skill_dir)] == ["app"]


def test_skill_sync_ignores_os_junk(tmp_path):
    skill_dir = make_skill(tmp_path)
    skill_file = pack(skill_dir, tmp_path / "fullstack-audit.skill")
    (skill_dir / ".DS_Store").write_bytes(b"\x00")
    (skill_dir / "Thumbs.db").write_bytes(b"\x00")
    (skill_dir / "references" / "notes.pyc").write_bytes(b"\x00")
    assert ci_checks.check_skill_sync(skill_dir, skill_file) == []


def test_skill_sync_catches_duplicate_entries(tmp_path):
    skill_dir = make_skill(tmp_path)
    skill_file = tmp_path / "fullstack-audit.skill"
    files = ci_checks.source_files(skill_dir)
    with zipfile.ZipFile(skill_file, "w") as archive:
        # Stale copy first, fresh copy second: a plain dict read would
        # only see the fresh one and pass.
        archive.writestr("fullstack-audit/SKILL.md", b"stale\n")
        for name, data in files.items():
            archive.writestr(name, data)
    problems = ci_checks.check_skill_sync(skill_dir, skill_file)
    assert any("more than once" in p for p in problems)


def test_smoke_recon_reports_timeout_instead_of_crashing(tmp_path, monkeypatch):
    skill_dir = make_skill(tmp_path)

    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=kwargs.get("timeout"))

    monkeypatch.setattr(ci_checks.subprocess, "run", hang)
    problems = ci_checks.smoke_recon(skill_dir)
    assert any("timed out" in p for p in problems)
