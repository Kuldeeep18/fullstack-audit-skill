"""Installer edge cases for install.sh and install.ps1."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
INSTALL_SH = ROOT / "install.sh"
INSTALL_PS1 = ROOT / "install.ps1"


def bash_executable():
    candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
        "/bin/bash",
        shutil.which("bash"),
    ]
    git = shutil.which("git")
    if git:
        git_root = Path(git).resolve().parent.parent
        candidates.extend(
            [
                str(git_root / "bin" / "bash.exe"),
                str(git_root / "usr" / "bin" / "bash.exe"),
            ]
        )
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate)
        if not path.exists():
            continue
        # WindowsApps/System32 bash.exe is the WSL launcher and is not usable here.
        if path.name.lower() == "bash.exe" and "git" not in str(path).lower() and sys.platform == "win32":
            continue
        return str(path)
    return None


def to_bash_path(path):
    text = str(path).replace("\\", "/")
    if len(text) >= 2 and text[1] == ":":
        return "/" + text[0].lower() + text[2:]
    return text


def run_install_sh(args, env=None, cwd=None, path_prefix=None):
    bash = bash_executable()
    if bash is None:
        pytest.skip("bash is required to run install.sh")
    merged = os.environ.copy()
    if env:
        merged.update(env)
    command = [bash, str(INSTALL_SH), *args]
    if path_prefix is not None:
        quoted_args = " ".join(subprocess.list2cmdline([str(INSTALL_SH), *args]).split())
        command = [
            bash,
            "-lc",
            f'export PATH="{to_bash_path(path_prefix)}:$PATH"; {quoted_args}',
        ]
    return subprocess.run(
        command,
        cwd=cwd or ROOT,
        env=merged,
        capture_output=True,
        text=True,
    )


def run_install_ps1(args, env=None):
    powershell = shutil.which("powershell") or shutil.which("pwsh")
    if powershell is None:
        pytest.skip("PowerShell is required to run install.ps1")
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(
        [powershell, "-NoProfile", "-File", str(INSTALL_PS1), *args],
        cwd=ROOT,
        env=merged,
        capture_output=True,
        text=True,
    )


def seed_junk(skill_dir: Path):
    cache = skill_dir / "scripts" / "__pycache__"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "recon.cpython-312.pyc").write_bytes(b"\x00\x01")
    (skill_dir / "scripts" / "recon.pyc").write_bytes(b"\x00")
    (skill_dir / ".DS_Store").write_bytes(b"\x00")
    (skill_dir / "Thumbs.db").write_bytes(b"\x00")
    (skill_dir / "desktop.ini").write_text("[.ShellClassInfo]\n", encoding="utf-8")
    (skill_dir / "._SKILL.md").write_bytes(b"\x00")


def assert_clean_install(dest: Path):
    assert (dest / "SKILL.md").is_file()
    assert not (dest / "evals").exists()
    assert not (dest / "scripts" / "__pycache__").exists()
    assert not (dest / "scripts" / "recon.pyc").exists()
    assert not (dest / ".DS_Store").exists()
    assert not (dest / "Thumbs.db").exists()
    assert not (dest / "desktop.ini").exists()
    assert not (dest / "._SKILL.md").exists()


def test_install_sh_syntax():
    bash = bash_executable()
    if bash is None:
        pytest.skip("bash is required to run bash -n install.sh")
    result = subprocess.run(
        [bash, "-n", str(INSTALL_SH)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_install_sh_rejects_empty_project(tmp_path):
    empty = run_install_sh(["--project", ""], env={"HOME": str(tmp_path)})
    assert empty.returncode == 2
    assert "--project needs a path" in empty.stderr

    equals = run_install_sh(["--project="], env={"HOME": str(tmp_path)})
    assert equals.returncode == 2
    assert "--project needs a path" in equals.stderr


@pytest.mark.parametrize("bad_project", ["   ", "\t  "])
def test_install_sh_rejects_whitespace_project(tmp_path, bad_project):
    flag = run_install_sh(["--project", bad_project], env={"HOME": str(tmp_path)})
    assert flag.returncode == 2
    assert "--project needs a path" in flag.stderr
    assert not (tmp_path / ".claude").exists()

    equals = run_install_sh([f"--project={bad_project}"], env={"HOME": str(tmp_path)})
    assert equals.returncode == 2
    assert "--project needs a path" in equals.stderr
    assert not (tmp_path / ".claude").exists()


def test_install_sh_rejects_whitespace_claude_config_dir(tmp_path):
    result = run_install_sh(
        [],
        env={"HOME": str(tmp_path), "CLAUDE_CONFIG_DIR": "   "},
    )
    assert result.returncode == 2
    assert "CLAUDE_CONFIG_DIR" in result.stderr
    assert not (tmp_path / ".claude").exists()


def test_install_sh_rejects_non_directory_project(tmp_path):
    file_target = tmp_path / "not_a_dir.txt"
    file_target.write_text("hello\n", encoding="utf-8")
    result = run_install_sh(["--project", str(file_target)], env={"HOME": str(tmp_path)})
    assert result.returncode == 2
    assert "not a directory" in result.stderr


def test_install_sh_handles_broken_symlink_dest(tmp_path):
    project = tmp_path / "project"
    skills_dir = project / ".claude" / "skills"
    skills_dir.mkdir(parents=True)
    dest = skills_dir / "fullstack-audit"
    try:
        dest.symlink_to(tmp_path / "missing_target")
    except OSError:
        pytest.skip("creating symlinks is not permitted in this environment")

    without_force = run_install_sh(["--project", str(project)], env={"HOME": str(tmp_path)})
    assert without_force.returncode == 1
    assert "already exists" in without_force.stderr

    with_force = run_install_sh(
        ["--project", str(project), "--force"],
        env={"HOME": str(tmp_path)},
    )
    assert with_force.returncode == 0, with_force.stderr
    assert not dest.is_symlink()
    assert_clean_install(dest)


def test_install_sh_skips_evals_and_junk(tmp_path):
    skill_dir = ROOT / "fullstack-audit"
    created = []
    junk_paths = [
        skill_dir / "scripts" / "__pycache__",
        skill_dir / "scripts" / "recon.pyc",
        skill_dir / ".DS_Store",
        skill_dir / "Thumbs.db",
        skill_dir / "desktop.ini",
        skill_dir / "._SKILL.md",
    ]
    try:
        seed_junk(skill_dir)
        created = [path for path in junk_paths if path.exists()]
        project = tmp_path / "project"
        result = run_install_sh(["--project", str(project), "--force"])
        assert result.returncode == 0, result.stderr
        assert_clean_install(project / ".claude" / "skills" / "fullstack-audit")
    finally:
        for path in created:
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            elif path.exists():
                path.unlink()


def test_install_sh_keeps_previous_install_when_replace_fails(tmp_path):
    bash = bash_executable()
    if bash is None:
        pytest.skip("bash is required to run install.sh")

    project = tmp_path / "project"
    dest = project / ".claude" / "skills" / "fullstack-audit"
    dest.mkdir(parents=True)
    marker = dest / "KEEP.txt"
    marker.write_text("previous install\n", encoding="utf-8")

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_mv = fake_bin / "mv"
    fake_mv.write_text(
        "#!/usr/bin/env bash\n"
        "src=\"$1\"\n"
        "dst=\"$2\"\n"
        "if [[ \"$src\" == *\".fullstack-audit-install.\"* && \"$dst\" == *\"/fullstack-audit\" ]]; then\n"
        "  echo 'mv blocked for test' >&2\n"
        "  exit 1\n"
        "fi\n"
        "PATH=\"${PATH#*:}\" exec mv \"$@\"\n",
        encoding="utf-8",
    )
    fake_mv.chmod(0o755)

    result = run_install_sh(
        ["--project", str(project), "--force"],
        path_prefix=fake_bin,
    )
    assert result.returncode != 0
    assert marker.read_text(encoding="utf-8") == "previous install\n"


@pytest.mark.skipif(sys.platform != "win32", reason="install.ps1 is the Windows installer")
def test_install_ps1_help_lists_examples():
    help_result = subprocess.run(
        [
            shutil.which("powershell") or "powershell",
            "-NoProfile",
            "-Command",
            f"Get-Help -Full '{INSTALL_PS1}' | Out-String",
        ],
        capture_output=True,
        text=True,
    )
    assert help_result.returncode == 0, help_result.stderr
    help_text = help_result.stdout
    assert "Install the fullstack-audit skill" in help_text
    assert "-Project" in help_text
    assert "-Force" in help_text


@pytest.mark.skipif(sys.platform != "win32", reason="install.ps1 is the Windows installer")
def test_install_ps1_skips_evals_and_junk(tmp_path):
    skill_dir = ROOT / "fullstack-audit"
    created = []
    junk_paths = [
        skill_dir / "scripts" / "__pycache__",
        skill_dir / "scripts" / "recon.pyc",
        skill_dir / ".DS_Store",
        skill_dir / "Thumbs.db",
        skill_dir / "desktop.ini",
        skill_dir / "._SKILL.md",
    ]
    try:
        seed_junk(skill_dir)
        created = [path for path in junk_paths if path.exists()]
        project = tmp_path / "project"
        result = run_install_ps1(["-Project", str(project), "-Force"])
        assert result.returncode == 0, result.stderr + result.stdout
        assert_clean_install(project / ".claude" / "skills" / "fullstack-audit")
    finally:
        for path in created:
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            elif path.exists():
                path.unlink()


@pytest.mark.skipif(sys.platform != "win32", reason="install.ps1 is the Windows installer")
def test_install_ps1_keeps_previous_install_when_replace_fails(tmp_path):
    project = tmp_path / "project"
    dest = project / ".claude" / "skills" / "fullstack-audit"
    dest.mkdir(parents=True)
    marker = dest / "KEEP.txt"
    marker.write_text("previous install\n", encoding="utf-8")

    # Hold a file open so Move-Item of the staged folder can fail after backup.
    locked = dest / "lock.txt"
    locked.write_text("lock\n", encoding="utf-8")
    handle = open(locked, "r+", encoding="utf-8")
    try:
        result = run_install_ps1(["-Project", str(project), "-Force"])
    finally:
        handle.close()

    if result.returncode == 0:
        pytest.skip("Windows allowed the replace while a file was open")
    assert marker.exists()
    assert marker.read_text(encoding="utf-8") == "previous install\n"


@pytest.mark.skipif(sys.platform != "win32", reason="install.ps1 is the Windows installer")
@pytest.mark.parametrize("bad_project", ["", "   "])
def test_install_ps1_rejects_empty_project(tmp_path, bad_project):
    result = run_install_ps1(
        ["-Project", bad_project],
        env={"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)},
    )
    assert result.returncode == 2
    assert "-Project needs a path" in result.stderr
    assert not (tmp_path / ".claude").exists()
