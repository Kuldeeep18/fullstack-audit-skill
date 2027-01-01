import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("recon", ROOT / "fullstack-audit" / "scripts" / "recon.py")
recon = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(recon)


def _write(root, name, text=""):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_mts_and_cts_modules_are_scanned(tmp_path):
    mts = _write(tmp_path, "src/server.mts", "eval(userInput)\n")
    cts = _write(tmp_path, "src/worker.cts", "eval(userInput)\n")
    assert recon.want_file(mts)
    assert recon.want_file(cts)
    texts = {mts: mts.read_text(), cts: cts.read_text()}
    hotspots = recon.scan_hotspots(tmp_path, [mts, cts], texts, 5)
    flagged = {hit["loc"].rsplit(":", 1)[0] for hits in hotspots["hits"].values() for hit in hits}
    assert "src/server.mts" in flagged
    assert "src/worker.cts" in flagged


def test_dockerfile_variants_and_compose_names_detect_docker(tmp_path):
    files = [
        _write(tmp_path, "Dockerfile.prod", "FROM python:3.12\n"),
        _write(tmp_path, "compose.yml", "services: {}\n"),
        _write(tmp_path, "compose.yaml", "services: {}\n"),
    ]
    for path in files:
        assert recon.want_file(path)
    stack = recon.detect_stack(tmp_path, files, {})
    assert "Docker" in stack["technologies"]
    assert "compose.yml" in recon.SPECIAL_NAMES
    assert "compose.yaml" in recon.SPECIAL_NAMES
