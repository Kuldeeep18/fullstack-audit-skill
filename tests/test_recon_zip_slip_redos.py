import importlib.util
from pathlib import Path


def load_recon():
    path = Path(__file__).resolve().parents[1] / "fullstack-audit" / "scripts" / "recon.py"
    spec = importlib.util.spec_from_file_location("recon", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def matching_rule_ids(recon, line):
    return {rule[0] for rule in recon.RULES if rule[3].search(line)}


def test_zip_slip_flags_python_extractall():
    recon = load_recon()
    assert "zip-slip" in matching_rule_ids(recon, "archive.extractall(destination)")


def test_zip_slip_flags_js_archive_extraction():
    recon = load_recon()
    assert "zip-slip" in matching_rule_ids(recon, "const AdmZip = require('adm-zip')")
    assert "zip-slip" in matching_rule_ids(recon, "fs.createReadStream(file).pipe(unzipper.Extract({ path }))")
    assert "zip-slip" in matching_rule_ids(recon, "await tar.x({ file, cwd })")


def test_redos_flags_dynamic_regex_from_request_input():
    recon = load_recon()
    assert "redos-dynamic-regex" in matching_rule_ids(recon, "const pattern = new RegExp(req.query.q)")
    assert "redos-dynamic-regex" in matching_rule_ids(recon, "pattern = re.compile(request.args.get('q'))")


def test_redos_ignores_static_regex_literals():
    recon = load_recon()
    assert "redos-dynamic-regex" not in matching_rule_ids(recon, 'const pattern = new RegExp("^[a-z]+$")')
    assert "redos-dynamic-regex" not in matching_rule_ids(recon, r'pattern = re.compile(r"^\d+$")')


def test_ordinary_line_flags_neither_rule():
    recon = load_recon()
    ids = matching_rule_ids(recon, "total = price * quantity")
    assert "zip-slip" not in ids
    assert "redos-dynamic-regex" not in ids