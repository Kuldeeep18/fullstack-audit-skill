import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

RECON = Path(__file__).resolve().parents[1] / "fullstack-audit" / "scripts" / "recon.py"
spec = importlib.util.spec_from_file_location("recon_skipped", RECON)
recon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recon)


class ReconSkippedFilesTests(unittest.TestCase):
    def test_reports_oversized_and_minified_files_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("print('ok')\n", encoding="utf-8")
            big_file = root / "dump.sql"
            big_file.write_bytes(b"--" + b"x" * (recon.MAX_BYTES + 100))
            minified = root / "bundle.js"
            minified.write_text("var a=1;" * 800, encoding="utf-8")

            out_md = root / "recon.md"
            out_json = root / "recon.json"
            old_argv = sys.argv
            try:
                sys.argv = ["recon.py", str(root), "--out", str(out_md), "--json", str(out_json)]
                rc = recon.main()
            finally:
                sys.argv = old_argv

            self.assertEqual(rc, 0)
            md_text = out_md.read_text(encoding="utf-8")
            self.assertIn("Files skipped:", md_text)
            self.assertIn("dump.sql", md_text)
            self.assertIn("bundle.js", md_text)

            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["inventory"]["skipped_files"]["too_large"], ["dump.sql"])
            self.assertEqual(data["inventory"]["skipped_files"]["minified"], ["bundle.js"])


if __name__ == "__main__":
    unittest.main()
