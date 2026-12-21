"""SARIF 2.1.0 export tests for fullstack-audit/scripts/recon.py.

Runs under both pytest and plain unittest:
    python -m unittest discover -s tests
    python -m pytest tests/
"""
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECON = ROOT / "fullstack-audit" / "scripts" / "recon.py"

spec = importlib.util.spec_from_file_location("recon", RECON)
recon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recon)


def sample_hotspots():
    return {
        "hits": {
            "xss-react-dangerous": [
                {"loc": "src/App.tsx:12", "line": "<div dangerouslySetInnerHTML={{__html: x}} />", "test": False},
            ],
            "secret-assignment": [
                {"loc": "server/config.js:3", "line": "api_key = 'abc123...[redacted]'", "test": False},
            ],
            "fe-img-no-alt": [
                {"loc": "public/index.html:8", "line": "<img src=\"hero.png\">", "test": False},
            ],
        },
        "counts": {"xss-react-dangerous": 1, "secret-assignment": 1, "fe-img-no-alt": 1},
        "meta": {
            "xss-react-dangerous": ("XSS", "Raw HTML into React."),
            "secret-assignment": ("Hard-coded secret", "Hard-coded credential assignment"),
            "fe-img-no-alt": ("Frontend: a11y", "Image without alt attribute."),
        },
    }


class BuildSarifTests(unittest.TestCase):
    def test_top_level_sarif_shape(self):
        sarif = recon.build_sarif(sample_hotspots(), [], [])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        self.assertEqual(len(sarif["runs"]), 1)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "fullstack-audit-recon")
        rule_ids = {r["id"] for r in driver["rules"]}
        self.assertEqual(rule_ids, {"xss-react-dangerous", "secret-assignment", "fe-img-no-alt"})
        for rule in driver["rules"]:
            self.assertTrue(rule["shortDescription"]["text"])
            self.assertTrue(rule["fullDescription"]["text"])
            self.assertIn(rule["defaultConfiguration"]["level"], ("error", "warning", "note"))
            self.assertIn("security-severity", rule["properties"])

    def test_results_have_relative_posix_uri_and_1_based_line(self):
        sarif = recon.build_sarif(sample_hotspots(), [], [])
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 3)
        by_rule = {r["ruleId"]: r for r in results}
        loc = by_rule["xss-react-dangerous"]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "src/App.tsx")
        self.assertEqual(loc["region"]["startLine"], 12)
        self.assertIn("dangerouslySetInnerHTML", loc["region"]["snippet"]["text"])
        for result in results:
            uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertNotIn("\\", uri)
            self.assertFalse(uri.startswith("/"))
            self.assertGreaterEqual(
                result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        # spaces and # in a path must be percent-encoded, not literal
        spaced = sample_hotspots()
        spaced["hits"]["xss-react-dangerous"][0]["loc"] = "src/my comp #1.tsx:5"
        sarif = recon.build_sarif(spaced, [], [])
        uri = next(r for r in sarif["runs"][0]["results"]
                   if r["ruleId"] == "xss-react-dangerous")
        uri = uri["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "src/my%20comp%20%231.tsx")

    def test_level_mapping_by_category(self):
        sarif = recon.build_sarif(sample_hotspots(), [], [])
        levels = {r["ruleId"]: r["level"] for r in sarif["runs"][0]["results"]}
        self.assertEqual(levels["secret-assignment"], "error")
        self.assertEqual(levels["xss-react-dangerous"], "warning")
        self.assertEqual(levels["fe-img-no-alt"], "note")
        # Leads must not read as confirmed findings in Code Scanning.
        for result in sarif["runs"][0]["results"]:
            self.assertIn("not a confirmed finding", result["message"]["text"])

    def test_fingerprints_are_stable_and_line_independent(self):
        first = recon.build_sarif(sample_hotspots(), [], [])
        moved = sample_hotspots()
        moved["hits"]["xss-react-dangerous"][0]["loc"] = "src/App.tsx:99"
        second = recon.build_sarif(moved, [], [])
        def fp(s):
            return {r["ruleId"]: r["partialFingerprints"]["fullstackAuditLead/v1"]
                    for r in s["runs"][0]["results"]}
        self.assertEqual(fp(first), fp(second))

    def test_empty_scan_still_valid_sarif(self):
        sarif = recon.build_sarif({"hits": {}, "counts": {}, "meta": {}}, [], [])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["rules"], [])
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_rls_gaps_and_tracked_env_become_results(self):
        sarif = recon.build_sarif(
            {"hits": {}, "counts": {}, "meta": {}},
            ["invoices (created at supabase/migrations/001.sql:4)"],
            [".env"],
        )
        results = sarif["runs"][0]["results"]
        self.assertEqual({r["ruleId"] for r in results}, {"rls-not-enabled", "env-file-tracked"})
        rls = next(r for r in results if r["ruleId"] == "rls-not-enabled")
        loc = rls["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "supabase/migrations/001.sql")
        self.assertEqual(loc["region"]["startLine"], 4)
        self.assertEqual(rls["level"], "error")


class CliSarifTests(unittest.TestCase):
    def test_cli_writes_sarif_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "app"
            (app / "src").mkdir(parents=True)
            (app / "src" / "App.tsx").write_text(
                "export const A = () => <div dangerouslySetInnerHTML={{ __html: x }} />;\n",
                encoding="utf-8",
            )
            out = Path(tmp) / "nested" / "recon.sarif"
            proc = subprocess.run(
                [sys.executable, str(RECON), str(app), "--out", str(Path(tmp) / "recon.md"),
                 "--sarif", str(out)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            sarif = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            results = sarif["runs"][0]["results"]
            self.assertTrue(any(r["ruleId"] == "xss-react-dangerous" for r in results))
            hit = next(r for r in results if r["ruleId"] == "xss-react-dangerous")
            loc = hit["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uri"], "src/App.tsx")
            self.assertEqual(loc["region"]["startLine"], 1)


if __name__ == "__main__":
    unittest.main()
