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
        self.assertTrue(driver["version"])
        self.assertEqual(driver["semanticVersion"], driver["version"])
        rule_ids = {r["id"] for r in driver["rules"]}
        self.assertEqual(rule_ids, {"xss-react-dangerous", "secret-assignment", "fe-img-no-alt"})
        for rule in driver["rules"]:
            self.assertTrue(rule["shortDescription"]["text"])
            self.assertTrue(rule["fullDescription"]["text"])
            self.assertIn("source -> control -> sink", rule["help"]["text"])
            self.assertIn("source -> control -> sink", rule["help"]["markdown"])
            self.assertIn(rule["defaultConfiguration"]["level"], ("error", "warning", "note"))
            self.assertIn("security-severity", rule["properties"])

    def test_duplicate_lines_get_distinct_stable_fingerprints(self):
        hs = {
            "hits": {
                "fe-img-no-alt": [
                    {"loc": "public/index.html:8", "line": '<img src="icon.png">', "test": False},
                    {"loc": "public/index.html:14", "line": '<img src="icon.png">', "test": False},
                ],
            },
            "counts": {"fe-img-no-alt": 2},
            "meta": {"fe-img-no-alt": ("Frontend: a11y", "Image without alt attribute.")},
        }
        first = recon.build_sarif(hs, [], [])
        fps_first = [r["partialFingerprints"]["fullstackAuditLead/v1"]
                     for r in first["runs"][0]["results"]]
        self.assertEqual(len(fps_first), 2)
        self.assertNotEqual(fps_first[0], fps_first[1])

        shifted = {
            "hits": {
                "fe-img-no-alt": [
                    {"loc": "public/index.html:28", "line": '<img src="icon.png">', "test": False},
                    {"loc": "public/index.html:34", "line": '<img src="icon.png">', "test": False},
                ],
            },
            "counts": {"fe-img-no-alt": 2},
            "meta": hs["meta"],
        }
        second = recon.build_sarif(shifted, [], [])
        fps_second = [r["partialFingerprints"]["fullstackAuditLead/v1"]
                      for r in second["runs"][0]["results"]]
        self.assertEqual(fps_first, fps_second)

    def test_test_fixture_hits_downgraded_and_optionally_excluded(self):
        hs = {
            "hits": {
                "secret-assignment": [
                    {"loc": "src/config.js:4", "line": "api_key = 'prod...[redacted]'", "test": False},
                    {"loc": "tests/fixtures/secrets.js:2", "line": "api_key = 'mock...[redacted]'", "test": True},
                ],
            },
            "counts": {"secret-assignment": 2},
            "meta": {"secret-assignment": ("Hard-coded secret", "Hard-coded credential assignment")},
        }
        sarif = recon.build_sarif(hs, [], [])
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        prod_res, test_res = results
        self.assertEqual(prod_res["level"], "error")
        self.assertNotIn("properties", prod_res)
        self.assertEqual(test_res["level"], "note")
        self.assertEqual(test_res["properties"]["isTestFixture"], True)
        self.assertEqual(test_res["properties"]["security-severity"], "2.0")

        excluded = recon.build_sarif(hs, [], [], exclude_tests=True)
        excl_results = excluded["runs"][0]["results"]
        self.assertEqual(len(excl_results), 1)
        self.assertEqual(
            excl_results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/config.js",
        )

    def test_truncation_emits_tool_execution_notifications(self):
        hs = {
            "hits": {
                "xss-react-dangerous": [
                    {"loc": "src/App.tsx:12", "line": "<div dangerouslySetInnerHTML={{__html: x}} />", "test": False},
                ],
            },
            "counts": {"xss-react-dangerous": 5},
            "meta": {"xss-react-dangerous": ("XSS", "Raw HTML into React.")},
        }
        sarif = recon.build_sarif(hs, [], [])
        invocations = sarif["runs"][0]["invocations"]
        self.assertEqual(len(invocations), 1)
        self.assertTrue(invocations[0]["executionSuccessful"])
        notes = invocations[0]["toolExecutionNotifications"]
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0]["descriptor"]["id"], "xss-react-dangerous")
        self.assertEqual(notes[0]["level"], "warning")
        self.assertEqual(notes[0]["properties"]["totalHits"], 5)
        self.assertEqual(notes[0]["properties"]["includedHits"], 1)
        self.assertEqual(notes[0]["properties"]["omittedHits"], 4)

        untruncated = recon.build_sarif(sample_hotspots(), [], [])
        self.assertNotIn("toolExecutionNotifications", untruncated["runs"][0]["invocations"][0])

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

    def test_cli_sarif_exclude_tests_and_truncation_notification(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "app"
            (app / "src").mkdir(parents=True)
            (app / "tests" / "fixtures").mkdir(parents=True)
            (app / "src" / "App.tsx").write_text(
                "export const A = () => <div dangerouslySetInnerHTML={{ __html: a }} />;\n"
                "export const B = () => <div dangerouslySetInnerHTML={{ __html: b }} />;\n",
                encoding="utf-8",
            )
            (app / "tests" / "fixtures" / "mock.tsx").write_text(
                "export const T = () => <div dangerouslySetInnerHTML={{ __html: t }} />;\n",
                encoding="utf-8",
            )

            sarif_all = Path(tmp) / "all.sarif"
            proc = subprocess.run(
                [sys.executable, str(RECON), str(app), "--max-per-rule", "1",
                 "--sarif", str(sarif_all)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data_all = json.loads(sarif_all.read_text(encoding="utf-8"))
            notes = data_all["runs"][0]["invocations"][0]["toolExecutionNotifications"]
            self.assertTrue(any(n["descriptor"]["id"] == "xss-react-dangerous" for n in notes))

            sarif_no_tests = Path(tmp) / "no_tests.sarif"
            proc2 = subprocess.run(
                [sys.executable, str(RECON), str(app), "--sarif-exclude-tests",
                 "--sarif", str(sarif_no_tests)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            data_no_tests = json.loads(sarif_no_tests.read_text(encoding="utf-8"))
            uris = [
                r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                for r in data_no_tests["runs"][0]["results"]
            ]
            self.assertTrue(any(u == "src/App.tsx" for u in uris))
            self.assertFalse(any("tests/" in u for u in uris))

    def test_rls_not_enabled_fingerprint_stable_across_line_shifts(self):
        def run_for_sql(sql_text: str) -> tuple[str, int]:
            with tempfile.TemporaryDirectory() as tmp:
                app = Path(tmp) / "app"
                app.mkdir()
                (app / "schema.sql").write_text(sql_text, encoding="utf-8")
                sarif_path = Path(tmp) / "out.sarif"
                proc = subprocess.run(
                    [sys.executable, str(RECON), str(app), "--sarif", str(sarif_path)],
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
                rls_results = [
                    r for r in sarif["runs"][0]["results"]
                    if r["ruleId"] == "rls-not-enabled"
                ]
                self.assertEqual(len(rls_results), 1)
                res = rls_results[0]
                fp = res["partialFingerprints"]["fullstackAuditLead/v1"]
                line_no = res["locations"][0]["physicalLocation"]["region"]["startLine"]
                return fp, line_no

        fp1, line1 = run_for_sql("CREATE TABLE items (id int);\n")
        fp2, line2 = run_for_sql("-- header\n-- comment\nCREATE TABLE items (id int);\n")
        self.assertEqual(line1, 1)
        self.assertEqual(line2, 3)
        self.assertEqual(fp1, fp2)


if __name__ == "__main__":
    unittest.main()
