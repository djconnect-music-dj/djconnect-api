"""Regression cases for the deliberately non-authoritative diagnostic parser."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

path = Path(__file__).with_name("report-mounted-qualification.py")
spec = importlib.util.spec_from_file_location("report_mounted_qualification", path)
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


class ReportTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        for group, titles in report.CASES.items():
            self.write(group, [{"title": title, "status": "passed"} for title in titles])

    def write(self, group, assertions, success=True):
        (self.root / f"{group}.test-result.json").write_text(json.dumps({
            "success": success, "testResults": [{"assertionResults": assertions}],
        }), encoding="utf-8")

    def test_exact_five_groups_and_platforms(self):
        self.assertEqual(len(report.read_reports(self.root)), 11)

    def test_skipped_or_absent_cases_cannot_pass(self):
        self.write("ask", [{"title": next(iter(report.CASES["ask"])), "status": "pending"}])
        with self.assertRaises(ValueError):
            report.read_reports(self.root)

    def test_duplicate_or_unreviewed_passing_case_cannot_pass(self):
        case = {"title": next(iter(report.CASES["widget"])), "status": "passed"}
        for extra in (case, {"title": "not reviewed", "status": "passed"}):
            self.write("widget", [case, extra])
            with self.assertRaises(ValueError):
                report.read_reports(self.root)

    def test_runner_failure_cannot_pass_even_with_passing_titles(self):
        self.write("watch", [{"title": next(iter(report.CASES["watch"])), "status": "passed"}], success=False)
        with self.assertRaises(ValueError):
            report.read_reports(self.root)


if __name__ == "__main__":
    unittest.main()
