import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from ci_lens.cli import main
from ci_lens.parser import parse_workflow
from ci_lens.reporter import render
from ci_lens.rules import Policy, audit
from ci_lens.scanner import scan

BROAD = """
on:
  push:
  pull_request:
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        os: [a, b, c, d]
        version: [1, 2, 3, 4]
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
      - run: npm ci
      - uses: actions/upload-artifact@v4
        with:
          path: dist
      - uses: actions/upload-artifact@v4
        with:
          retention-days: 30
"""

NARROW = """
on:
  push:
    branches: [main]
    paths: ['src/**']
  pull_request:
concurrency:
  group: ci-test
  cancel-in-progress: true
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          cache: npm
      - run: npm ci
      - uses: actions/upload-artifact@v4
        with:
          retention-days: 1
"""


def ids(text, policy=Policy()):
    return [finding.rule for finding in audit(parse_workflow(text), "ci.yml", policy)]


class ParserTests(unittest.TestCase):
    def test_on_is_not_boolean(self):
        data = parse_workflow(NARROW)
        self.assertIn("on", data)
        self.assertIs(data["concurrency"]["cancel-in-progress"], True)

    def test_reject_duplicate(self):
        with self.assertRaises(ValueError):
            parse_workflow("on: push\non: pull_request\njobs: {a: {}}")

    def test_reject_alias(self):
        with self.assertRaises(ValueError):
            parse_workflow("on: push\njobs: {a: &a {}, b: *a}")

    def test_unsafe_tag(self):
        with self.assertRaises(ValueError):
            parse_workflow("!!python/object/apply:os.system ['echo unsafe']")

    def test_malformed_redacted(self):
        with self.assertRaises(ValueError) as err:
            parse_workflow("secret: [sensitive-example")
        self.assertNotIn("sensitive-example", str(err.exception))

    def test_missing_jobs(self):
        with self.assertRaises(ValueError):
            parse_workflow("on: push")

    def test_depth_limit(self):
        with self.assertRaises(ValueError):
            parse_workflow("on: push\njobs: {a: {x: " + "[" * 60 + "0" + "]" * 60 + "}}")

    def test_size_limit(self):
        with self.assertRaises(ValueError):
            parse_workflow("#" * (512 * 1024 + 1))


class RuleTests(unittest.TestCase):
    def test_broad_rules(self):
        self.assertEqual(set(ids(BROAD)), {f"CI{i:03}" for i in range(1, 11)})

    def test_narrow_workflow(self):
        self.assertEqual(ids(NARROW), [])

    def test_sha_opt_in(self):
        self.assertNotIn("CI011", ids(BROAD))
        self.assertIn("CI011", ids(BROAD, Policy(require_sha=True)))

    def test_sha_pinned_and_local(self):
        workflow = "on: workflow_call\njobs:\n  a:\n    uses: org/repo/.github/workflows/a.yml@" + "a" * 40
        self.assertNotIn("CI011", ids(workflow, Policy(require_sha=True)))
        self.assertNotIn("CI011", ids("on: workflow_call\njobs: {a: {uses: './.github/workflows/a.yml'}}", Policy(require_sha=True)))

    def test_dynamic_matrix_skipped(self):
        self.assertNotIn("CI006", ids("on: push\njobs: {a: {strategy: {matrix: {os: [a,b], include: [{os: c}]}}}}", Policy(matrix_limit=1)))

    def test_custom_threshold(self):
        self.assertNotIn("CI004", ids(BROAD, Policy(retention_days=30)))
        self.assertNotIn("CI006", ids(BROAD, Policy(matrix_limit=16)))

    def test_reusable_job_skipped(self):
        self.assertNotIn("CI005", ids("on: push\njobs: {a: {uses: 'org/repo/.github/workflows/a.yml@main'}}"))

    def test_artifact_expression_unknown(self):
        text = "on: workflow_dispatch\njobs: {a: {steps: [{uses: 'actions/upload-artifact@v4', with: {retention-days: '${{ inputs.days }}'}}]}}"
        self.assertNotIn("CI004", ids(text))

    def test_pr_types_not_assumed(self):
        text = "on: {push: null, pull_request: {types: [closed]}}\njobs: {a: {}}"
        self.assertNotIn("CI001", ids(text))

    def test_new_setup_node_not_assumed_uncached(self):
        self.assertNotIn("CI010", ids(BROAD.replace("setup-node@v4", "setup-node@v6")))


class ScanTests(unittest.TestCase):
    def test_scan_filters_and_report(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / ".github" / "workflows"
            directory.mkdir(parents=True)
            (directory / "ci.yml").write_text(BROAD, encoding="utf-8")
            (directory / "bad.yml").write_text("not a workflow", encoding="utf-8")
            report = scan(Path(root), Policy(), {"CI008"})
            self.assertEqual(report.workflows, 1)
            self.assertEqual(report.jobs, 1)
            self.assertEqual(len(report.errors), 1)
            self.assertNotIn("CI008", [f.rule for f in report.findings])
            payload = json.loads(render(report, "json", "high"))
            self.assertEqual(payload["shown_findings"], 0)

    def test_exit_threshold_independent_of_filter(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "ci.yml"
            file.write_text(BROAD, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["scan", str(file), "--fail-on", "high"]), 1)
                self.assertEqual(main(["scan", str(file), "--ignore", "CI008", "--fail-on", "high"]), 0)
                self.assertEqual(main(["scan", str(file), "--severity", "high", "--fail-on", "medium", "--ignore", "CI008"]), 1)

    def test_no_workflows(self):
        with tempfile.TemporaryDirectory() as root:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["scan", root]), 2)

    def test_no_modify(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "ci.yml"
            file.write_text(BROAD, encoding="utf-8")
            scan(file, Policy())
            self.assertEqual(file.read_text(encoding="utf-8"), BROAD)


if __name__ == "__main__":
    unittest.main()
