"""Regression and boundary tests for the local static audit."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import yaml

from ci_lens.cli import main
from ci_lens.models import Finding, Report
from ci_lens.parser import MAX_BYTES, MAX_NODES, parse_workflow
from ci_lens.reporter import clean, markdown, render
from ci_lens.rules import Policy, RULES, audit
from ci_lens.scanner import MAX_FILES, discover, scan


GOOD = """
on: workflow_dispatch
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo ok
"""


def findings(data, policy=Policy()):
    return list(audit(data, "ci.yml", policy))


def codes(data, policy=Policy()):
    return [item.rule for item in findings(data, policy)]


def workflow(steps=None, *, triggers="workflow_dispatch", job=None, **root):
    settings = {"runs-on": "ubuntu-latest", "timeout-minutes": 5}
    settings.update(job or {})
    if steps is not None:
        settings["steps"] = steps
    return {"on": triggers, "jobs": {"build": settings}, **root}


def action(ref, **params):
    return {"uses": ref, "with": params}


class ParserBoundaryTests(unittest.TestCase):
    def test_scalar_list_and_mapping_triggers(self):
        for trigger in ("push", "[push, pull_request]", "{push: null, pull_request: null}"):
            with self.subTest(trigger=trigger):
                result = parse_workflow(f"on: {trigger}\njobs: {{build: {{}}}}")
                self.assertIn("on", result)

    def test_yaml_12_boolean_like_words_preserved(self):
        result = parse_workflow("on: push\njobs: {build: {env: {x: yes, y: no, z: off, t: true, f: FALSE}}}")
        self.assertEqual(result["jobs"]["build"]["env"], {"x": "yes", "y": "no", "z": "off", "t": True, "f": False})

    def test_global_safe_loader_unchanged(self):
        self.assertIn(True, yaml.safe_load("on: push"))

    def test_date_like_scalar_preserved(self):
        result = parse_workflow("on: push\njobs: {build: {env: {RELEASE: 2026-12-10}}}")
        self.assertEqual(result["jobs"]["build"]["env"]["RELEASE"], "2026-12-10")

    def test_duplicate_nested_key_rejected(self):
        with self.assertRaises(ValueError):
            parse_workflow("on: push\njobs:\n  build:\n    runs-on: linux\n    runs-on: windows")

    def test_explicit_bad_integer_redacted(self):
        with self.assertRaises(ValueError) as err:
            parse_workflow("on: push\njobs: {build: {env: {TOKEN: !!int sensitive-int-example}}}")
        self.assertNotIn("sensitive-int-example", str(err.exception))
        self.assertIn("Invalid or unsupported", str(err.exception))

    def test_explicit_bad_boolean_redacted(self):
        with self.assertRaises(ValueError) as err:
            parse_workflow("on: push\njobs: {build: {env: {TOKEN: !!bool sensitive-bool-example}}}")
        self.assertNotIn("sensitive-bool-example", str(err.exception))

    def test_explicit_bad_float_redacted(self):
        with self.assertRaises(ValueError) as err:
            parse_workflow("on: push\njobs: {build: {env: {TOKEN: !!float sensitive-float-example}}}")
        self.assertNotIn("sensitive-float-example", str(err.exception))

    def test_empty_and_non_mapping_jobs(self):
        for text in ("on: push\njobs: {}", "on: push\njobs: []", "on: push\njobs: {1: {}}", "on: push\njobs: {build: invalid}"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_workflow(text)

    def test_missing_and_invalid_trigger(self):
        for text in ("jobs: {build: {}}", "on: true\njobs: {build: {}}"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_workflow(text)

    def test_multiple_documents_rejected(self):
        with self.assertRaises(ValueError):
            parse_workflow(GOOD + "\n---\n" + GOOD)

    def test_complex_mapping_key_rejected(self):
        with self.assertRaises(ValueError):
            parse_workflow("on: push\njobs: {build: {? [a, b]: x}}")

    def test_node_budget_rejected(self):
        with self.assertRaises(ValueError):
            parse_workflow("on: push\njobs: {build: {data: [" + ",".join("0" for _ in range(MAX_NODES)) + "]}}")

    def test_input_limit_measures_utf8_bytes(self):
        with self.assertRaises(ValueError):
            parse_workflow("#" + "é" * (MAX_BYTES // 2))


class RuleBoundaryTests(unittest.TestCase):
    def test_push_only_not_overlap(self):
        self.assertNotIn("CI001", codes(workflow(triggers="push")))

    def test_list_triggers_overlap(self):
        self.assertIn("CI001", codes(workflow(triggers=["push", "pull_request"])))

    def test_push_tag_filter_avoids_overlap(self):
        self.assertNotIn("CI001", codes(workflow(triggers={"push": {"tags": ["v*"]}, "pull_request": None})))

    def test_push_path_ignore_avoids_broad_warning(self):
        self.assertNotIn("CI007", codes(workflow(triggers={"push": {"paths-ignore": ["docs/**"]}})))

    def test_scheduled_workflow_not_overlap_or_concurrency(self):
        result = codes(workflow(triggers={"schedule": [{"cron": "0 0 * * *"}]}))
        self.assertTrue({"CI001", "CI002", "CI007"}.isdisjoint(result))

    def test_job_concurrency_suppresses_warning(self):
        result = codes(workflow(triggers="push", job={"concurrency": {"group": "build"}}))
        self.assertNotIn("CI002", result)

    def test_partial_job_concurrency_still_warns(self):
        data = workflow(triggers="push", job={"concurrency": "build"})
        data["jobs"]["other"] = {"runs-on": "ubuntu-latest"}
        self.assertIn("CI002", codes(data))

    def test_workflow_concurrency_suppresses_warning(self):
        self.assertNotIn("CI002", codes(workflow(triggers="push", concurrency="ci")))

    def test_reusable_call_only_no_concurrency_warning(self):
        data = {"on": "push", "jobs": {"call": {"uses": "./.github/workflows/build.yml"}}}
        self.assertNotIn("CI002", codes(data))

    def test_retention_at_policy_threshold(self):
        result = codes(workflow([action("actions/upload-artifact@v4", **{"retention-days": 7})]))
        self.assertNotIn("CI004", result)

    def test_string_retention_above_policy(self):
        result = codes(workflow([action("actions/upload-artifact@v4", **{"retention-days": "8"})]))
        self.assertIn("CI004", result)

    def test_zero_uses_default_retention(self):
        for value in (0, "0"):
            with self.subTest(value=value):
                self.assertIn("CI003", codes(workflow([action("actions/upload-artifact@v4", **{"retention-days": value})])))

    def test_invalid_bool_or_float_not_zero_retention(self):
        for value in (False, 0.0):
            with self.subTest(value=value):
                result = codes(workflow([action("actions/upload-artifact@v4", **{"retention-days": value})]))
                self.assertNotIn("CI003", result)
                self.assertNotIn("CI004", result)

    def test_checkout_string_zero(self):
        self.assertIn("CI009", codes(workflow([action("actions/checkout@v4", **{"fetch-depth": "0"})])))

    def test_checkout_invalid_bool_not_full_history(self):
        self.assertNotIn("CI009", codes(workflow([action("actions/checkout@v4", **{"fetch-depth": False})])))

    def test_checkout_default_shallow(self):
        self.assertNotIn("CI009", codes(workflow([action("actions/checkout@v4")])))

    def test_job_write_all_precise_location(self):
        result = findings(workflow(job={"permissions": "write-all"}))
        item = next(f for f in result if f.rule == "CI008")
        self.assertEqual(item.location, "jobs.build.permissions")
        self.assertEqual(item.severity, "high")

    def test_read_only_permissions_not_flagged(self):
        self.assertNotIn("CI008", codes(workflow(permissions={"contents": "read"}, job={"permissions": {}})))

    def test_matrix_exact_threshold(self):
        data = workflow(job={"strategy": {"matrix": {"os": [1, 2, 3], "version": [1, 2, 3, 4]}}})
        self.assertNotIn("CI006", codes(data))
        self.assertIn("CI006", codes(data, Policy(matrix_limit=11)))

    def test_expression_matrix_not_estimated(self):
        data = workflow(job={"strategy": {"matrix": "$" + "{{ fromJSON(inputs.matrix) }}"}})
        self.assertNotIn("CI006", codes(data, Policy(matrix_limit=1)))

    def test_matrix_exclude_not_estimated(self):
        data = workflow(job={"strategy": {"matrix": {"os": [1, 2], "exclude": [{"os": 2}]}}})
        self.assertNotIn("CI006", codes(data, Policy(matrix_limit=1)))

    def test_explicit_timeout_suppresses_rule(self):
        self.assertNotIn("CI005", codes(workflow(job={"timeout-minutes": 10})))

    def test_cache_restore_suppresses_opportunity(self):
        steps = [action("actions/setup-node@v4"), action("actions/cache/restore@v4"), {"run": "npm ci"}]
        self.assertNotIn("CI010", codes(workflow(steps)))

    def test_cache_save_alone_does_not_suppress_opportunity(self):
        steps = [action("actions/setup-node@v4"), {"run": "npm ci"}, action("actions/cache/save@v4")]
        self.assertIn("CI010", codes(workflow(steps)))

    def test_explicit_setup_node_cache_suppresses_rule(self):
        steps = [action("actions/setup-node@v4", cache="npm"), {"run": "npm ci"}]
        self.assertNotIn("CI010", codes(workflow(steps)))

    def test_new_setup_node_explicit_opt_out_warns(self):
        steps = [action("actions/setup-node@v6", **{"package-manager-cache": False}), {"run": "npm install"}]
        self.assertIn("CI010", codes(workflow(steps)))

    def test_npm_word_prefix_not_install(self):
        steps = [action("actions/setup-node@v4"), {"run": "npm install-check"}]
        self.assertNotIn("CI010", codes(workflow(steps)))

    def test_multiline_install_detected(self):
        steps = [action("actions/setup-node@v4"), {"run": "echo starting\n  npm ci --ignore-scripts"}]
        self.assertIn("CI010", codes(workflow(steps)))

    def test_sha_policy_mixed_actions(self):
        steps = [action("actions/checkout@" + "A" * 40), action("org/action@v1"),
                 action("./.github/actions/local"), action("docker://alpine:3")]
        result = [f for f in findings(workflow(steps), Policy(require_sha=True)) if f.rule == "CI011"]
        self.assertEqual([f.location for f in result], ["jobs.build.steps[1].uses"])

    def test_bad_step_shapes_are_skipped(self):
        result = codes(workflow([None, "invalid", {"uses": 5}, {"run": 6}, {"with": "invalid"}]))
        self.assertEqual(result, [])


class ScannerBoundaryTests(unittest.TestCase):
    def test_yaml_extension_case_and_directory_discovery(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            (directory / "b.YAML").write_text(GOOD, encoding="utf-8")
            (directory / "a.yml").write_text(GOOD, encoding="utf-8")
            (directory / "notes.txt").write_text(GOOD, encoding="utf-8")
            self.assertEqual([p.name for p in discover(directory)], ["a.yml", "b.YAML"])

    def test_repo_workflows_directory_preferred(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            sub = base / ".github" / "workflows"
            sub.mkdir(parents=True)
            (base / "unrelated.yml").write_text(GOOD, encoding="utf-8")
            (sub / "ci.yml").write_text(GOOD, encoding="utf-8")
            self.assertEqual([p.name for p in discover(base)], ["ci.yml"])

    def test_utf8_bom_supported(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "ci.yml"
            file.write_text(GOOD, encoding="utf-8-sig")
            report = scan(file, Policy())
            self.assertEqual(report.workflows, 1)
            self.assertEqual(report.errors, [])

    def test_invalid_utf8_reports_error(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "ci.yml"
            file.write_bytes(b"\xff\xfe\xfd")
            report = scan(file, Policy())
            self.assertEqual(report.workflows, 0)
            self.assertEqual(len(report.errors), 1)

    def test_large_file_reports_error(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "ci.yml"
            file.write_bytes(b"#" * (MAX_BYTES + 1))
            report = scan(file, Policy())
            self.assertIn("512 KiB", report.errors[0]["message"])

    def test_file_count_limit(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            for i in range(MAX_FILES + 1):
                (directory / f"test-{i}.yml").touch()
            with self.assertRaisesRegex(ValueError, "Too many"):
                discover(directory)

    def test_symlink_input_and_child_skipped(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            original = base / "original.yml"
            original.write_text(GOOD, encoding="utf-8")
            link = base / "linked.yml"
            try:
                link.symlink_to(original)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks not available")
            self.assertEqual(discover(base), [original])
            with self.assertRaises(ValueError):
                discover(link)

    def test_wrong_extension_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "ci.txt"
            file.write_text(GOOD, encoding="utf-8")
            self.assertEqual(len(scan(file, Policy()).errors), 1)

    def test_nonexistent_path_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            report = scan(Path(root) / "missing", Policy())
            self.assertEqual(len(report.errors), 1)

    def test_severity_order_deterministic(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            for name in ("z.yml", "a.yml"):
                (directory / name).write_text("on: push\npermissions: write-all\njobs: {build: {runs-on: linux}}", encoding="utf-8")
            report = scan(directory, Policy())
            self.assertEqual([Path(f.file).name for f in report.findings if f.severity == "high"], ["a.yml", "z.yml"])
            self.assertEqual(report.findings[0].severity, "high")
            self.assertEqual(report.findings[-1].severity, "low")


class ReportAndCLITests(unittest.TestCase):
    def test_terminal_control_and_bidi_sanitization(self):
        self.assertEqual(clean("x\x1b[31m\n\u202eend"), "x?[31m??end")

    def test_markdown_escapes_links_and_html(self):
        text = markdown("[click](https://example.com) <script>")
        self.assertIn(r"\[click\]", text)
        self.assertIn(r"\<script\>", text)

    def test_json_preserves_data_without_literal_control_chars(self):
        report = Report(findings=[Finding("CI001", "medium", "file.yml", "jobs.x\x1b", "message", "advice")])
        output = render(report, "json")
        self.assertNotIn("\x1b", output)
        self.assertEqual(json.loads(output)["findings"][0]["location"], "jobs.x\x1b")

    def test_markdown_report_has_sections_and_errors(self):
        report = Report(findings=[Finding("CI001", "medium", "file.yml", "on", "message", "advice")],
                        errors=[{"file": "bad.yml", "message": "Invalid YAML"}])
        output = render(report, "markdown")
        self.assertTrue(output.startswith("# CI Lens audit"))
        self.assertIn("### [MEDIUM] CI001", output)
        self.assertIn("Error:", output)

    def test_empty_report(self):
        output = json.loads(render(Report(), "json"))
        self.assertEqual(output["total_findings"], 0)
        self.assertEqual(output["findings"], [])

    def test_rules_command_all_ids(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["rules"]), 0)
        self.assertEqual({line.split()[0] for line in out.getvalue().splitlines()}, set(RULES))

    def test_invalid_cli_options_exit_two(self):
        for options in (["--ignore", "CI999"], ["--matrix-limit", "0"], ["--retention-days", "abc"],
                        ["--json", "--format", "markdown"], ["--severity", "critical"]):
            with self.subTest(options=options), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
                main(["scan", ".", *options])
            self.assertEqual(err.exception.code, 2)

    def test_parse_failure_takes_precedence_over_findings(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            (directory / "a.yml").write_text("on: push\npermissions: write-all\njobs: {a: {}}", encoding="utf-8")
            (directory / "b.yml").write_text("invalid", encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["scan", root, "--fail-on", "high", "--json"]), 2)
            self.assertEqual(len(json.loads(out.getvalue())["errors"]), 1)

    def test_cli_markdown_and_json_formats(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "ci.yml"
            file.write_text(GOOD, encoding="utf-8")
            for options in (["--json"], ["--format", "json"], ["--format", "markdown"]):
                with self.subTest(options=options):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        self.assertEqual(main(["scan", str(file), *options]), 0)
                    if "markdown" in options:
                        self.assertTrue(out.getvalue().startswith("# CI Lens audit"))
                    else:
                        self.assertEqual(json.loads(out.getvalue())["workflows"], 1)


if __name__ == "__main__":
    unittest.main()
