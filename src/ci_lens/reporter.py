import json
import re
from dataclasses import asdict

from .models import LEVELS, Report


def clean(value: str) -> str:
    # Prevent escape/control characters and bidi controls in terminal reports.
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "?", str(value))


def markdown(value: str) -> str:
    value = clean(value)
    return re.sub(r"([\\\x60*_{}\[\]()#+.!|<>~])", r"\\\1", value)


def render(report: Report, output: str, minimum: str = "low") -> str:
    findings = [f for f in report.findings if LEVELS[f.severity] >= LEVELS[minimum]]
    if output == "json":
        return json.dumps({
            "workflows": report.workflows, "jobs": report.jobs,
            "total_findings": len(report.findings), "shown_findings": len(findings),
            "findings": [asdict(f) for f in findings], "errors": report.errors,
        }, indent=2, ensure_ascii=True)
    md = output == "markdown"
    escape = markdown if md else clean
    lines = ["# CI Lens audit" if md else "CI Lens audit", "",
             f"{report.workflows} workflow(s) · {report.jobs} job(s) · {len(report.findings)} finding(s)"]
    if len(findings) != len(report.findings):
        lines.append(f"Showing {len(findings)} finding(s), minimum severity {minimum}.")
    for item in findings:
        lines += ["", f"{'### ' if md else ''}[{item.severity.upper()}] {item.rule}: {escape(item.message)}",
                  f"Location: {escape(item.file)} — {escape(item.location)}",
                  f"Suggestion: {escape(item.recommendation)}"]
    for err in report.errors:
        lines += ["", f"Error: {escape(err['file'])}: {escape(err['message'])}"]
    lines += ["", "Static observations only; no files modified."]
    return "\n".join(lines)
