import argparse
from pathlib import Path

from . import __version__
from .models import LEVELS
from .reporter import render
from .rules import RULES, Policy
from .scanner import scan


def positive_int(raw: str) -> int:
    number = int(raw)
    if not 1 <= number <= 10_000:
        raise argparse.ArgumentTypeError("Expected integer between 1 and 10000")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ci-lens", description="Read-only GitHub Actions workflow auditor", epilog="Optional support: https://github.com/sponsors/mtcxdev")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("rules", help="List available rules")
    audit = commands.add_parser("scan", help="Scan a repository, workflow directory or YAML file")
    audit.add_argument("path", nargs="?", default=".")
    audit.add_argument("--severity", choices=LEVELS, default="low", help="Minimum displayed severity")
    audit.add_argument("--fail-on", choices=LEVELS, help="Exit 1 at or above severity (before display filtering)")
    formats = audit.add_mutually_exclusive_group()
    formats.add_argument("--json", action="store_true")
    formats.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    audit.add_argument("--ignore", action="append", default=[], metavar="RULE", help="Ignore a rule; repeat as needed")
    audit.add_argument("--retention-days", type=positive_int, default=7)
    audit.add_argument("--matrix-limit", type=positive_int, default=12)
    audit.add_argument("--require-sha", action="store_true", help="Enable optional full-SHA pinning policy")
    args = parser.parse_args(argv)
    if args.command == "rules":
        for rule in RULES.values():
            suffix = " (opt-in)" if rule.id == "CI011" else ""
            print(f"{rule.id} [{rule.severity}] {rule.title}{suffix}")
        return 0
    unknown = set(args.ignore) - RULES.keys()
    if unknown:
        parser.error("Unknown ignored rule ID")
    report = scan(Path(args.path), Policy(args.retention_days, args.matrix_limit, args.require_sha), set(args.ignore))
    print(render(report, "json" if args.json else args.format, args.severity))
    if report.errors:
        return 2
    if args.fail_on and any(LEVELS[f.severity] >= LEVELS[args.fail_on] for f in report.findings):
        return 1
    return 0
