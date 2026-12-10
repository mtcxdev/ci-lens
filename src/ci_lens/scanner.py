"""Discover local workflows without modifying or following symlinked files."""
from pathlib import Path

from .models import Report, LEVELS
from .parser import MAX_BYTES, parse_workflow
from .rules import Policy, audit

MAX_FILES = 200


def discover(path: Path) -> list[Path]:
    if path.is_symlink():
        raise ValueError("Symlinked input is unsupported")
    if path.is_file():
        if path.suffix.lower() not in {".yml", ".yaml"}:
            raise ValueError("Expected a YAML workflow file")
        return [path]
    if not path.is_dir():
        raise ValueError("Input path does not exist")
    workflow_dir = path / ".github" / "workflows"
    if (path / ".github").is_symlink() or workflow_dir.is_symlink():
        raise ValueError("Symlinked workflow directory is unsupported")
    directory = workflow_dir if workflow_dir.is_dir() else path
    files = []
    for child in directory.iterdir():
        if child.suffix.lower() in {".yml", ".yaml"} and child.is_file() and not child.is_symlink():
            files.append(child)
            if len(files) > MAX_FILES:
                raise ValueError("Too many workflow files (maximum 200)")
    if not files:
        raise ValueError("No workflow YAML files found")
    return sorted(files)


def scan(path: Path, policy: Policy, ignored: set[str] | None = None) -> Report:
    report = Report()
    try:
        files = discover(path)
    except (ValueError, OSError) as exc:
        report.errors.append({"file": str(path), "message": str(exc)})
        return report
    for file in files:
        try:
            with file.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("Workflow exceeds 512 KiB")
            workflow = parse_workflow(raw.decode("utf-8-sig"))
            report.workflows += 1
            report.jobs += len(workflow["jobs"])
            report.findings.extend(
                finding for finding in audit(workflow, str(file), policy)
                if finding.rule not in (ignored or set())
            )
        except (OSError, UnicodeError, ValueError, RecursionError) as exc:
            # Parser errors are intentionally redacted by parse_workflow.
            message = str(exc) if isinstance(exc, ValueError) and not isinstance(exc, UnicodeError) else "Cannot read or parse workflow"
            report.errors.append({"file": str(file), "message": message})
    report.findings.sort(key=lambda item: (-LEVELS[item.severity], item.file, item.location, item.rule))
    return report
