"""Conservative static heuristics, not runtime usage or security guarantees."""
import math
import re
from dataclasses import dataclass
from typing import Iterator

from .models import Finding, Rule


RULES = {
    rule.id: rule
    for rule in [
        Rule("CI001", "medium", "Potential overlapping push and PR runs",
             "Consider limiting push branches to protected/default branches or using appropriate filters."),
        Rule("CI002", "medium", "No concurrency group for push or PR events",
             "Consider a workflow/job-specific concurrency group and cancellation when superseded runs are safe to cancel."),
        Rule("CI003", "medium", "Artifact retention is not explicit",
             "Set retention-days to the shortest period that meets the project's needs; repository defaults may already be suitable."),
        Rule("CI004", "medium", "Artifact retention exceeds policy",
             "Review the retention period and reduce it if long-term retention is unnecessary."),
        Rule("CI005", "low", "No explicit job timeout",
             "Choose a timeout based on the job's normal execution time."),
        Rule("CI006", "medium", "Large static matrix",
             "Review required combinations and consider a smaller PR matrix."),
        Rule("CI007", "low", "Broad push trigger without path filters",
             "Consider path filters if unrelated file changes need not trigger this workflow; account for required checks."),
        Rule("CI008", "high", "Explicit write-all token permissions",
             "Replace write-all with the narrowest permissions needed by the workflow or job."),
        Rule("CI009", "low", "Full Git history requested",
             "Use a shallow checkout unless full history is needed for versioning, diffs or other operations."),
        Rule("CI010", "low", "Possible dependency caching opportunity",
             "Evaluate package-manager caching for repeated installs, based on cache size and actual job timings."),
        Rule("CI011", "medium", "Action is not pinned to a full commit SHA",
             "Pin external actions and reusable workflows to reviewed 40-character commit SHAs if your policy requires it."),
    ]
}


@dataclass(frozen=True)
class Policy:
    retention_days: int = 7
    matrix_limit: int = 12
    require_sha: bool = False


def mapping(value):
    return value if isinstance(value, dict) else {}


def zero_setting(value):
    # bool is a subclass of int; floats and booleans are not zero settings.
    return (type(value) is int and value == 0) or (isinstance(value, str) and value == "0")


def trigger_map(value):
    if isinstance(value, str):
        return {value: {}}
    if isinstance(value, list):
        return {key: {} for key in value if isinstance(key, str)}
    return mapping(value)


def is_external(ref):
    return isinstance(ref, str) and not ref.startswith(("./", "docker://")) and "@" in ref


def unpinned(ref):
    return is_external(ref) and not re.fullmatch(r"[0-9a-fA-F]{40}", ref.rsplit("@", 1)[1])


def audit(workflow: dict, filename: str, policy: Policy) -> Iterator[Finding]:
    def finding(rule_id, location, detail=None):
        rule = RULES[rule_id]
        return Finding(rule.id, rule.severity, filename, location,
                       detail or rule.title, rule.advice)

    triggers = trigger_map(workflow["on"])
    push = mapping(triggers.get("push"))
    pr = mapping(triggers.get("pull_request"))
    jobs = workflow["jobs"]
    # Broad push events may duplicate PR runs. Branch/tag/path restrictions
    # and explicit PR event types make the overlap less obvious.
    push_filters = {"branches", "branches-ignore", "tags", "tags-ignore", "paths", "paths-ignore"}
    if "push" in triggers and "pull_request" in triggers and not (push_filters & push.keys()) and "types" not in pr:
        yield finding("CI001", "on")
    if ("push" in triggers or "pull_request" in triggers) and not workflow.get("concurrency"):
        if any(not job.get("concurrency") and not job.get("uses") for job in jobs.values()):
            yield finding("CI002", "workflow")
    if "push" in triggers and not ({"paths", "paths-ignore", "tags", "tags-ignore"} & push.keys()):
        yield finding("CI007", "on.push")
    if workflow.get("permissions") == "write-all":
        yield finding("CI008", "permissions")

    for job_id, job in jobs.items():
        loc = f"jobs.{job_id}"
        if job.get("permissions") == "write-all":
            yield finding("CI008", loc + ".permissions")
        if policy.require_sha and unpinned(job.get("uses")):
            yield finding("CI011", loc + ".uses")
        if "uses" in job:
            continue  # Reusable workflow callers do not accept normal job controls.
        if "runs-on" in job and "timeout-minutes" not in job:
            yield finding("CI005", loc)
        matrix = mapping(mapping(job.get("strategy")).get("matrix"))
        # Do not estimate dynamic matrices or matrices adjusted by include/exclude.
        axes = list(matrix.values())
        if matrix and not ({"include", "exclude"} & matrix.keys()) and all(isinstance(axis, list) for axis in axes):
            count = math.prod(len(axis) for axis in axes)
            if count > policy.matrix_limit:
                yield finding("CI006", loc + ".strategy.matrix", f"Static matrix has {count} combinations before job conditions")

        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        has_cache = False
        setup_node_without_cache = False
        has_npm_install = False
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            step_loc = f"{loc}.steps[{index}]"
            ref = step.get("uses")
            action = ref.split("@", 1)[0].lower() if isinstance(ref, str) else ""
            params = mapping(step.get("with"))
            if policy.require_sha and unpinned(ref):
                yield finding("CI011", step_loc + ".uses")
            if action == "actions/upload-artifact":
                days = params.get("retention-days")
                if days is None or zero_setting(days):
                    yield finding("CI003", step_loc)
                elif isinstance(days, int) and not isinstance(days, bool) and days > policy.retention_days:
                    yield finding("CI004", step_loc, f"Artifact retention is {days} days; policy threshold is {policy.retention_days}")
                elif isinstance(days, str) and re.fullmatch(r"[0-9]{1,5}", days) and int(days) > policy.retention_days:
                    yield finding("CI004", step_loc, f"Artifact retention exceeds {policy.retention_days} days")
            if action == "actions/checkout" and zero_setting(params.get("fetch-depth")):
                yield finding("CI009", step_loc)
            if action in {"actions/cache", "actions/cache/restore"}:
                has_cache = True
            if action == "actions/setup-node":
                if params.get("cache") or params.get("package-manager-cache") not in (False, "false", None):
                    has_cache = True
                # Newer setup-node versions may automatically cache npm.
                # Flag only explicit legacy versions or explicit opt-out.
                version = ref.rsplit("@", 1)[-1]
                if not params.get("cache") and (re.fullmatch(r"v[1-4](?:\.[0-9]+)*", version) or params.get("package-manager-cache") in (False, "false")):
                    setup_node_without_cache = True
            run = step.get("run")
            if isinstance(run, str) and re.search(r"(?m)^\s*npm\s+(?:ci|install)(?:\s|$)", run):
                has_npm_install = True
        if setup_node_without_cache and has_npm_install and not has_cache:
            yield finding("CI010", loc)
