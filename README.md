# CI Lens

Less waste. Better workflows.

A read-only, local-first static auditor for GitHub Actions workflows. It reports configuration observations; it does not run workflows, modify files, call GitHub APIs or estimate actual billed minutes.

## Architecture

**Runtime:** Local Python CLI.

CLI → workflow discovery → bounded YAML parsing → rule evaluation → text, JSON or Markdown reporting. The modules in `src/ci_lens/` separate parsing, rules, scanning, models and reporting. No GitHub API credentials or remote execution.

## Capabilities

Find risky token permissions, expensive-looking workflow patterns, missing timeouts, artifact retention and concurrency issues; use failure thresholds in CI.

## Get started

```sh
git clone https://github.com/mtcxdev/ci-lens.git
cd ci-lens
python -m pip install .
ci-lens scan .
```

## Install from source

Python 3.11+:

```sh
python -m pip install .
ci-lens scan .
ci-lens scan .github/workflows/ci.yml
ci-lens scan . --severity high
ci-lens scan . --json
ci-lens scan . --format markdown
ci-lens scan . --fail-on high
ci-lens scan . --ignore CI007 --retention-days 14
ci-lens scan . --require-sha --matrix-limit 8
ci-lens rules
```

Package registry publication has not been verified. Prefer installation from this repository until a release is available.

## Rules

| ID | Severity | Observation |
|---|---|---|
| CI001 | Medium | Potential overlapping broad push and pull_request events |
| CI002 | Medium | No applicable concurrency group |
| CI003 | Medium | Artifact retention absent or repository default |
| CI004 | Medium | Explicit artifact retention above configured threshold |
| CI005 | Low | No explicit job timeout |
| CI006 | Medium | Large static matrix without include/exclude |
| CI007 | Low | Broad push trigger without path or tag filters |
| CI008 | High | Explicit write-all token permissions |
| CI009 | Low | Full checkout history requested |
| CI010 | Low | Possible npm caching opportunity with legacy setup-node or explicit opt-out |
| CI011 | Medium | External action/reusable workflow not SHA-pinned (opt-in) |

Rules are conservative heuristics, not guarantees of inefficiency or security. Repository-level defaults, dynamic expressions, inherited permissions, reusable workflow internals, branch policies, and actual usage are not resolved. A broad trigger, full history, long retention, or disabled cancellation may be intentional. Review findings before changing configuration. No automated remediation.

Default policy: retention threshold seven days; matrix threshold 12 combinations. Repeat --ignore RULE to suppress individual rules. --severity only filters displayed findings, while --fail-on evaluates all unignored findings.

## Exit codes

- 0: completed; no configured failure threshold reached.
- 1: configured failure threshold reached.
- 2: arguments, unreadable/unsupported workflows, or parse errors.

## Privacy and limits

Only immediate YAML files in .github/workflows (or the explicitly supplied directory/file) are scanned; symlinked workflow files/directories are skipped or rejected. Input size, node count, depth, and file count are bounded. A safe YAML loader preserves the on key, rejects duplicate keys and aliases (including merge aliases), and does not execute YAML tags. Some valid GitHub workflows with anchors/aliases are unsupported. Findings include filenames/job IDs but not full step scripts. Reports may still contain project identifiers.

## Development

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
python -m ci_lens scan .
```

Source implementation on main. All 85 unittest cases passed against commit fd60761 on Python 3.13.18 and PyYAML 6.0.3. Self-audit found no issues in its own workflow, and a local wheel build succeeded. Hosted CI has passed; additional Python versions remain to be verified before release.

MIT licensed.

## Support development

This project is MIT licensed. All implemented functionality is available without a donation, paid tier or license check. If it helps you, consider [sponsoring mtcxdev on GitHub](https://github.com/sponsors/mtcxdev) to support maintenance, documentation and future improvements. Sponsorship is entirely optional.
