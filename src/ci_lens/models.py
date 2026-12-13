from dataclasses import dataclass, field

LEVELS = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    advice: str


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    file: str
    location: str
    message: str
    recommendation: str


@dataclass
class Report:
    workflows: int = 0
    jobs: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
