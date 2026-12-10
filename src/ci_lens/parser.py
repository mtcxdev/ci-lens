"""Bounded, safe workflow YAML parsing with GitHub's 'on' key preserved."""
import re

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode

MAX_BYTES = 512 * 1024
MAX_NODES = 20_000
MAX_DEPTH = 48


class WorkflowLoader(yaml.SafeLoader):
    # Avoid mutating the global SafeLoader resolver table.
    yaml_implicit_resolvers = {
        key: [
            (tag, pattern)
            for tag, pattern in resolvers
            if tag not in {
                "tag:yaml.org,2002:bool",
                "tag:yaml.org,2002:timestamp",
            }
        ]
        for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def __init__(self, stream):
        super().__init__(stream)
        self.depth = 0
        self.nodes = 0

    def compose_node(self, parent, index):
        if self.check_event(AliasEvent):
            raise yaml.YAMLError("YAML aliases are unsupported in this audit")
        self.nodes += 1
        self.depth += 1
        try:
            if self.nodes > MAX_NODES or self.depth > MAX_DEPTH:
                raise yaml.YAMLError("Workflow exceeds YAML complexity limits")
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

    def construct_mapping(self, node, deep=False):
        if not isinstance(node, MappingNode):
            raise yaml.YAMLError("Expected mapping")
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, (str, int, float, bool, type(None))):
                raise yaml.YAMLError("Unsupported mapping key")
            if key in mapping:
                raise yaml.YAMLError("Duplicate mapping key")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


WorkflowLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
    list("tTfF"),
)


def parse_workflow(text: str) -> dict:
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Workflow exceeds 512 KiB")
    try:
        value = yaml.load(text, Loader=WorkflowLoader)
    except (yaml.YAMLError, ValueError, TypeError, KeyError, OverflowError, RecursionError) as exc:
        mark = getattr(exc, "problem_mark", None)
        # Avoid returning raw YAML or snippets of potentially sensitive values.
        where = f" at line {mark.line + 1}" if mark else ""
        raise ValueError(f"Invalid or unsupported workflow YAML{where}") from None
    if not isinstance(value, dict) or not isinstance(value.get("jobs"), dict):
        raise ValueError("Workflow must contain a jobs mapping")
    if not value["jobs"]:
        raise ValueError("Workflow has no jobs")
    if "on" not in value:
        raise ValueError("Workflow must contain an on trigger")
    if not isinstance(value["on"], (str, list, dict)):
        raise ValueError("Unsupported workflow trigger shape")
    for job_id, job in value["jobs"].items():
        if not isinstance(job_id, str) or not isinstance(job, dict):
            raise ValueError("Job IDs must be strings and jobs must be mappings")
    return value
