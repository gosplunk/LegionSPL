"""Find explicit sort keys used before the pipeline creates them."""
import re

from query_templates import _split_pipeline
from spl_semantic_coverage import _split_top_level_args

_FIELD = r"[A-Za-z_][A-Za-z0-9_.:]*"


def _created_fields(command):
    if re.match(r"^eval\s", command, re.I):
        for assignment in _split_top_level_args(command.split(None, 1)[1]):
            match = re.match(rf"\s*({_FIELD})\s*=", assignment)
            if match:
                yield match[1]
    if re.match(r"^rename\s", command, re.I):
        for match in re.finditer(rf"(?:^|[\s,])({_FIELD})\s+as\s+({_FIELD})(?=$|[\s,])", command[6:], re.I):
            if match[1] != match[2]:
                yield match[2]


def _source_fields(state):
    bind = state.get("field_bind_output") or {}
    discovery = bind.get("field_discovery") or {}
    strategy = state.get("field_strategy_output") or {}
    inventory = strategy.get("source_field_inventory") or {}
    field_discovery = state.get("field_discovery_output") or {}
    fields = set()
    for value in (bind.get("field_hints"), discovery.get("available_fields"),
                  inventory.get("observed_fields"), field_discovery.get("available_fields"),
                  strategy.get("trusted_fields")):
        if isinstance(value, (list, tuple, set)):
            fields.update(name for name in value if isinstance(name, str))
    return fields


def sort_before_field_creation(query, state):
    """Use positive source evidence and an explicit later producer to target repair."""
    from analyst_requirements import _query_sort_specs

    fields = _source_fields(state)
    if not fields:
        return []
    stages = _split_pipeline(query)
    creators = {}
    for i, command in enumerate(stages):
        for field in _created_fields(command):
            creators.setdefault(field, i)
    issues = []
    for i, command in enumerate(stages):
        if not re.match(r"^sort\s", command, re.I):
            continue
        for name, _, _ in _query_sort_specs(command):
            j = creators.get(name)
            if name not in fields and j is not None and i < j:
                issues.append(dict(
                    field=name, using_command=command, using_stage=i + 1,
                    creation_command=stages[j], creation_stage=j + 1,
                    guidance="Sort on the available source field, or create the derived field before this sort. Keep the timeline order, filters, grouping, final aliases and report order.",
                ))
    return issues

