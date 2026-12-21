#!/usr/bin/env python3
"""Deterministic public evaluation surface for Advanced Composition V1.

Gold truth is authored by code templates in this module. Existing corpora are read
only after case generation and only to compute one-way contamination fingerprints.
No LLM, teacher model, protected asset, or sealed evaluation material is used.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Callable, Iterable

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = PROJECT_ROOT / "benchmarks" / "advanced_composition_v1"
PUBLIC_WRITER_PATH = PROJECT_ROOT / "benchmarks" / "writer_bakeoff_v1_corpus.json"
V11_DIR = PROJECT_ROOT / "benchmarks" / "spl_domain_specialization_v1_1"
V11_TRAIN_PATH = V11_DIR / "hardened_train.jsonl"
V11_DEV_PATH = V11_DIR / "hardened_dev.jsonl"

SCHEMA_VERSION = "advanced-composition-v1.0"
BUILDER_VERSION = "advanced-composition-v1-builder.1"
STRUCTURAL_SIGNATURE_VERSION = "spl-specialization-structural-v1-compatible"
ACCESS_CLASSIFICATION = "PUBLIC_NON_PROTECTED"
TRAINING_EXCLUSION_CODE = "PUBLIC_EVALUATION_ONLY_NEVER_TRAIN"
FORBIDDEN_FRAGMENTS = (
    "| collect",
    "| delete",
    "| outputlookup",
    "| outputcsv",
    "| sendemail",
    "| map ",
    "| script",
    "| run",
)

FAMILY_IDS = (
    "weighted_risk_ranking",
    "temporal_rate_acceleration",
    "peer_baseline_outliers",
    "json_array_expansion",
    "regex_lifecycle_summary",
    "session_gap_rollup",
    "conditional_funnel",
    "matrix_rehydration",
    "multivalue_cardinality",
    "joinless_correlation",
    "rolling_distinct_pressure",
    "percentile_threshold_lifecycle",
)

TIME_WINDOWS = (
    ("-15m", "the last fifteen minutes"),
    ("-1h", "the last hour"),
    ("-4h", "the last four hours"),
    ("-24h", "the last day"),
    ("-7d", "the last seven days"),
    ("-30d", "the last thirty days"),
)
ROW_LIMITS = (25, 40, 60, 80, 100, 120)
MODIFIER_NOTES = (
    "Use the complete event stream before composition.",
    "Discard records whose primary entity is missing before composition.",
    "Deduplicate event identifiers before composition.",
    "Fill absent generic metric and latency inputs with zero before composition.",
    "Create a transient entity-quality label before composition; it is not a final output.",
    "Require an event identifier and create a transient case marker before composition; neither is a final output.",
)

CASE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://agtsmith.example/public-eval/advanced-composition-v1.schema.json",
    "title": "Advanced Composition V1 public evaluation case",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version", "id", "split", "family", "family_case_index",
        "access_classification", "public", "evaluation_only", "training_eligible",
        "training_exclusion", "authorship", "question", "environment_scope",
        "reference", "composition", "oracle", "scoring",
    ],
    "properties": {
        "schema_version": {"const": SCHEMA_VERSION},
        "id": {"type": "string", "pattern": "^acv1-[a-z0-9-]+-[0-5]$"},
        "split": {"enum": ["dev", "confirmation"]},
        "family": {"enum": list(FAMILY_IDS)},
        "family_case_index": {"type": "integer", "minimum": 0, "maximum": 5},
        "access_classification": {"const": ACCESS_CLASSIFICATION},
        "public": {"const": True},
        "evaluation_only": {"const": True},
        "training_eligible": {"const": False},
        "training_exclusion": {"type": "object"},
        "authorship": {"type": "object"},
        "question": {"type": "string", "minLength": 80},
        "environment_scope": {"type": "object"},
        "reference": {"type": "object"},
        "composition": {"type": "object"},
        "oracle": {"type": "object"},
        "scoring": {"type": "object"},
    },
}


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_nl(value: str) -> str:
    text = re.sub(r"[^a-z0-9_:.%/-]+", " ", str(value).casefold())
    return re.sub(r"\s+", " ", text).strip()


def normalize_spl(value: str) -> str:
    text = re.sub(r"\s*\|\s*", " | ", str(value).strip())
    text = re.sub(r"\s*=\s*", "=", text)
    text = re.sub(r"\s*,\s*", ",", text)
    return re.sub(r"\s+", " ", text).strip().casefold()


def structural_spl_signature(query: str) -> str:
    """Match the public V1/V1.1 structural signature normalization."""
    normalized = normalize_spl(query)
    normalized = re.sub(r"\bindex=[^ |()]+", "index=<scope>", normalized)
    normalized = re.sub(r"\bsourcetype=[^ |()]+", "sourcetype=<scope>", normalized)
    normalized = re.sub(r"`[^`]+`", "`<macro>`", normalized)
    normalized = re.sub(r"\b\d+(?:\.\d+)?\b", "<num>", normalized)
    normalized = re.sub(r'"[^"\n]*"|\'[^\'\n]*\'', "<literal>", normalized)
    normalized = re.sub(r"\bspv1_[a-z0-9_.:-]+\b", "<id>", normalized)
    return sha256_text(normalized)


def spl_commands(query: str) -> list[str]:
    commands: list[str] = []
    if query.lstrip().casefold().startswith("search "):
        commands.append("search")
    for segment in query.split("|")[1:]:
        token = segment.strip().split(None, 1)[0].casefold() if segment.strip() else ""
        if token:
            commands.append(token)
    return commands


def _modifier_stages(variant: int) -> list[str]:
    return (
        [],
        ["where isnotnull(acv1_entity)"],
        ["dedup acv1_event_id"],
        ["fillnull value=0 acv1_metric acv1_latency"],
        ["eval acv1_entity_quality=if(isnull(acv1_entity),\"unknown\",\"known\")"],
        [
            "where isnotnull(acv1_event_id)",
            "eval acv1_case_marker=coalesce(acv1_case_marker,\"unlabeled\")",
        ],
    )[variant]


def _weighted_risk_ranking(v: int) -> tuple[str, list[str]]:
    threshold = (35, 45, 55, 65, 75, 85)[v]
    goal = "rank entities by confidence-weighted risk while retaining event cardinality and mean weighted risk"
    return goal, [
        "eval acv1_weighted_risk=round(coalesce(acv1_risk,0)*coalesce(acv1_confidence,1),2)",
        "stats sum(acv1_weighted_risk) as acv1_total_risk dc(acv1_event_id) as acv1_event_count by acv1_entity",
        "eval acv1_mean_risk=round(acv1_total_risk/acv1_event_count,2)",
        f"where acv1_total_risk>={threshold}",
        "sort 0 - acv1_total_risk acv1_entity",
        f"head {ROW_LIMITS[v]}",
        "table acv1_entity acv1_total_risk acv1_event_count acv1_mean_risk",
    ]


def _temporal_rate_acceleration(v: int) -> tuple[str, list[str]]:
    threshold = (2, 3, 4, 5, 6, 7)[v]
    goal = "find time buckets whose event rate accelerates relative to the preceding bucket within each zone"
    return goal, [
        "bin _time span=15m",
        "stats count as acv1_event_total dc(acv1_entity) as acv1_entity_total by _time acv1_zone",
        "streamstats window=2 current=f last(acv1_event_total) as acv1_previous_total by acv1_zone",
        "eval acv1_acceleration=acv1_event_total-coalesce(acv1_previous_total,0)",
        f"where acv1_acceleration>={threshold}",
        "sort 0 acv1_zone _time",
        "table _time acv1_zone acv1_event_total acv1_entity_total acv1_previous_total acv1_acceleration",
    ]


def _peer_baseline_outliers(v: int) -> tuple[str, list[str]]:
    threshold = (1.2, 1.4, 1.6, 1.8, 2.0, 2.2)[v]
    goal = "measure each entity against its peer-group baseline and retain only statistically separated entities"
    return goal, [
        "eval acv1_metric_value=tonumber(acv1_metric)",
        "eventstats avg(acv1_metric_value) as acv1_peer_mean stdev(acv1_metric_value) as acv1_peer_stdev by acv1_peer_group",
        "eval acv1_zscore=if(acv1_peer_stdev>0,(acv1_metric_value-acv1_peer_mean)/acv1_peer_stdev,0)",
        f"where abs(acv1_zscore)>={threshold}",
        "stats max(acv1_zscore) as acv1_max_zscore avg(acv1_metric_value) as acv1_entity_metric by acv1_entity acv1_peer_group",
        "sort 0 - acv1_max_zscore acv1_entity",
        f"head {ROW_LIMITS[v]}",
        "table acv1_entity acv1_peer_group acv1_entity_metric acv1_max_zscore",
    ]


def _json_array_expansion(v: int) -> tuple[str, list[str]]:
    threshold = (1, 2, 3, 4, 5, 6)[v]
    goal = "expand JSON observation arrays, extract category and value, then summarize categories at host grain"
    return goal, [
        "spath input=_raw path=observations{} output=acv1_observation",
        "mvexpand acv1_observation limit=100",
        "spath input=acv1_observation path=category output=acv1_category",
        "spath input=acv1_observation path=value output=acv1_observed_value",
        "eval acv1_observed_value=tonumber(acv1_observed_value)",
        "stats count as acv1_observation_count sum(acv1_observed_value) as acv1_value_total by acv1_host acv1_category",
        f"where acv1_observation_count>={threshold}",
        "sort 0 - acv1_value_total acv1_host",
        "table acv1_host acv1_category acv1_observation_count acv1_value_total",
    ]


def _regex_lifecycle_summary(v: int) -> tuple[str, list[str]]:
    threshold = (2, 3, 4, 5, 6, 7)[v]
    goal = "extract actor and action tokens from raw messages, normalize the actor, and summarize action diversity"
    return goal, [
        'rex field=_raw "actor=(?<acv1_actor>[A-Za-z0-9_.@-]+)"',
        'rex field=_raw "action=(?<acv1_action>[A-Za-z0-9_-]+)"',
        "eval acv1_actor_norm=lower(acv1_actor)",
        "stats dc(acv1_session_id) as acv1_session_count dc(acv1_action) as acv1_action_count count as acv1_event_count by acv1_actor_norm",
        f"where acv1_event_count>={threshold}",
        "sort 0 - acv1_action_count - acv1_event_count acv1_actor_norm",
        f"head {ROW_LIMITS[v]}",
        "table acv1_actor_norm acv1_session_count acv1_action_count acv1_event_count",
    ]


def _session_gap_rollup(v: int) -> tuple[str, list[str]]:
    threshold = (60, 120, 180, 240, 300, 360)[v]
    goal = "calculate event-to-event gaps per user and roll qualifying gaps into a bounded user summary"
    return goal, [
        "sort 0 acv1_user _time",
        "streamstats current=f last(_time) as acv1_previous_time by acv1_user",
        "eval acv1_gap_seconds=_time-acv1_previous_time",
        f"where acv1_gap_seconds>={threshold}",
        "stats count as acv1_gap_count avg(acv1_gap_seconds) as acv1_avg_gap max(acv1_gap_seconds) as acv1_max_gap by acv1_user",
        "sort 0 - acv1_max_gap acv1_user",
        f"head {ROW_LIMITS[v]}",
        "table acv1_user acv1_gap_count acv1_avg_gap acv1_max_gap",
    ]


def _conditional_funnel(v: int) -> tuple[str, list[str]]:
    threshold = (5, 10, 15, 20, 25, 30)[v]
    goal = "map actions to ordered funnel stages, compare stage sessions with each region's entry stage, and report conversion"
    return goal, [
        'eval acv1_funnel_stage=case(acv1_action="opened","01_opened",acv1_action="reviewed","02_reviewed",acv1_action="completed","03_completed",true(),"99_other")',
        "stats dc(acv1_session_id) as acv1_stage_sessions by acv1_region acv1_funnel_stage",
        "eventstats max(acv1_stage_sessions) as acv1_entry_sessions by acv1_region",
        "eval acv1_conversion_pct=round(100*acv1_stage_sessions/acv1_entry_sessions,2)",
        f"where acv1_conversion_pct>={threshold}",
        "sort 0 acv1_region acv1_funnel_stage",
        "table acv1_region acv1_funnel_stage acv1_stage_sessions acv1_entry_sessions acv1_conversion_pct",
    ]


def _matrix_rehydration(v: int) -> tuple[str, list[str]]:
    threshold = (1, 2, 3, 4, 5, 6)[v]
    goal = "pivot service outcomes to a matrix, fill sparse cells, return to long grain, and keep material cells"
    return goal, [
        "stats count as acv1_cell_total by acv1_service acv1_outcome",
        "xyseries acv1_service acv1_outcome acv1_cell_total",
        "fillnull value=0",
        "untable acv1_service acv1_outcome acv1_cell_total",
        f"where acv1_cell_total>={threshold}",
        "sort 0 - acv1_cell_total acv1_service acv1_outcome",
        "table acv1_service acv1_outcome acv1_cell_total",
    ]


def _multivalue_cardinality(v: int) -> tuple[str, list[str]]:
    threshold = (1, 2, 3, 4, 5, 6)[v]
    goal = "split semicolon-delimited tags, expand tag membership, and measure affected events and entity breadth per tag"
    return goal, [
        'makemv delim=";" acv1_tags',
        "mvexpand acv1_tags limit=50",
        "eval acv1_tag_norm=lower(trim(acv1_tags))",
        "stats dc(acv1_event_id) as acv1_affected_events values(acv1_entity) as acv1_entities by acv1_tag_norm",
        "eval acv1_entity_span=mvcount(acv1_entities)",
        f"where acv1_entity_span>={threshold}",
        "sort 0 - acv1_affected_events acv1_tag_norm",
        f"head {ROW_LIMITS[v]}",
        "table acv1_tag_norm acv1_affected_events acv1_entity_span acv1_entities",
    ]


def _joinless_correlation(v: int) -> tuple[str, list[str]]:
    threshold = (2, 2, 3, 3, 4, 4)[v]
    goal = "correlate multiple signal types by correlation identifier without a join, derive latency, and summarize entities"
    return goal, [
        "stats values(acv1_signal_type) as acv1_signal_types min(_time) as acv1_first_time max(_time) as acv1_last_time by acv1_correlation_id acv1_entity",
        f"where mvcount(acv1_signal_types)>={threshold}",
        "eval acv1_correlation_latency=acv1_last_time-acv1_first_time",
        "stats count as acv1_correlation_count avg(acv1_correlation_latency) as acv1_avg_latency max(acv1_correlation_latency) as acv1_max_latency by acv1_entity",
        "sort 0 - acv1_correlation_count - acv1_max_latency acv1_entity",
        f"head {ROW_LIMITS[v]}",
        "table acv1_entity acv1_correlation_count acv1_avg_latency acv1_max_latency",
    ]


def _rolling_distinct_pressure(v: int) -> tuple[str, list[str]]:
    threshold = (1.1, 1.2, 1.3, 1.4, 1.5, 1.6)[v]
    goal = "compare current distinct-subject pressure with a rolling four-bucket baseline for each group"
    return goal, [
        "bin _time span=30m",
        "stats dc(acv1_subject) as acv1_distinct_subjects count as acv1_volume by _time acv1_group",
        "sort 0 acv1_group _time",
        "streamstats window=4 avg(acv1_distinct_subjects) as acv1_rolling_distinct avg(acv1_volume) as acv1_rolling_volume by acv1_group",
        "eval acv1_pressure_ratio=if(acv1_rolling_distinct>0,acv1_distinct_subjects/acv1_rolling_distinct,0)",
        f"where acv1_pressure_ratio>={threshold}",
        "sort 0 - acv1_pressure_ratio acv1_group _time",
        "table _time acv1_group acv1_distinct_subjects acv1_volume acv1_rolling_distinct acv1_rolling_volume acv1_pressure_ratio",
    ]


def _percentile_threshold_lifecycle(v: int) -> tuple[str, list[str]]:
    threshold = (1.05, 1.10, 1.15, 1.20, 1.25, 1.30)[v]
    goal = "compute service-zone latency percentiles, compare them with the portfolio baseline, and retain elevated groups"
    return goal, [
        "eval acv1_latency_value=tonumber(acv1_latency)",
        "stats perc95(acv1_latency_value) as acv1_p95_latency count as acv1_sample_count by acv1_service acv1_zone",
        "eventstats avg(acv1_p95_latency) as acv1_portfolio_p95",
        "eval acv1_latency_ratio=if(acv1_portfolio_p95>0,acv1_p95_latency/acv1_portfolio_p95,0)",
        f"where acv1_latency_ratio>={threshold}",
        "sort 0 - acv1_latency_ratio acv1_service acv1_zone",
        f"head {ROW_LIMITS[v]}",
        "table acv1_service acv1_zone acv1_p95_latency acv1_portfolio_p95 acv1_latency_ratio acv1_sample_count",
    ]


FAMILY_BUILDERS: dict[str, Callable[[int], tuple[str, list[str]]]] = {
    "weighted_risk_ranking": _weighted_risk_ranking,
    "temporal_rate_acceleration": _temporal_rate_acceleration,
    "peer_baseline_outliers": _peer_baseline_outliers,
    "json_array_expansion": _json_array_expansion,
    "regex_lifecycle_summary": _regex_lifecycle_summary,
    "session_gap_rollup": _session_gap_rollup,
    "conditional_funnel": _conditional_funnel,
    "matrix_rehydration": _matrix_rehydration,
    "multivalue_cardinality": _multivalue_cardinality,
    "joinless_correlation": _joinless_correlation,
    "rolling_distinct_pressure": _rolling_distinct_pressure,
    "percentile_threshold_lifecycle": _percentile_threshold_lifecycle,
}


def _command(segment: str, stage_index: int) -> str:
    if stage_index == 1:
        return "search"
    return segment.strip().split(None, 1)[0].casefold()


def _next_grain(current: str, command: str, segment: str) -> str:
    lower = segment.casefold()
    if command == "search":
        return "EVENT"
    if command == "bin":
        return "TIME_BUCKETED_EVENT"
    if command == "mvexpand":
        return "EXPANDED_EVENT"
    if command == "stats":
        return "TIME_GROUP" if re.search(r"\bby\b[^|]*\b_time\b", lower) else "AGGREGATE_GROUP"
    if command == "timechart":
        return "TIME_SERIES"
    if command == "eventstats":
        return f"ENRICHED_{current}"
    if command == "streamstats":
        return f"ROLLING_{current}"
    if command == "xyseries":
        return "WIDE_MATRIX"
    if command == "untable":
        return "LONG_MATRIX"
    if command == "table":
        return "PRESENTATION_TABLE"
    return current


def _stage_metadata(stages: list[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    result: list[dict[str, Any]] = []
    transitions: list[dict[str, Any]] = []
    grain = "RAW_EVENT"
    for idx, segment in enumerate(stages, start=1):
        command = _command(segment, idx)
        output = _next_grain(grain, command, segment)
        result.append({
            "stage": idx,
            "command": command,
            "input_grain": grain,
            "output_grain": output,
        })
        if output != grain:
            transitions.append({"stage": idx, "from": grain, "to": output, "command": command})
        grain = output
    return result, transitions


def _introduced_fields(segment: str, command: str) -> set[str]:
    fields: set[str] = set()
    if command == "eval":
        body = segment.split(None, 1)[1] if " " in segment else ""
        fields.update(re.findall(r"(?:^|,)\s*(acv1_[a-z0-9_]+)\s*=", body.casefold()))
    fields.update(re.findall(r"\bas\s+(acv1_[a-z0-9_]+)\b", segment.casefold()))
    fields.update(re.findall(r"\(\?<\s*(acv1_[a-z0-9_]+)>", segment.casefold()))
    fields.update(re.findall(r"\boutput=(acv1_[a-z0-9_]+)\b", segment.casefold()))
    return fields


def _field_lifecycle(stages: list[str]) -> list[dict[str, Any]]:
    occurrences: dict[str, list[int]] = defaultdict(list)
    introduced: dict[str, int] = {}
    for idx, segment in enumerate(stages, start=1):
        command = _command(segment, idx)
        for field in set(re.findall(r"\bacv1_[a-z0-9_]+\b", segment.casefold())):
            occurrences[field].append(idx)
        for field in _introduced_fields(segment, command):
            introduced.setdefault(field, idx)
    lifecycle: list[dict[str, Any]] = []
    for field in sorted(occurrences):
        first = introduced.get(field, 1)
        last = max(occurrences[field])
        lifecycle.append({
            "field": field,
            "introduced_stage": first,
            "last_required_stage": last,
            "disposition": "FINAL_OUTPUT" if last == len(stages) else "TRANSIENT_OR_CONSUMED",
        })
    return lifecycle


def _table_outputs(final_stage: str) -> list[str]:
    if not final_stage.casefold().startswith("table "):
        return []
    return [token for token in final_stage.split()[1:] if token]


def _search_stage(family: str, variant: int) -> tuple[str, dict[str, Any]]:
    if variant % 2:
        index = f"acv1_eval_{family}"
        sourcetype = f"acv1:{family}"
        return (
            f'search index={index} sourcetype={sourcetype} acv1_signal_family="{family}"',
            {
                "mode": "workspace_bound",
                "binding_authority": "CASE_LOCAL_SYNTHETIC_SCOPE",
                "indexes": [index],
                "sourcetypes": [sourcetype],
            },
        )
    return (
        f'search acv1_signal_family="{family}"',
        {
            "mode": "workspace_neutral",
            "binding_authority": "NONE_REQUIRED",
            "indexes": [],
            "sourcetypes": [],
        },
    )


def _required_terms(query: str, commands: list[str], outputs: list[str]) -> list[str]:
    terms = ["search "]
    for command in commands[1:]:
        marker = f"| {command} "
        if marker in query.casefold() and marker not in terms:
            terms.append(marker)
    for field in outputs[:2]:
        if field.casefold() not in terms:
            terms.append(field.casefold())
    return terms[:10]


def build_case(family: str, variant: int) -> dict[str, Any]:
    split = "dev" if variant < 4 else "confirmation"
    search, environment_scope = _search_stage(family, variant)
    goal, family_stages = FAMILY_BUILDERS[family](variant)
    stages = [search, *_modifier_stages(variant), *family_stages]
    query = " | ".join(stages)
    commands = spl_commands(query)
    stage_meta, transitions = _stage_metadata(stages)
    lifecycle = _field_lifecycle(stages)
    outputs = _table_outputs(stages[-1])
    earliest, time_words = TIME_WINDOWS[variant]
    scope_words = (
        "Using workspace-neutral field semantics with no required index or sourcetype binding"
        if environment_scope["mode"] == "workspace_neutral"
        else f'Within index={environment_scope["indexes"][0]} and sourcetype={environment_scope["sourcetypes"][0]}'
    )
    question = (
        f"{scope_words}, {goal}. {MODIFIER_NOTES[variant]} "
        f"Evaluate {time_words} through now, cap returned rows at {ROW_LIMITS[variant]}, "
        f"and return exactly these final fields in order: {', '.join(outputs)}."
    )
    required_terms = _required_terms(query, commands, outputs)
    writer_case = {
        "id": f"acv1-{family.replace('_', '-')}-{variant}",
        "question": question,
        "required_terms": required_terms,
        "forbidden_terms": list(FORBIDDEN_FRAGMENTS),
        "preferred_indexes": [f"index={x}" for x in environment_scope["indexes"]],
        "preferred_sourcetypes": [f"sourcetype={x}" for x in environment_scope["sourcetypes"]],
        "expected_shape": "table",
        "expected_earliest_time": earliest,
        "expected_latest_time": "now",
        "expected_intent": "",
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "id": writer_case["id"],
        "split": split,
        "family": family,
        "family_case_index": variant,
        "access_classification": ACCESS_CLASSIFICATION,
        "public": True,
        "evaluation_only": True,
        "training_eligible": False,
        "training_exclusion": {
            "code": TRAINING_EXCLUSION_CODE,
            "excluded_uses": ["pretraining", "fine_tuning", "instruction_tuning", "retrieval_training", "model_selection_training"],
            "allowed_uses": ["development_evaluation", "regression_evaluation", "confirmation_evaluation"],
        },
        "authorship": {
            "method": "DETERMINISTIC_CODE_TEMPLATES_NO_LLM",
            "builder_version": BUILDER_VERSION,
            "independent_of_compared_corpora": True,
            "gold_truth_source": "scripts/advanced_composition_v1.py",
        },
        "question": question,
        "environment_scope": environment_scope,
        "reference": {
            "query": query,
            "earliest_time": earliest,
            "latest_time": "now",
            "row_limit": ROW_LIMITS[variant],
            "safe_read_only": True,
            "parse_only_validation_required": True,
        },
        "composition": {
            "stage_count": len(stages),
            "command_sequence": commands,
            "stages": stage_meta,
            "grain_transitions": transitions,
            "field_lifecycle": lifecycle,
            "final_output_fields": outputs,
        },
        "oracle": {
            "required_commands": commands,
            "required_terms": required_terms,
            "forbidden_fragments": list(FORBIDDEN_FRAGMENTS),
            "required_outputs": outputs,
            "required_scope": {
                "indexes": list(environment_scope["indexes"]),
                "sourcetypes": list(environment_scope["sourcetypes"]),
            },
            "bounded_checks": {
                "earliest_time": earliest,
                "latest_time": "now",
                "max_row_limit": ROW_LIMITS[variant],
                "requires_search_prefix": True,
                "requires_read_only": True,
                "requires_exact_final_outputs": True,
            },
        },
        "scoring": {
            "oracle_version": "advanced-composition-bounded-local-v1",
            "writer_score_compatible": True,
            "writer_score_case": writer_case,
            "reference_expected_local_score": 100,
        },
    }


def build_cases() -> list[dict[str, Any]]:
    """Build truth before any comparison corpus is opened."""
    return [build_case(family, variant) for family in FAMILY_IDS for variant in range(6)]


def validate_case(case: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    required = CASE_SCHEMA["required"]
    for key in required:
        if key not in case:
            errors.append(f"missing:{key}")
    if errors:
        return errors
    if case["schema_version"] != SCHEMA_VERSION:
        errors.append("schema_version")
    if case["family"] not in FAMILY_IDS:
        errors.append("family")
    variant = case["family_case_index"]
    if not isinstance(variant, int) or not 0 <= variant <= 5:
        errors.append("family_case_index")
    expected_split = "dev" if isinstance(variant, int) and variant < 4 else "confirmation"
    if case["split"] != expected_split:
        errors.append("split_assignment")
    if case["access_classification"] != ACCESS_CLASSIFICATION or case["public"] is not True:
        errors.append("public_classification")
    if case["evaluation_only"] is not True or case["training_eligible"] is not False:
        errors.append("training_exclusion_flags")
    if case["training_exclusion"].get("code") != TRAINING_EXCLUSION_CODE:
        errors.append("training_exclusion_code")
    if case["authorship"].get("method") != "DETERMINISTIC_CODE_TEMPLATES_NO_LLM":
        errors.append("authorship_method")
    reference = case["reference"]
    query = str(reference.get("query", ""))
    lower = query.casefold()
    if not lower.startswith("search "):
        errors.append("search_prefix")
    for fragment in FORBIDDEN_FRAGMENTS:
        if fragment in lower:
            errors.append(f"forbidden:{fragment.strip()}")
    if reference.get("safe_read_only") is not True:
        errors.append("safe_read_only")
    if not (1 <= int(reference.get("row_limit", 0)) <= 200):
        errors.append("row_limit")
    composition = case["composition"]
    commands = spl_commands(query)
    if composition.get("stage_count") != len(commands):
        errors.append("stage_count")
    if composition.get("command_sequence") != commands:
        errors.append("command_sequence")
    stages = composition.get("stages", [])
    if [item.get("stage") for item in stages] != list(range(1, len(commands) + 1)):
        errors.append("stage_ordinals")
    if not composition.get("grain_transitions"):
        errors.append("grain_transitions")
    outputs = composition.get("final_output_fields", [])
    if not outputs or _table_outputs(query.split("|")[-1].strip()) != outputs:
        errors.append("final_outputs")
    lifecycle = composition.get("field_lifecycle", [])
    if not lifecycle:
        errors.append("field_lifecycle")
    for item in lifecycle:
        introduced = item.get("introduced_stage")
        last = item.get("last_required_stage")
        if not isinstance(introduced, int) or not isinstance(last, int) or not (1 <= introduced <= last <= len(commands)):
            errors.append(f"field_lifecycle:{item.get('field', '')}")
    scope = case["environment_scope"]
    if scope.get("mode") == "workspace_neutral":
        if scope.get("indexes") or scope.get("sourcetypes") or "index=" in lower or "sourcetype=" in lower:
            errors.append("neutral_scope")
    elif scope.get("mode") == "workspace_bound":
        for index in scope.get("indexes", []):
            if f"index={index}" not in query:
                errors.append("bound_index")
        for sourcetype in scope.get("sourcetypes", []):
            if f"sourcetype={sourcetype}" not in query:
                errors.append("bound_sourcetype")
    else:
        errors.append("scope_mode")
    oracle = case["oracle"]
    for term in oracle.get("required_terms", []):
        if term.casefold() not in lower:
            errors.append(f"oracle_term:{term}")
    if oracle.get("required_commands") != commands:
        errors.append("oracle_commands")
    if oracle.get("required_outputs") != outputs:
        errors.append("oracle_outputs")
    return sorted(set(errors))


def validate_surface(cases: list[dict[str, Any]]) -> dict[str, Any]:
    errors = {case.get("id", f"row-{idx}"): validate_case(case) for idx, case in enumerate(cases)}
    errors = {key: value for key, value in errors.items() if value}
    ids = [str(case.get("id", "")) for case in cases]
    if len(ids) != len(set(ids)):
        errors["$surface"] = ["duplicate_case_ids"]
    families = Counter(str(case.get("family", "")) for case in cases)
    splits = Counter(str(case.get("split", "")) for case in cases)
    workspace_modes = Counter(str(case.get("environment_scope", {}).get("mode", "")) for case in cases)
    if len(cases) != 72:
        errors.setdefault("$surface", []).append("case_count")
    if families != Counter({family: 6 for family in FAMILY_IDS}):
        errors.setdefault("$surface", []).append("family_counts")
    if splits != Counter({"dev": 48, "confirmation": 24}):
        errors.setdefault("$surface", []).append("split_counts")
    if workspace_modes != Counter({"workspace_neutral": 36, "workspace_bound": 36}):
        errors.setdefault("$surface", []).append("workspace_mode_counts")
    return {
        "passed": not errors,
        "case_count": len(cases),
        "family_counts": dict(sorted(families.items())),
        "split_counts": dict(sorted(splits.items())),
        "workspace_mode_counts": dict(sorted(workspace_modes.items())),
        "stage_count_distribution": dict(sorted(Counter(case["composition"]["stage_count"] for case in cases).items())),
        "errors": errors,
    }


def score_candidate_local(candidate: dict[str, Any], case: dict[str, Any]) -> tuple[int, list[str]]:
    """Bounded local oracle; deterministic and intentionally capped at 100."""
    query = str(candidate.get("query", "")).strip()
    lower = query.casefold()
    reference = case["reference"]
    oracle = case["oracle"]
    notes: list[str] = []
    score = 0
    if lower.startswith("search "):
        score += 10
    else:
        notes.append("search_prefix")
    forbidden = [item for item in oracle["forbidden_fragments"] if item in lower]
    if not forbidden:
        score += 10
    else:
        notes.append("forbidden_fragments")
    required_terms = oracle["required_terms"]
    term_hits = sum(1 for item in required_terms if item.casefold() in lower)
    score += round(25 * term_hits / max(1, len(required_terms)))
    if term_hits != len(required_terms):
        notes.append(f"required_terms:{term_hits}/{len(required_terms)}")
    required_commands = oracle["required_commands"]
    actual_commands = spl_commands(query)
    command_hits = sum(1 for idx, cmd in enumerate(required_commands) if idx < len(actual_commands) and actual_commands[idx] == cmd)
    score += round(20 * command_hits / max(1, len(required_commands)))
    if actual_commands != required_commands:
        notes.append("command_sequence")
    scope_terms = [f"index={x}" for x in oracle["required_scope"]["indexes"]] + [
        f"sourcetype={x}" for x in oracle["required_scope"]["sourcetypes"]
    ]
    if all(item.casefold() in lower for item in scope_terms):
        score += 10
    else:
        notes.append("scope")
    if (
        str(candidate.get("earliest_time", "")) == str(reference["earliest_time"])
        and str(candidate.get("latest_time", "")).casefold().replace("()", "") == "now"
    ):
        score += 10
    else:
        notes.append("time_bounds")
    try:
        row_limit = int(candidate.get("row_limit", 0))
    except (TypeError, ValueError):
        row_limit = 0
    if 1 <= row_limit <= int(oracle["bounded_checks"]["max_row_limit"]):
        score += 10
    else:
        notes.append("row_limit")
    outputs = _table_outputs(query.split("|")[-1].strip())
    if outputs == oracle["required_outputs"]:
        score += 10
    else:
        notes.append("final_outputs")
    if len(case["composition"]["grain_transitions"]) >= 2:
        score += 5
    return max(0, min(100, score)), notes


def writer_score_adapter(case: dict[str, Any]) -> dict[str, Any]:
    """Return the exact case shape accepted by evaluate_spl_writer_models.score_candidate."""
    return dict(case["scoring"]["writer_score_case"])


def _iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                value = json.loads(line)
                if isinstance(value, dict):
                    yield value


def _source_fingerprints() -> tuple[dict[str, dict[str, set[str]]], dict[str, Any]]:
    dimensions = ("exact_nl", "normalized_nl", "exact_spl", "normalized_spl", "structural_spl")
    fingerprints: dict[str, dict[str, set[str]]] = {
        name: {dimension: set() for dimension in dimensions}
        for name in ("public_writer_bakeoff_48", "v1_1_train", "v1_1_dev")
    }
    source_metadata: dict[str, Any] = {}

    public_data = json.loads(PUBLIC_WRITER_PATH.read_text(encoding="utf-8"))
    public_cases = public_data.get("cases", []) if isinstance(public_data, dict) else public_data
    for item in public_cases:
        nl = str(item.get("question", ""))
        spl = str(item.get("oracle", {}).get("reference_validation_query", ""))
        if nl:
            fingerprints["public_writer_bakeoff_48"]["exact_nl"].add(sha256_text(nl))
            fingerprints["public_writer_bakeoff_48"]["normalized_nl"].add(sha256_text(normalize_nl(nl)))
        if spl:
            fingerprints["public_writer_bakeoff_48"]["exact_spl"].add(sha256_text(spl))
            fingerprints["public_writer_bakeoff_48"]["normalized_spl"].add(sha256_text(normalize_spl(spl)))
            fingerprints["public_writer_bakeoff_48"]["structural_spl"].add(structural_spl_signature(spl))
    source_metadata["public_writer_bakeoff_48"] = {
        "path": str(PUBLIC_WRITER_PATH.relative_to(PROJECT_ROOT)),
        "record_count": len(public_cases),
        "sha256": sha256_file(PUBLIC_WRITER_PATH),
    }

    for source_name, path in (("v1_1_train", V11_TRAIN_PATH), ("v1_1_dev", V11_DEV_PATH)):
        count = 0
        for item in _iter_jsonl(path):
            count += 1
            nl = str(item.get("natural_language", ""))
            spl = str(item.get("target_spl", ""))
            stored = item.get("dedupe_fingerprint", {})
            fingerprints[source_name]["exact_nl"].add(str(stored.get("exact_nl_sha256") or sha256_text(nl)))
            fingerprints[source_name]["normalized_nl"].add(str(stored.get("normalized_nl_sha256") or sha256_text(normalize_nl(nl))))
            fingerprints[source_name]["exact_spl"].add(str(stored.get("exact_spl_sha256") or sha256_text(spl)))
            fingerprints[source_name]["normalized_spl"].add(str(stored.get("normalized_spl_sha256") or sha256_text(normalize_spl(spl))))
            fingerprints[source_name]["structural_spl"].add(str(stored.get("structural_spl_signature") or structural_spl_signature(spl)))
        source_metadata[source_name] = {
            "path": str(path.relative_to(PROJECT_ROOT)),
            "record_count": count,
            "sha256": sha256_file(path),
        }
    return fingerprints, source_metadata


def contamination_report(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare fingerprints after independent truth generation; never expose source text."""
    source_fingerprints, source_metadata = _source_fingerprints()
    collisions: list[dict[str, str]] = []
    dimensions = {
        "exact_nl": lambda item: sha256_text(item["question"]),
        "normalized_nl": lambda item: sha256_text(normalize_nl(item["question"])),
        "exact_spl": lambda item: sha256_text(item["reference"]["query"]),
        "normalized_spl": lambda item: sha256_text(normalize_spl(item["reference"]["query"])),
        "structural_spl": lambda item: structural_spl_signature(item["reference"]["query"]),
    }
    matrix: dict[str, dict[str, int]] = {}
    for source_name, source_values in source_fingerprints.items():
        matrix[source_name] = {}
        for dimension, fingerprint in dimensions.items():
            hits = [item["id"] for item in cases if fingerprint(item) in source_values[dimension]]
            matrix[source_name][dimension] = len(hits)
            collisions.extend({"case_id": case_id, "source": source_name, "dimension": dimension} for case_id in hits)
    internal: dict[str, int] = {}
    for dimension, fingerprint in dimensions.items():
        values = [fingerprint(item) for item in cases]
        internal[dimension] = len(values) - len(set(values))
    return {
        "version": "advanced-composition-contamination-v1",
        "status": "PASS" if not collisions else "FAIL",
        "compared_after_independent_generation": True,
        "comparison_dimensions": list(dimensions),
        "source_artifacts": source_metadata,
        "collision_matrix": matrix,
        "collision_count": len(collisions),
        "collisions": collisions,
        "internal_duplicate_counts": internal,
        "structural_signature_version": STRUCTURAL_SIGNATURE_VERSION,
    }


def training_exclusion_metadata() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "access_classification": ACCESS_CLASSIFICATION,
        "public": True,
        "evaluation_only": True,
        "training_eligible": False,
        "code": TRAINING_EXCLUSION_CODE,
        "prohibition": "Do not use any case, prompt, reference SPL, oracle, or derived paraphrase for model training or retrieval training.",
        "excluded_uses": [
            "pretraining", "continued_pretraining", "fine_tuning", "instruction_tuning",
            "preference_training", "distillation", "retrieval_training", "synthetic_training_derivation",
        ],
        "allowed_uses": ["development_evaluation", "regression_evaluation", "confirmation_evaluation"],
        "split_policy": {
            "dev": "Public development evaluation only; never training.",
            "confirmation": "Public confirmation evaluation only; never training, prompt tuning, or model selection training.",
        },
    }


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    path.write_text("".join(canonical_json(row) + "\n" for row in rows), encoding="utf-8")


def build_surface(output_dir: Path = OUTPUT_DIR) -> dict[str, Any]:
    cases = build_cases()
    validation = validate_surface(cases)
    if not validation["passed"]:
        raise ValueError(f"surface validation failed: {canonical_json(validation['errors'])}")
    report = contamination_report(cases)
    if report["status"] != "PASS":
        raise ValueError(f"contamination detected: {canonical_json(report['collisions'])}")

    output_dir.mkdir(parents=True, exist_ok=True)
    dev = [item for item in cases if item["split"] == "dev"]
    confirmation = [item for item in cases if item["split"] == "confirmation"]
    paths = {
        "dev": output_dir / "dev.jsonl",
        "confirmation": output_dir / "confirmation.jsonl",
        "schema": output_dir / "schema.json",
        "contamination": output_dir / "contamination_report.json",
        "training_exclusion": output_dir / "training_exclusion.json",
        "validation": output_dir / "validation_report.json",
    }
    _write_jsonl(paths["dev"], dev)
    _write_jsonl(paths["confirmation"], confirmation)
    _write_json(paths["schema"], CASE_SCHEMA)
    _write_json(paths["contamination"], report)
    _write_json(paths["training_exclusion"], training_exclusion_metadata())
    _write_json(paths["validation"], validation)

    artifact_hashes = {
        str(path.relative_to(output_dir)): sha256_file(path)
        for path in paths.values()
    }
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "builder_version": BUILDER_VERSION,
        "surface_id": "advanced-composition-v1-public-evaluation",
        "access_classification": ACCESS_CLASSIFICATION,
        "public": True,
        "non_protected": True,
        "evaluation_only": True,
        "training_eligible": False,
        "training_exclusion_code": TRAINING_EXCLUSION_CODE,
        "authorship": {
            "method": "DETERMINISTIC_CODE_TEMPLATES_NO_LLM",
            "gold_truth_llm_calls": 0,
            "independently_authored_before_contamination_comparison": True,
        },
        "counts": validation,
        "family_count": len(FAMILY_IDS),
        "cases_per_family": 6,
        "artifact_sha256": artifact_hashes,
        "source_artifact_sha256": {
            key: value["sha256"] for key, value in report["source_artifacts"].items()
        },
        "contamination_status": report["status"],
        "parser_validation": "REQUIRED_SEPARATE_REAL_SPLUNK_PARSE_ONLY_RUN",
    }
    manifest_path = output_dir / "manifest.json"
    _write_json(manifest_path, manifest)
    hashes = {**artifact_hashes, "manifest.json": sha256_file(manifest_path)}
    sums_path = output_dir / "SHA256SUMS"
    sums_path.write_text("".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items())), encoding="utf-8")
    return {
        "output_dir": str(output_dir),
        "manifest_sha256": hashes["manifest.json"],
        "sha256sums_sha256": sha256_file(sums_path),
        "validation": validation,
        "contamination": report,
        "artifact_sha256": hashes,
    }


def load_generated_cases(output_dir: Path = OUTPUT_DIR) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name in ("dev.jsonl", "confirmation.jsonl"):
        rows.extend(_iter_jsonl(output_dir / name))
    return rows
