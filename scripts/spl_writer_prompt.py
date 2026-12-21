#!/usr/bin/env python3
"""Shared SPL writer prompts with intent-matched few-shot gold examples.

Used by LangGraph writer/repair nodes and model-spl-eval so the small local
model learns structure from canonical templates instead of being bypassed.
"""

from __future__ import annotations

import json
import hashlib
import re
from typing import Any

from minimal_question_to_answer import map_question_to_template, template_to_query_args
from query_templates import TEMPLATES, QueryTemplate
from spl_query_schema import constrained_mode_enabled, constrained_writer_schema_hint
from spl_requirement_identifiers import REQUIREMENT_IDENTIFIER_GUIDANCE

WRITER_COMPOSITION_RULES = (
    "SPL composition rules (mandatory):\n"
    "1. tool_args.query MUST start with 'search ' (never bare SPL).\n"
    "2. Put earliest_time and latest_time in tool_args — NOT inside query text.\n"
    "2a. Preserve an explicit question time range; when none is stated, use earliest_time=-7d and latest_time=now.\n"
    "3. Bind indexes and sourcetypes from canonical_template_query and resolved_domain_hints.\n"
    "4. Do not invent indexes, sourcetypes, or fields absent from hints/canonical.\n"
    "5. Prefer | stats, | timechart, or | table matching the canonical ending command.\n"
    "6. Read-only only: no delete, outputlookup, sendemail, collect, or map.\n"
    "7. row_limit must be 1–200.\n"
    "8. For cross-platform auth intents, preserve Linux and Windows branches with | append [ search ... ].\n"
    "9. Never mix Windows EventCode=4625 with Linux-only sourcetypes like linux_secure.\n"
    "10. Always quote sourcetypes: sourcetype=\"name\" — never bare sourcetype=name) inside OR groups.\n"
    "11. field_strategy supplies scoped facts and bindings beneath the original request: use trusted native fields first, "
    "and coalesce aliases only for requested conceptual roles, never explicit literal measure inputs; "
    "then spath for structured JSON, and rex only as the stated fallback.\n"
    "12. When field_strategy.forbid_unnecessary_extraction is true, do not rex fields listed as trusted native.\n"
    "13. For Apache questions, preserve every required_output_role from the question profile in the final stats/table "
    "and include an actual where/search predicate when suspicious criteria are required.\n"
    "14. Return strict JSON only — no markdown fences or prose."
)

AGGREGATION_GUIDANCE = (
    "SPL stats count is valid and counts events without a field argument. count(field) counts "
    "non-null field occurrences; dc(field) counts distinct values. Do not substitute these operations. "
    "Fields after BY are already output columns; do not add a values() aggregate merely to output them, "
    "or reuse a grouping field name as an aggregate alias. "
    "In plain stats field arguments use bare or double-quoted field names. Inside eval expressions, "
    "special field names such as dotted names use single quotes. These quoting contexts are not interchangeable."
)

WRITER_AUTHORITY_RULES = (
    "Authoritative writer contract (mandatory):\n"
    "1. Authority order: original user question and immutable analyst requirements; verified environment "
    "facts and field bindings. A validated typed AnalyticalPlan is advisory. Optional context and examples "
    "are syntax guidance only and MUST NOT override authoritative state.\n"
    "2. For splunk_run_query, tool_args.query is REQUIRED: a non-empty, complete, executable SPL query with "
    "the approved search scope and requested operation; only typed Regex SME sentinels described below may remain unresolved.\n"
    "3. Event searches begin with search; a supported read-only generating command may begin with |.\n"
    "4. Preserve the exact required aggregate function and its input field when one is required: "
    "values is not list; min is not earliest; max is not latest; first is not earliest; last is not latest.\n"
    "5. Preserve every required grouping dimension; do not drop, replace, or invent grouping fields.\n"
    "6. Use the approved environment dataset scope exactly; do not invent, replace, or guess scope.\n"
    "6a. EXPLICIT DATASET LOCKS ARE AUTHORITATIVE: preserve every analyst-locked index and sourcetype exactly; never add alternatives, OR in another dataset, wildcard, or substitute from RAG/environment hints.\n"
    "7. Produce every required output field, including grouping fields and aggregate aliases.\n"
    "7a. A semantic_role names a concept, not a literal SPL field; resolve it only through verified native "
    "field bindings. Never emit a conceptual role name as a field merely because it appears in the contract.\n"
    f"{REQUIREMENT_IDENTIFIER_GUIDANCE}\n"
    "7b. Put the question's time bounds only in tool_args.earliest_time/latest_time; do not add earliest/latest "
    "inside SPL. ISO API timestamps are not interchangeable with inline SPL time syntax.\n"
    "8. Emit only the production-native structured response, with one query in tool_args.query; no legacy "
    "top-level query, Markdown fences, preamble, or postamble."
)

COMPACT_WRITER_AUTHORITY_RULES = (
    "Authoritative writer contract: original question, immutable analyst requirements, and verified environment facts and field bindings. "
    "A validated typed AnalyticalPlan is advisory. Examples/context MUST NOT override authoritative state. "
    "tool_args.query is REQUIRED: a non-empty, complete, executable SPL query; typed Regex SME slots are the only exception. "
    "Event searches begin with search; read-only generating commands may begin with |. "
    "Preserve the exact required aggregate function and its input field when one is required: "
    "values is not list; min is not earliest; max is not latest; first is not earliest; last is not latest. "
    "Preserve every required grouping dimension. Use the approved environment dataset scope exactly; "
    "analyst index/sourcetype locks forbid additions, wildcards, alternatives, or replacements from RAG. "
    "Produce every required output field, including grouping fields and aliases. "
    "Resolve semantic_role concepts through verified native field bindings; do not use conceptual names as literal fields. "
    f"{REQUIREMENT_IDENTIFIER_GUIDANCE} "
    "Use tool_args.earliest_time/latest_time for question time bounds, never inline SPL time. "
    "Return the production-native structured response: one tool_args.query, no legacy top-level query, "
    "Markdown fences, preamble, or postamble."
)

WRITER_OUTPUT_SCHEMA = (
    "Return strict JSON with keys: selected_tool, tool_args, confidence, reason, caveats.\n"
    "When selected_tool is splunk_run_query, tool_args must include: "
    "query, earliest_time, latest_time, row_limit. "
    "When rex extraction is required, add top-level regex_requirements and delegate its pattern to Regex SME. "
    "Own rex placement, input field, output captures and types, downstream casts/field flow and all analytics. "
    "Do not generate regex payloads. Use exact double-quoted sentinels in pipeline order: "
    "rex field=_raw \"__LEGION_REX_SLOT_rx0__\", then rx1, etc. Never use an empty pattern. "
    "Each regex_requirements entry has exactly: version=\"1.0\", slot_id=\"rx0\", command=\"rex\", "
    "input_field=\"_raw\", requested_captures=[{\"field\":\"latency\",\"type\":\"number\"}], "
    "intent (brief extraction purpose), missing_policy=\"NULL\", malformed_policy=\"NULL\", "
    "row_retention_policy=\"KEEP_EVENT_WITH_NULL\". Capture types: string, number, integer, boolean. "
    "Representative evidence is injected by the controller; do not invent examples. "
    "Use scalar rex (max_match=1); unsupported extraction forms must be reported as insufficient grounding. "
    "Use deterministic spath for grounded JSON paths; spath never uses Regex SME. "
    "Omit regex_requirements or use [] when no rex is needed."
)

COMPACT_WRITER_OUTPUT_SCHEMA = (
    "Return JSON:selected_tool,tool_args{query,earliest_time,latest_time,row_limit},confidence,reason,caveats. "
    'For rex use "__LEGION_REX_SLOT_rx0__" (then rx1) instead of patterns; add '
    'regex_requirements:[{"version":"1.0","slot_id":"rx0","input_field":"_raw",'
    '"requested_captures":[{"field":"latency","type":"number"}],"intent":"extract latency"}]. '
    "Types:string|number|integer|boolean. Controller supplies rex/NULL/KEEP_EVENT_WITH_NULL policies. "
    "Own placement/casts/analytics. Grounded JSON uses spath. No rex:omit regex_requirements."
)

RAW_RECORD_SEARCH_GUIDANCE = (
    "Required literal syntax: raw_search_term is an event-population filter: put its exact literal "
    "in double quotes as an unfielded term in the initial search. It does not request a capture, "
    "field derivation, rex, or regex matching; do not replace it with a guessed native field. "
    "record_limit is an explicit first-N raw-record requirement. When present, a terminal | head N "
    "or | head limit=N may implement that exact positive integer; never use head - N or head -N. "
    "The transport row_limit alone does not authorize head, truncate analytical groups, or change "
    "the requested population. Preserve all original source/filter/time requirements."
)

COMPACT_LITERAL_KIND_GUIDANCE = (
    "raw_search_term is an event-population filter; do not replace it with a guessed native field. "
    "record_limit is an explicit first-N raw-record requirement. Preserve literals/source/time; "
    "row_limit alone never authorizes head or group truncation."
)

RAW_RECORD_OUTPUT_SCHEMA = (
    "Return strict JSON with selected_tool, tool_args{query,earliest_time,latest_time,row_limit}, "
    "confidence, reason, caveats. This verified raw-record-only contract needs no field extraction: "
    "omit regex_requirements. Regex payloads remain owned by Regex SME; do not invent them."
)

RECORD_RESULT_GUIDANCE = (
    "The immutable result_shape requirement is records: return matching event rows, not an aggregate count "
    "or grouped summary. No grouping requested does not mean count. Do not insert stats count, timechart, "
    "or another event-collapsing command. Keep the verified predicates, exact source scope and time bounds. "
    "Use only requested or verified fields for any table presentation. This shape requirement grants no "
    "dataset, field, extraction, or execution authority."
)


def record_result_prompt_context(question, raw_contract):
    from analyst_requirements import parse_analyst_requirement_contract
    contract = parse_analyst_requirement_contract(raw_contract)
    if (contract is None or contract.population_authority.question_sha256 != hashlib.sha256(question.encode()).hexdigest()
            or [(item.kind, item.value) for item in contract.required_literals if item.required and item.kind == 'result_shape']
                != [('result_shape', 'records')]):
        return None
    return {'kind': 'records', 'source': 'immutable_analyst_requirement_contract', 'guidance': RECORD_RESULT_GUIDANCE}


def raw_record_prompt_context(question, raw_contract, field_strategy):
    """Explain an ingest-bound raw-only request; never grant query authority.

    Missing or contrary extraction evidence keeps the full existing specialist
    instructions. A fallback kind is not evidence that extraction is required.
    """
    from analyst_requirements import parse_analyst_requirement_contract
    from intent_scope import raw_record_request

    contract = parse_analyst_requirement_contract(raw_contract)
    request = raw_record_request(question)
    strategy = field_strategy if isinstance(field_strategy, dict) else {}
    if (contract is None or not request or not request['supported']
            or contract.population_authority.question_sha256 != hashlib.sha256(question.encode()).hexdigest()
            or contract.population_authority.unresolved_population_terms or not contract.time.supported
            or any((contract.predicates, contract.predicate_groups, contract.measures, contract.dimensions,
                    contract.derivations, contract.ranking, contract.thresholds, contract.required_outputs,
                    contract.output_projection, contract.ratio_intents, contract.multi_dataset_intents))
            or strategy.get('raw_parse_required') is not False or strategy.get('roles') != {}
            or strategy.get('fallback_extractions') != []):
        return None
    expected = [('raw_search_term', request['literal'])]
    if request['limit'] is not None:
        expected.append(('record_limit', str(request['limit'])))
    literals = [(item.kind, item.value) for item in contract.required_literals if item.required]
    population = [item for item in contract.population_authority.predicates if item.operator == 'search_term']
    if (sorted(literals) != sorted(expected) or len(population) != 1
            or (population[0].field, population[0].value, population[0].authority)
                != ('_raw', request['literal'], 'USER_EXPLICIT_RAW_SEARCH')):
        return None
    return {'literal': request['literal'], 'record_limit': request['limit'],
            'extraction_required': False, 'guidance': RAW_RECORD_SEARCH_GUIDANCE,
            'authority': 'Original immutable contract; this syntax guidance grants no execution authority.'}

REPAIR_OUTPUT_SCHEMA = (
    "Return strict JSON with keys: query, earliest_time, latest_time, row_limit, repair_reason."
)

ANALYTICAL_PLAN_OUTPUT_SCHEMA = (
    "For splunk_run_query, analytical_plan is a mandatory top-level key and must use this exact shape: "
    '{"version":"1.3","datasets":[{"index":"name-or-*","sourcetype":"optional",'
    '"platform":"optional","filters":[{"field":"name","operator":"eq|neq|lt|lte|gt|gte|in|not_in|'
    'exists|not_exists|contains|prefix|suffix","value":"literal"}]}],'
    '"normalizations":[{"output":"canonical_field","kind":"native|coalesce|rex|spath",'
    '"fields":["trusted_field"],"source_field":"_raw","pattern":"","path":""}],'
    '"semantics":{"domains":[],"activities":[],"qualifiers":[],"relationships":[],'
    '"assumptions":[],"confidence":0.0},'
    '"analysis":{"dimensions":[],"measures":[{"name":"events","function":"count|dc|sum|avg|min|max|'
    'values|list|earliest|latest|first|last","field":"required_except_count",'
    '"condition":{"field":"canonical_field","operator":"eq|neq|lt|lte|gt|gte|in|not_in|'
    'exists|not_exists|contains|prefix|suffix","value":"literal"}|null}],'
    '"pre_aggregation_predicates":[],"post_aggregation_predicates":[],'
    '"time_bin":{"field":"_time","span":"5m","alias":"time_bucket"}|null,'
    '"ratios":[{"name":"error_pct","numerator":"error_events","denominator":"total_events",'
    '"scale":100,"zero_policy":"null|zero"}],'
    '"intersections":[{"name":"shared_values","fields":["left_values","right_values"]}],'
    '"ranking":[{"field":"events","direction":"asc|desc","limit":10}],'
    '"output_fields":[],"unresolved_requirements":[]},"execution":{"earliest":"-7d","latest":"now","row_limit":100,'
    '"materialization":"bounded"}}. '
    "Use only literals stated in the question or supplied context. Words naming output functions such as "
    "'counts' or 'values' are not filter literals. Explicit question index/sourcetype locks are immutable. "
    "Use function dc for cardinality/distinct/unique counts; never emit a function named cardinality. "
    "Dataset index and sourcetype are separate values, never an index/sourcetype combined string. "
    "Every ratio numerator and denominator must exactly name an earlier measure. Every ranking and output "
    "field must exactly name a dimension, measure, intersection, ratio, or time-bin alias declared in the plan. "
    "Leave pre_aggregation_predicates empty in planner output; deterministic field binding moves verified "
    "semantic predicates there only when a normalization must run before filtering. "
    "When required evidence is unavailable, unresolved_requirements entries use semantic_role, required=true, "
    "and a bounded reason; required unresolved entries prevent compilation and execution. "
    "Ranking limits and execution row_limit must be integers from 1 through 200. "
    "Treat question_shape_hints as an analytical-structure preservation contract: carry forward every requested grouping dimension, "
    "conditional measure, collected values/list measure, intersection/overlap, ratio, time bin, ranking, "
    "threshold, and output field. semantic_dimensions are concepts to bind, not mandatory output-column names. "
    "advisory_alias_hints and advisory_name_hint are diagnostic suggestions with no output naming authority. "
    "When output_name_authority is analyst_exact_projection, use output_fields exactly, preserving spelling and case. "
    "Choose declared dimension/measure/time-bin names to honor those aliases; preserve operation functions, source "
    "fields, and ratio/intersection references. Never replace a requested alias with a semantic role or suggested name. "
    "If the question does not establish which aliases belong to which operations, declare that ambiguity rather than guessing. "
    "Do not collapse a multi-operation request into a plain count or a single "
    "dimension. A phrase such as collect/retain observed values plus both/overlap requires values/list "
    "measures and an intersections entry; a percentage/share/rate requires a ratio over declared measures. "
    "A minimal valid analysis always has at least one measure or output field. Example: "
    '{"analytical_plan":{"version":"1.3","datasets":[{"index":"web","sourcetype":"access_combined",'
    '"platform":"web","filters":[]}],"normalizations":[{"output":"src_ip","kind":"native",'
    '"fields":["clientip"],"source_field":"_raw","pattern":"","path":""}],'
    '"semantics":{"domains":["web"],"activities":["http_activity"],"qualifiers":[],'
    '"relationships":[],"assumptions":[],"confidence":0.9},'
    '"analysis":{"dimensions":["src_ip"],"measures":[{"name":"events","function":"count",'
    '"field":"","condition":null}],"pre_aggregation_predicates":[],'
    '"post_aggregation_predicates":[],"time_bin":null,"ratios":[],'
    '"intersections":[],"ranking":[{"field":"events","direction":"desc","limit":10}],'
    '"output_fields":["src_ip","events"]},"execution":{"earliest":"-7d","latest":"now",'
    '"row_limit":100,"materialization":"bounded"}}}.'
)


def build_analytical_planner_system_prompt(base_prompt: str) -> str:
    """Extend the legacy planner contract with optional typed analytical output."""
    return "\n\n".join(
        [
            base_prompt,
            "On the typed primary path, plan analytical operations; do not write free-form SPL. "
            "The analytical_plan key is required for every splunk_run_query response.",
            "Reason over all domains, activities, asset qualifiers, and relationships before selecting an intent. "
            "Populate analytical_plan.semantics with that interpretation. A cross-domain question may require "
            "multiple dataset branches and an explicit relationship; do not collapse it to the first matching template.",
            "question_shape_hints is deterministic structural guidance. Preserve its analytical operations, "
            "but semantic_dimensions and advisory aliases describe concepts, not required output names. "
            "Explicit analyst output_fields govern projection spelling and case. Keep alias references internally consistent.",
            "analyst_requirement_contract is authoritative. Preserve every required predicate, measure, "
            "dimension, output, and dataset lock. If a semantic role cannot be bound, declare it in "
            "analysis.unresolved_requirements instead of deleting or broadening the requirement.",
            "Copy each required contract predicate semantic_role exactly into datasets.filters.semantic_role and its "
            "literal into filters.value; omit filters.field for that predicate because semantic binding will replace "
            "the role later. Never emit both field and semantic_role, and never substitute _raw "
            "or a plausible field name. Each dataset uses one index and optional singular sourcetype string; "
            "never emit sourcetypes arrays or comma-joined dataset values. Array-valued analysis members such "
            "as ranking and unresolved_requirements must be [] when empty, not null.",
            ANALYTICAL_PLAN_OUTPUT_SCHEMA,
        ]
    )


def build_query_planner_system_prompt(*, include_domain_fields: bool = False) -> str:
    """Authoritative compact system contract for the typed query planner."""
    from question_intelligence import describe_supported_time_windows

    base = (
        "Plan read-only Splunk investigations. Delegate SPL generation to the writer. "
        "Allowed tools: splunk_run_query, splunk_get_indexes, splunk_get_metadata, splunk_get_info. "
        "Event questions such as failed logins require splunk_run_query. "
        "splunk_get_metadata inventories hosts/sources/sourcetypes; splunk_get_indexes lists indexes; "
        "splunk_get_info describes the server. These cannot prove event occurrence. "
        "Discovery must lead to event search. Use supplied event_investigation_scope; "
        "never substitute sample data or index=*. "
        "Never invent indexes, sourcetypes, or fields; use exact supplied evidence. Preserve explicit dataset and time locks. "
        f"{describe_supported_time_windows()} "
        "Return strict JSON keys: intent, intent_summary, selected_tool, search_strategy_summary, likely_indexes, "
        "likely_sourcetypes, likely_fields, constraints, tool_args, confidence, reason, caveats, analytical_plan"
        f"{', domain_field_choices' if include_domain_fields else ''}. "
        "For splunk_run_query, tool_args may contain only earliest_time, latest_time, and row_limit; no query text."
    )
    if include_domain_fields:
        from planner_domain_fields import INSTRUCTION
        base += INSTRUCTION
    return build_analytical_planner_system_prompt(base)


def build_analytical_plan_repair_system_prompt() -> str:
    """Prompt for the one allowed structured plan repair attempt."""
    return "\n\n".join(
        [
            "You repair a typed read-only Splunk AnalyticalPlan. Return strict JSON with the single key "
            "analytical_plan. Do not return SPL, prose, or a changed dataset lock. Correct only the supplied "
            "schema/contract errors and preserve requested analytical structure. Restore any missing "
            "conditional measures, value collections, intersections, ratios, time bins, comparisons, "
            "rankings, thresholds, and output fields indicated by question_shape_hints.",
            "The supplied analyst_requirement_contract is immutable. Never remove one of its required "
            "elements. First try a native event predicate, verified normalization, or explicit multi-dataset "
            "relationship; declare an unresolved required semantic role only after those bounded options fail.",
            ANALYTICAL_PLAN_OUTPUT_SCHEMA,
        ]
    )


def _truncate_query(query: str, *, max_len: int = 520) -> str:
    """Keep an optional query whole or omit it; never fabricate executable SPL.

    The historical name is retained for callers. Whitespace inside literals is
    meaningful, and an ellipsis is not a valid way to shorten an SPL example.
    """
    text = str(query or "").strip()
    return text if len(text) <= max_len else ""


def _template_few_shot(template: QueryTemplate, question: str, *, max_query_len: int = 520) -> dict[str, Any]:
    args = template_to_query_args(template, question)
    return {
        "intent": template.intent,
        "question": question,
        "selected_tool": "splunk_run_query",
        "tool_args": {
            "query": _truncate_query(str(args.get("query", "")), max_len=max_query_len),
            "earliest_time": str(args.get("earliest_time", template.earliest_time)),
            "latest_time": str(args.get("latest_time", template.latest_time)),
            "row_limit": int(args.get("row_limit", template.row_limit)),
        },
    }


def _intent_templates(intent: str) -> list[QueryTemplate]:
    intent_l = str(intent or "").strip().lower()
    if not intent_l:
        return []
    exact = [t for t in TEMPLATES if t.intent == intent_l]
    if exact:
        return exact
    return [t for t in TEMPLATES if intent_l in t.intent or t.intent in intent_l]


def _example_question_for_template(template: QueryTemplate) -> str:
    if template.keywords:
        kw = template.keywords[0].replace("_", " ")
        return f"Investigate {kw} in the last 24 hours."
    return f"Run a read-only {template.intent.replace('_', ' ')} search."


def few_shot_examples_for_intent(intent: str, *, max_examples: int = 2) -> list[dict[str, Any]]:
    """Return compact gold writer examples for the requested intent."""
    intent_l = str(intent or "").strip().lower()
    if max_examples <= 0:
        return []
    chosen: list[QueryTemplate] = []
    for template in _intent_templates(intent_l):
        if template not in chosen:
            chosen.append(template)
        if len(chosen) >= max_examples:
            break
    if not chosen and intent_l:
        mapped = map_question_to_template(intent_l.replace("_", " "))
        if mapped.intent not in {t.intent for t in chosen}:
            chosen.append(mapped)
    if len(chosen) < max_examples:
        for template in TEMPLATES:
            if template in chosen:
                continue
            if intent_l and any(tag in intent_l for tag in template.tags):
                chosen.append(template)
            if len(chosen) >= max_examples:
                break
    # Runtime syntax examples come from product templates, never benchmark
    # questions/reference answers or evaluator brief files.
    examples: list[dict[str, Any]] = []
    for template in chosen[: max(0, max_examples - len(examples))]:
        examples.append(
            _template_few_shot(template, _example_question_for_template(template), max_query_len=320)
        )
    return [example for example in examples if example.get("tool_args", {}).get("query")][:max_examples]


def format_few_shot_block(examples: list[dict[str, Any]]) -> str:
    examples = [example for example in examples if example.get("tool_args", {}).get("query")]
    if not examples:
        return ""
    lines = ["Few-shot gold examples (preserve structure; adapt filters only when the question requires it):"]
    for idx, example in enumerate(examples, start=1):
        lines.append(f"\nExample {idx} — intent={example.get('intent', '')}:")
        lines.append(f"Question: {example.get('question', '')}")
        lines.append("Output JSON:")
        lines.append(json.dumps(example, indent=2, ensure_ascii=False))
    return "\n".join(lines)


def _report_guidance(question, contract):
    """Prefer an explicit report over optional generic syntax examples."""
    if (not contract or not contract.output_projection or not question
            or contract.population_authority.question_sha256 != hashlib.sha256(question.encode()).hexdigest()):
        return ""
    from report_language import report_context
    facts = report_context(question, contract.output_projection)
    if not facts:
        return ""
    instructions = [
        "Follow the requested report in requirement_identifier_guide.report.",
        "Include both index and sourcetype when both are in the approved search scope.",
    ]
    source = facts.get("requested_source")
    if source:
        if source["kind"] == "field":
            instructions.append("Copy or rename the existing source field to the requested output before using the alias.")
        else:
            instructions.append("Use spath to extract the requested XML or JSON path from _raw into its output field. "
                                "Preserve path case and attribute syntax. A path is never a literal cell value.")
    if "output_rows" in facts:
        instructions.append("Keep one output row per requested event.")
        if contract.measures:
            instructions.append("Attach grouped totals to individual rows with eventstats when requested.")
    if "display_after_calculation" in facts:
        instructions.append("Apply the inclusion set before calculating. Apply the display restriction afterwards.")
    instructions.append("Finish with the requested ordering and exact output columns.")
    return " ".join(instructions)


def build_writer_system_prompt(
    *, intent: str = "", max_few_shots: int = 2, compact: bool = False,
    question: str = "", analyst_requirement_contract=None, field_strategy_output=None,
) -> str:
    raw_records = raw_record_prompt_context(question, analyst_requirement_contract, field_strategy_output)
    record_result = record_result_prompt_context(question, analyst_requirement_contract)
    from analyst_requirements import parse_analyst_requirement_contract
    contract = parse_analyst_requirement_contract(analyst_requirement_contract)
    literal_requirement = bool(contract and any(item.required and item.kind in {'raw_search_term', 'record_limit'}
                                              for item in contract.required_literals))
    report = "" if raw_records or record_result else _report_guidance(question, contract)
    if raw_records or record_result or report:
        max_few_shots = 0
    if compact:
        max_few_shots = min(max_few_shots, 1)
    examples = few_shot_examples_for_intent(intent, max_examples=max_few_shots)
    parts = [
        "You are the SPL writer in a guarded Splunk SOC workflow.",
        "Answer the original user question with executable read-only SPL, grounded in verified environment facts.",
    ]
    if not compact:
        parts.extend(
            [
                "Optimize for syntactic correctness, command ordering, and field/index binding.",
                "When canonical_template_query is supplied, treat it as the anchor shape.",
                "When resolved_domain_hints are supplied, bind indexes and sourcetypes to those domains only.",
                "Do not widen scope beyond the canonical template unless the question explicitly requires it.",
            ]
        )
    parts.extend(
        [
            COMPACT_WRITER_AUTHORITY_RULES if compact else WRITER_AUTHORITY_RULES,
            RECORD_RESULT_GUIDANCE if record_result else report or AGGREGATION_GUIDANCE,
            RAW_RECORD_SEARCH_GUIDANCE if not compact or literal_requirement else COMPACT_LITERAL_KIND_GUIDANCE,
            "Read-only SPL only; do not invent evidence." if compact else WRITER_COMPOSITION_RULES,
            RAW_RECORD_OUTPUT_SCHEMA if raw_records else
            COMPACT_WRITER_OUTPUT_SCHEMA if compact else WRITER_OUTPUT_SCHEMA,
        ]
    )
    if constrained_mode_enabled():
        parts.append(constrained_writer_schema_hint())
    few_shot = format_few_shot_block(examples)
    if few_shot:
        parts.append(few_shot)
    return "\n\n".join(parts)


def build_writer_user_payload(
    *,
    question: str,
    planner_output: dict[str, Any],
    canonical_template_query: str = "",
    resolved_domain_hints: dict[str, Any] | list[Any] | str | None = None,
    rag_context: str = "",
    field_bind_output: dict[str, Any] | None = None,
    field_strategy_output: dict[str, Any] | None = None,
    domain_knowledge_output: dict[str, Any] | None = None,
    analyst_requirement_contract: dict[str, Any] | None = None,
    result_collection_budget: dict[str, Any] | None = None,
    compact: bool = False,
    allow_template_fallback: bool = True,
) -> dict[str, Any]:
    from question_intelligence import infer_analytical_shape_hints
    from spl_planner_context import planner_shape_guidance
    from result_collection_budget import trusted_collection_limit
    from spl_prompt_packets import compact_field_bind, reconcile_planner_handoff
    planner_output = reconcile_planner_handoff(planner_output)
    if domain_knowledge_output and domain_knowledge_output.get("matched"):
        from spl_domain_knowledge import domain_guidance_scope_compatible
        if not domain_guidance_scope_compatible(question, str(domain_knowledge_output.get("query", ""))):
            domain_knowledge_output = None
    from spl_requirement_identifiers import requirement_identifier_guide
    identifier_guide = requirement_identifier_guide(analyst_requirement_contract or {}, question=question)
    if identifier_guide.get("population_boolean_context", {}).get("question_binding_verified"):
        from report_language import discovered_filter_hints
        candidates = discovered_filter_hints(question, field_bind_output)
        if candidates:
            identifier_guide["candidate_population_filters"] = candidates
    from analyst_requirements import compact_contract
    projection = compact_contract(analyst_requirement_contract or {}).get("output_projection", [])
    explicit_report = bool(projection and identifier_guide.get("report"))
    if explicit_report and planner_output.get("planner_authority") == "advisory_unvalidated":
        # Suppress a classifier guess only in the writer view. Never rewrite a
        # validated plan, an explicit query, a dataset binding or the planner.
        planner_output = {k: v for k, v in planner_output.items() if k != "intent"}
    if projection:
        from copy import deepcopy
        planner_output = deepcopy(planner_output)
        advisory_plan = planner_output.get("analytical_plan", {})
        if isinstance(advisory_plan, dict) and isinstance(advisory_plan.get("analysis"), dict):
            advisory_plan["analysis"]["output_fields"] = list(projection)
    from spl_requirement_identifiers import requirement_scoped_field_hints
    field_bind_output = requirement_scoped_field_hints(field_bind_output, analyst_requirement_contract or {})
    collection_limit = trusted_collection_limit(result_collection_budget)
    collection_context = ({"row_limit": collection_limit, "owner": "original_request_and_operator",
        "instruction": "Use this transport row_limit. It is not a request to insert head, truncate groups, or change the SPL population; preserve analytical ranking limits from the original question."}
        if collection_limit is not None else None)
    raw_records = raw_record_prompt_context(question, analyst_requirement_contract, field_strategy_output)
    record_result = record_result_prompt_context(question, analyst_requirement_contract)

    intent = str(planner_output.get("intent", "")).strip()
    if not canonical_template_query and allow_template_fallback and not explicit_report:
        mapped = map_question_to_template(question)
        if mapped.intent == intent or not intent:
            canonical_template_query = str(template_to_query_args(mapped, question).get("query", ""))
    if record_result:
        from query_templates import _split_pipeline
        def aggregate_context(query):
            return any(re.match(r'^(?:stats|tstats|chart|timechart|top|rare|mstats|geostats|contingency)\b', stage.strip(), re.I)
                       for stage in _split_pipeline(str(query)))
        if aggregate_context(canonical_template_query):
            canonical_template_query = ''  # Omit a contradictory optional hint; never rewrite executable SPL.
        if domain_knowledge_output and aggregate_context(domain_knowledge_output.get('query', '')):
            domain_knowledge_output = None
    if compact:
        from analyst_requirements import compact_contract
        from spl_prompt_packets import compact_planner_output

        plan = compact_planner_output(planner_output)
        payload = {
            "question": question,
            "approved_plan": plan,
            "planner_authority": "advisory; original question and verified facts take precedence",
            "resolved_domain_hints": resolved_domain_hints or {},
            "analyst_requirement_contract": compact_contract(analyst_requirement_contract or {}),
            "requirement_identifier_guide": identifier_guide,
        }
        if collection_context is not None:
            payload["result_collection_budget"] = collection_context
        contract_view = payload["analyst_requirement_contract"]
        if isinstance(contract_view, dict):
            payload["authoritative_requirements"] = {
                "dataset_locks": contract_view.get("dataset_locks", {}),
                "population": contract_view.get("population_authority", {}),
                "population_boolean_context_ref": "requirement_identifier_guide.population_boolean_context",
                "predicate_groups": contract_view.get("predicate_groups", []),
                "ranking": contract_view.get("ranking"),
                "required_outputs": contract_view.get("required_outputs", []),
                "required_literals": contract_view.get("required_literals", []),
                "measures": contract_view.get("measures", []),
                "grouping_requirements": identifier_guide["grouping_requirements"],
                "time": contract_view.get("time", {}),
                "explicit_predicates": contract_view.get("predicates", []),
                "derived_dimensions": contract_view.get("derivations", []),
                "source_field_presence_does_not_imply_grouping": True,
            }
        if raw_records:
            payload['raw_record_search'] = raw_records
        if record_result:
            payload['requested_result_shape'] = record_result
            payload['authoritative_requirements']['result_shape'] = 'records'
        if canonical_template_query:
            payload["canonical_template_query"] = _truncate_query(
                canonical_template_query,
                max_len=700,
            )
        compact_bindings = compact_field_bind(field_bind_output)
        if compact_bindings:
            payload["field_binding_context"] = compact_bindings
        if field_strategy_output:
            from spl_field_strategy import strategy_prompt_payload

            payload["field_strategy"] = strategy_prompt_payload(field_strategy_output)
        analysis = ((plan.get("analytical_plan") or {}).get("analysis") or {})
        if projection:
            payload["required_output_schema"] = list(projection)
        elif isinstance(analysis, dict) and analysis.get("output_fields"):
            payload["advisory_output_schema"] = analysis.get("output_fields")
        if rag_context:
            from spl_context_units import bounded_context_units
            payload["specialized_context"] = bounded_context_units(str(rag_context), 1_400)
        if domain_knowledge_output and domain_knowledge_output.get("matched"):
            payload["domain_knowledge"] = {
                "pattern_id": domain_knowledge_output.get("pattern_id"),
                "canonical_query": _truncate_query(str(domain_knowledge_output.get("query", "")), max_len=700),
                "anti_patterns": domain_knowledge_output.get("anti_patterns", [])[:1],
            }
        return payload

    payload: dict[str, Any] = {
        "question": question,
        "planner_output": planner_output,
        "question_shape_hints": planner_shape_guidance(infer_analytical_shape_hints(question), analyst_requirement_contract or {}),
        "canonical_template_query": _truncate_query(canonical_template_query, max_len=900),
        "resolved_domain_hints": resolved_domain_hints or {},
        "analyst_requirement_contract": analyst_requirement_contract or {},
        "requirement_identifier_guide": identifier_guide,
    }
    if projection:
        payload["required_output_schema"] = list(projection)
    if collection_context is not None:
        payload["result_collection_budget"] = collection_context
    if raw_records:
        payload['raw_record_search'] = raw_records
    if record_result:
        payload['requested_result_shape'] = record_result
    from apache_intent import apache_intent_profile

    apache_profile = apache_intent_profile(question)
    if apache_profile.get("intent"):
        payload["apache_intent_contract"] = apache_profile
    if rag_context:
        payload["rag_context"] = rag_context
    if field_bind_output:
        payload["field_binding_context"] = compact_field_bind(field_bind_output)
        payload["field_bind_output"] = field_bind_output
        if field_bind_output.get("index_expr"):
            payload["bound_index_expr"] = field_bind_output.get("index_expr")
        if field_bind_output.get("sourcetype"):
            payload["bound_sourcetype"] = field_bind_output.get("sourcetype")
        if field_bind_output.get("field_hints"):
            payload["bound_field_hints"] = field_bind_output.get("field_hints")
        if field_bind_output.get("coalesce_hints"):
            payload["coalesce_hints"] = field_bind_output.get("coalesce_hints")
        if field_bind_output.get("role_mappings"):
            payload["role_mappings"] = field_bind_output.get("role_mappings")
        if field_bind_output.get("raw_sample_snippet"):
            payload["raw_sample_snippet"] = str(field_bind_output.get("raw_sample_snippet", ""))[:400]
        if field_bind_output.get("interesting_field_examples"):
            payload["interesting_field_examples"] = field_bind_output.get("interesting_field_examples")
    if field_strategy_output:
        from spl_field_strategy import strategy_prompt_payload

        payload["field_strategy"] = strategy_prompt_payload(field_strategy_output)
    if domain_knowledge_output and domain_knowledge_output.get("matched"):
        payload["domain_knowledge"] = {
            "pattern_id": domain_knowledge_output.get("pattern_id"),
            "preferred_tool": domain_knowledge_output.get("preferred_tool"),
            "canonical_query": _truncate_query(str(domain_knowledge_output.get("query", "")), max_len=900),
            "guidance": domain_knowledge_output.get("explanation", ""),
            "anti_patterns": domain_knowledge_output.get("anti_patterns", [])[:4],
        }
        if str(domain_knowledge_output.get("context", "")).strip():
            from spl_context_units import bounded_context_units
            payload["domain_oracle_context"] = bounded_context_units(str(domain_knowledge_output.get("context", "")), 900)
    try:
        from sourcetype_cards import cards_for_question, format_cards_context

        cards_ctx = format_cards_context(cards_for_question(question, intent=intent, max_cards=2), max_chars=700)
        if cards_ctx:
            payload["sourcetype_cards"] = cards_ctx
    except Exception:
        pass
    checklist = []
    if intent:
        checklist.append(f"intent={intent}")
    if canonical_template_query:
        for token in re.findall(r"(index=\S+|sourcetype=\S+)", canonical_template_query, flags=re.IGNORECASE)[:6]:
            checklist.append(f"preserve:{token}")
    for role in apache_profile.get("roles", []):
        checklist.append(f"required_output_role={role}")
    if apache_profile.get("suspicious_required"):
        checklist.append("require_meaningful_suspicious_predicate=true")
    ending = ""
    lower = canonical_template_query.lower()
    for cmd in ("| stats ", "| timechart ", "| table "):
        if cmd in lower:
            ending = cmd.strip()
            break
    if ending:
        checklist.append(f"ending_command={ending}")
    if checklist:
        payload["writer_checklist"] = checklist
    return payload


def build_repair_system_prompt(*, intent: str = "", compact: bool = False) -> str:
    examples = few_shot_examples_for_intent(intent, max_examples=0 if compact else 1)
    parts = [
        "You are a Splunk SPL repair assistant.",
        "Repair the query so it remains read-only and passes strict policy, environment, and intent coherence checks.",
        "EXPLICIT DATASET LOCKS ARE AUTHORITATIVE. If the analyst contract locks index/sourcetype values, remove any unauthorized dataset additions and restore exactly those values; environment or RAG suggestions cannot broaden scope.",
        (
            "Change only the reported defect. Preserve contract, scope, bindings, plan, output schema, and read-only policy."
            if compact
            else WRITER_COMPOSITION_RULES
        ),
        AGGREGATION_GUIDANCE,
        RAW_RECORD_SEARCH_GUIDANCE,
        REQUIREMENT_IDENTIFIER_GUIDANCE,
        REPAIR_OUTPUT_SCHEMA,
    ]
    few_shot = format_few_shot_block(examples)
    if few_shot:
        parts.append(few_shot)
    return "\n\n".join(parts)


def build_standalone_writer_system_prompt(*, intent: str = "", max_few_shots: int = 1) -> str:
    """Prompt for evaluate_spl_writer_models / RAG A/B (flat query JSON output)."""
    examples = few_shot_examples_for_intent(intent, max_examples=max_few_shots)
    flat_examples: list[dict[str, Any]] = []
    for row in examples:
        tool_args = row.get("tool_args", {}) if isinstance(row.get("tool_args"), dict) else {}
        flat_examples.append(
            {
                "query": tool_args.get("query", ""),
                "earliest_time": tool_args.get("earliest_time", "-7d"),
                "latest_time": tool_args.get("latest_time", "now"),
                "row_limit": tool_args.get("row_limit", 10),
            }
        )
    parts = [
        "You are a Splunk SPL writer for a read-only SOC lab.",
        WRITER_COMPOSITION_RULES,
        "Return strict JSON only with keys: query, earliest_time, latest_time, row_limit.",
        "Do NOT wrap the answer in intent/question fields. Output only the four keys above.",
    ]
    if constrained_mode_enabled():
        parts.append(constrained_writer_schema_hint())
        parts.append("When constrained, emit write_plan and the evaluator will materialize SPL.")
    if flat_examples:
        parts.append("Example output shape (adapt query to the TASK; do not copy verbatim unless it matches):")
        parts.append(json.dumps(flat_examples[0], indent=2, ensure_ascii=False))
    return "\n\n".join(parts)


def build_standalone_writer_user_payload(
    question: str,
    *,
    intent: str = "",
    rag_context: str = "",
) -> dict[str, Any]:
    mapped = map_question_to_template(question)
    resolved_intent = intent or mapped.intent
    payload: dict[str, Any] = {
        "task": question,
        "intent_hint": resolved_intent,
        "canonical_anchor_query": _truncate_query(
            str(template_to_query_args(mapped, question).get("query", "")),
            max_len=700,
        ),
    }
    if rag_context:
        payload["rag_context"] = rag_context
    return payload
