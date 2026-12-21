"""Native scoped presence/scalar evidence for conditional search NOT proof.

Search NOT f=value retains missing fields; f!=value does not. Neither a model
assertion nor a matching answer sample establishes their equivalence. This
module lowers negation for proof only after a complete source-population probe.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime
from decimal import Decimal, InvalidOperation
import hashlib
import json
import re
import time
from urllib.parse import urlsplit

from selection_ast import SelectionSyntaxError, parse_selection, project_scalar_negations


def _absolute_epoch(value):
    text = str(value or "")
    if re.fullmatch(r"-?[0-9]+(?:\.[0-9]+)?", text):
        try:
            result = Decimal(text)
            return result if result.is_finite() else None
        except InvalidOperation:
            return None
    try:
        value = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return Decimal(str(value.timestamp())) if value.tzinfo is not None else None
    except (ValueError, OverflowError, OSError):
        return None


def _active_binding():
    from scripts.inference_tasks import current_investigation_id
    from runtime_config import get_splunk_mcp_url
    request_id = current_investigation_id()
    if not request_id:
        return None
    try:
        endpoint = urlsplit(get_splunk_mcp_url())
        if endpoint.scheme not in {'https', 'http'} or not endpoint.hostname:
            return None
        # Endpoint identity excludes userinfo, query parameters and fragments.
        # Credentials are neither persisted nor hashed by this witness.
        identity = [endpoint.scheme, endpoint.hostname, endpoint.port, endpoint.path]
    except ValueError:
        return None
    return {'investigation_id': request_id, 'endpoint_sha256': hashlib.sha256(
        json.dumps(identity, separators=(',', ':')).encode()).hexdigest()}


def _selection_identity(node):
    # Quote spelling is not field/value identity in this restricted search
    # grammar. Escape bytes remain intact; no blanket string unescaping occurs.
    if node.kind == "comparison":
        return [node.kind, node.field.value, node.operator, node.value.value]
    if node.kind == 'raw_term':
        return [node.kind, node.value.value, node.value.quote]
    return [node.kind, *(_selection_identity(child) for child in node.children)]


def projected_exclusion_contract(contract):
    """Hypothetical scalar-domain obligation, never new request authority.

    Callers must retain the original contract and either prove the complete
    native witness or keep the candidate blocked. This projection is used by
    probe eligibility and by the consumer only after witness verification.
    """
    from dataclasses import replace
    population = contract.population_authority
    if not any(p.operator == "not_eq" for p in population.predicates):
        return contract
    return replace(contract, population_authority=replace(population, predicates=tuple(
        replace(p, operator="!=") if p.operator == "not_eq" else p for p in population.predicates)))


def probe_spec(contract, args):
    """Describe a possible proof, not permission to probe or execute."""
    from query_templates import _split_pipeline
    from spl_query_normalize import normalize_search_prefix
    from spl_field_expressions import eval_field_operand
    from question_intelligence import spl_time_values_equivalent
    binding = _active_binding()
    start, end = (_absolute_epoch(args.get(key)) for key in ("earliest_time", "latest_time"))
    if contract is None or not binding or start is None or end is None or start >= end:
        return None
    stages = _split_pipeline(normalize_search_prefix(str(args.get("query", ""))))
    aggregates = [i for i, stage in enumerate(stages) if re.match(r"(?i:stats|chart|timechart|tstats)\b", stage)]
    if len(aggregates) != 1 or not re.match(r"(?i:stats)\s", stages[aggregates[0]]):
        return None
    # Source selections precede any proven nonfiltering derivations. No alias
    # inference, source overwrite, or filtering after a derivation is admitted.
    position = aggregates[0]
    if not position:
        return None
    selection_end = next((i for i, stage in enumerate(stages[:position])
                          if not re.fullmatch(r"(?is:(search|where))\s+(.+)", stage)), position)
    hypothetical, population, identities, fields = [], [], [], set()
    selection_fields = set()
    def collect_fields(node):
        if node.kind == "comparison":
            selection_fields.add(node.field.value)
        for child in node.children:
            collect_fields(child)
    exclusions = frozenset((p.field, p.value) for p in contract.population_authority.predicates if p.operator == "not_eq")
    try:
        for stage in stages[:selection_end]:
            match = re.fullmatch(r"(?is:(search|where))\s+(.+)", stage)
            if not match:
                return None
            command = match.group(1).casefold()
            node = parse_selection(match.group(2), where=command == "where")
            collect_fields(node)
            if command == "where":
                # Only literal target-field presence/inequality conjunctions
                # qualify. Remove the whole clause for a safe superset; do not
                # translate eval comparisons to search semantics or retain a
                # filter that could hide missing/multivalue counterexamples.
                branches = node.branches()
                if len(branches) != 1 or not branches[0]:
                    return None
                needed = {field for field, op, value in branches[0] if op == "!=" and (field, value) in exclusions}
                if not needed or any(field not in needed or not (
                    (op == "!=" and (field, value) in exclusions) or (op == "=" and value == "*"))
                    for field, op, value in branches[0]):
                    return None
                hypothetical.append(stage)
            else:
                projected, superset, needed = project_scalar_negations(node, exclusions)
                projected.branches()  # Shared branch budget applies to the proof.
                superset.branches()
                hypothetical.append("search " + projected.spl())
                if superset.kind != "true":
                    population.append("search " + superset.spl())
            fields.update(needed)
            identities.append({"command": command, "expression": _selection_identity(node)})
    except SelectionSyntaxError:
        return None
    if not fields or len(fields) > 4 or not population or fields & {"index", "sourcetype", "source", "earliest", "latest"}:
        return None
    from analyst_derivations import proves_derivation
    protected_fields = selection_fields | fields | {"index", "sourcetype", "source", "host", "_raw", "_time", "_indextime"}
    protected_fields.update(item.source for item in contract.derivations)
    derivation_proofs, outputs = [], set()
    for i in range(selection_end, position):
        proven = [item for item in contract.derivations if proves_derivation(
            stages[i], item, time_bounds=contract.time, preceding_stages=stages[:i])]
        if len(proven) != 1:
            return None
        item = proven[0]
        if item.output.startswith("_") or item.output in protected_fields or item.output in outputs:
            return None
        outputs.add(item.output)
        derivation_proofs.append({"stage": stages[i], "position": i, "derivation": item.to_dict(),
                                  "effect": "nonfiltering_source_fields_unchanged"})
    fields = sorted(fields)
    prefix = " | ".join(population)
    # Include every exact derivation byte in both the hypothetical obligation
    # and the witness identity; a changed expression cannot borrow evidence.
    suffix = stages[selection_end:]
    def identity_time(key, authorized):
        supplied = args.get(key)
        return authorized if spl_time_values_equivalent(str(supplied), str(authorized)) else supplied
    identity = {
        "contract_sha256": hashlib.sha256(json.dumps(contract.to_dict(), sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "selections": identities, "fields": fields, "source_lineage": "untransformed_literal_fields",
        "request_binding": binding,
        "remaining_stages": suffix,
        "earliest_time": identity_time("earliest_time", contract.time.earliest),
        "latest_time": identity_time("latest_time", contract.time.latest),
    }
    if derivation_proofs:
        identity["nonfiltering_derivations"] = derivation_proofs
    fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    measures = ["count AS _cn_events"]
    for i, field in enumerate(fields):
        operand = eval_field_operand(field)
        measures += [f"count(eval(isnotnull({operand}))) AS _cn_present_{i}",
                     f"count(eval(mvcount({operand})>1)) AS _cn_multi_{i}"]
    return {
        "fingerprint": fingerprint, "identity": identity, "fields": fields,
        "hypothetical_query": " | ".join(hypothetical + suffix),
        "args": {"query": prefix + " | stats " + " ".join(measures),
                 "earliest_time": args.get("earliest_time"), "latest_time": args.get("latest_time"), "row_limit": 1},
    }


def proven_negation_query(contract, args, strategy):
    """Return proof-only SPL and provenance, or no authority."""
    spec = probe_spec(contract, args)
    witness = (strategy or {}).get("conditional_negation_witness", {})
    if (not spec or not isinstance(witness, dict) or witness.get("source") != "native_complete_population_probe"
            or witness.get("fingerprint") != spec["fingerprint"] or witness.get("complete") is not True):
        return None
    def count(value):
        if type(value) is int and value >= 0:
            return value
        if isinstance(value, str) and re.fullmatch(r"0|[1-9]\d{0,19}", value):
            return int(value)
        raise ValueError("malformed_population_count")
    try:
        counts = witness["counts"]
        events = count(counts["_cn_events"])
        if events <= 0 or any(count(counts[f"_cn_present_{i}"]) != events or count(counts[f"_cn_multi_{i}"]) != 0 for i in range(len(spec["fields"]))):
            return None
    except (KeyError, TypeError, ValueError):
        return None
    return spec["hypothetical_query"], {
        "kind": "conditional_scalar_search_negation", "effect": "population_preserving_with_complete_native_witness",
        "fingerprint": spec["fingerprint"], "fields": spec["fields"], "events": events,
    }


def eligible_probe(contract, args, strategy=None, analytical_plan=None):
    """Check the full hypothetical obligation, without granting proof authority."""
    from analyst_requirements import parse_analyst_requirement_contract
    from intent_scope import evaluate_candidate_intent
    from query_policy import validate_query_args
    from spl_query_normalize import normalize_search_prefix
    parsed = parse_analyst_requirement_contract(contract)
    args = dict(args or {})
    args["query"] = normalize_search_prefix(str(args.get("query", "")))
    if type(args.get("row_limit")) is not int or not validate_query_args(args)[0]:
        return None
    # An exact requested NOT plus required presence is already correct even
    # on multivalue fields. Do not require a scalar witness for identity.
    if evaluate_candidate_intent(parsed, args, field_strategy=strategy, analytical_plan=analytical_plan).get("passed"):
        return None
    spec = probe_spec(parsed, args)
    if not spec:
        return None
    projected = dict(args, query=spec["hypothetical_query"])
    # Projection has no NOT, so it cannot recursively ask for this witness.
    report = evaluate_candidate_intent(projected_exclusion_contract(parsed), projected, field_strategy=strategy, analytical_plan=analytical_plan)
    return spec if report.get("passed") else None


def pending_conditional_negation_probe(contract, args, report, strategy=None, analytical_plan=None):
    if report.get("passed"):
        return False
    return eligible_probe(contract, args, strategy, analytical_plan) is not None


def verify_conditional_negation(state, runner):
    """Collect at most one bounded native witness per exact candidate."""
    from analyst_requirements import build_analyst_requirement_contract, parse_analyst_requirement_contract
    from environment_profile import validate_query_against_environment
    from query_policy import validate_query_args
    from semantic_candidate_select import new_query_budget, reserve_query, _bounded_env_float
    from spl_candidate_validation import result_evidence_completeness
    if state.get("supported") is False:
        return {}
    question = str(state.get("question", ""))
    binding = _active_binding()
    if not binding or (state.get('investigation_id') and state['investigation_id'] != binding['investigation_id']):
        return {}
    contract = parse_analyst_requirement_contract(state.get("analyst_requirement_contract"))
    if contract is None or contract.to_dict() != build_analyst_requirement_contract(question).to_dict():
        return {}
    candidate = state.get("final_plan", {}) or {}
    args = candidate.get("tool_args", {}) or {}
    if candidate.get("selected_tool") != "splunk_run_query":
        return {}
    strategy = state.get("field_strategy_output", {}) or {}
    if proven_negation_query(contract, args, strategy):
        return {}
    spec = eligible_probe(contract, args, strategy, candidate.get("analytical_plan"))
    if not spec or not validate_query_args(spec["args"], question=question)[0] or not validate_query_against_environment(spec["args"])[0]:
        return {}
    from result_collection_budget import require_collection_within_budget
    try:
        require_collection_within_budget(spec["args"], state.get("result_collection_budget"))
    except PermissionError:
        return {}
    budget = deepcopy(state.get("query_budget_output") or new_query_budget())
    if any(event.get("purpose") == "conditional_negation_population_probe" and event.get("candidate_id") == spec["fingerprint"] for event in budget.get("events", [])):
        return {}
    remaining = _bounded_env_float("AGTSMITH_TOTAL_PROBE_BUDGET_SEC", 45.0, 45.0) - float(budget.get("evidence_probe_seconds", 0))
    timeout = min(_bounded_env_float("AGTSMITH_SEMANTIC_PROBE_TIMEOUT_SEC", 15.0, 15.0), remaining)
    if timeout <= 0:
        return {}
    reserved, budget = reserve_query(budget, purpose="conditional_negation_population_probe", candidate_id=spec["fingerprint"])
    if not reserved:
        return {"query_budget_output": budget}
    started = time.monotonic()
    witness = {"source": "native_complete_population_probe", "fingerprint": spec["fingerprint"],
               "identity": spec["identity"], "candidate_query": args.get("query", ""),
               "probe_args": spec["args"], "complete": False}
    try:
        data = runner(spec["args"], timeout)
        rows = (data.get("structured") or {}).get("results", [])
        if result_evidence_completeness(data) == "complete" and len(rows) == 1 and isinstance(rows[0], dict):
            witness.update(complete=True, counts=dict(rows[0]))
        else:
            witness["error"] = "conditional_negation_evidence_incomplete"
    except Exception as exc:
        from scripts.investigation_context import InvestigationCancelled
        if isinstance(exc, InvestigationCancelled):
            raise
        witness["error"] = type(exc).__name__
    elapsed = time.monotonic() - started
    witness["duration_ms"] = int(elapsed * 1000)
    budget["evidence_probe_seconds"] = float(budget.get("evidence_probe_seconds", 0)) + elapsed
    strategy = deepcopy(strategy)
    strategy["conditional_negation_witness"] = witness
    return {"field_strategy_output": strategy, "query_budget_output": budget}
