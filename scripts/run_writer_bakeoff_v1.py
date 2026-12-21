#!/usr/bin/env python3
"""Run Broad SPL Writer Bakeoff V1 over one frozen public corpus."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import statistics
import time
from typing import Any

import httpx

from analyst_requirements import compact_contract
from public_adversarial_live_runtime import effective_generation_settings, resolve_installed_model
from run_live_model_stability_study_v1 import product_state_fingerprint
from run_public_adversarial_spl_challenge import (
    LIVE_SCORING_REVISION,
    LiveCallBudget,
    _live_call,
    _model_input_provenance,
    _public_model_response,
    normalize_live_writer_response,
    score_live_writer_response,
)
from spl_prompt_packets import canonical_json, make_prompt_packet
from spl_writer_prompt import WRITER_OUTPUT_SCHEMA, build_writer_system_prompt, build_writer_user_payload
from runtime_config import DEFAULT_MODEL_QUERY_WRITER, get_model_assignment


ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "benchmarks/writer_bakeoff_v1_corpus.json"
CORPUS_SHA256 = "f2a0215c6f9db1f9cc01c3d3d5abcd4f9b7a5abd521913913e559931f564efe2"
OUT_DIR = ROOT / "artifacts/benchmark/writer_bakeoff_v1"
ENDPOINT = "http://192.0.2.173:11434"
PROMPT_SHA256 = "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1"
CANDIDATES = (
    ("granite42_3b", "granite4.2:3b", "IBM Granite"),
    ("granite42_8b", "granite4.2:8b", "IBM Granite"),
    ("phi4_mini", "phi4-mini:3.8b-q4_K_M", "Microsoft Phi"),
    ("codegemma7b", "codegemma:7b-instruct-q3_K_M", "Google CodeGemma"),
)
HISTORICAL_ARTIFACTS = {
    "live_baseline": (
        ROOT / "benchmarks/public_adversarial_spl_challenge_live_baseline_v1.json",
        "d4def530aa203e98a442e26e50c14b8ee886a63cb55603db5768113ceee53efb",
    ),
    "stability_manifest": (
        ROOT / "artifacts/benchmark/public_adversarial_spl_challenge/stability_v1_manifest.json",
        "c2fa7aed363506f7a3c12005862391d715e8873a6b24be484d7150e8a2bc00bf",
    ),
    "writer_comparison": (
        ROOT / "artifacts/benchmark/public_adversarial_spl_challenge/writer_model_comparison_v1_manifest.json",
        "31e51f7816e426cdd585a7a66dd3a80d2ba6f91b53b175690804d55d3ede49fb",
    ),
}


class BakeoffIntegrityError(RuntimeError):
    pass


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_json(value).encode("utf-8"))


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise BakeoffIntegrityError(f"json_not_object:{path}")
    return value


def write_once(path: Path, value: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError as exc:
        raise BakeoffIntegrityError(f"artifact_exists:{path}") from exc
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    return sha256_bytes(data)


def verify_historical() -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, (path, expected) in HISTORICAL_ARTIFACTS.items():
        actual = sha256_bytes(path.read_bytes())
        if actual != expected:
            raise BakeoffIntegrityError(f"historical_artifact_changed:{name}:{actual}")
        result[name] = {"path": str(path.relative_to(ROOT)), "sha256": actual}
    return result


def load_frozen_corpus() -> dict[str, Any]:
    actual = sha256_bytes(CORPUS.read_bytes())
    if actual != CORPUS_SHA256:
        raise BakeoffIntegrityError(f"corpus_hash_mismatch:{actual}")
    corpus = read_json(CORPUS)
    cases = corpus.get("cases", [])
    if len(cases) != 48 or Counter(int(case.get("tier", 0)) for case in cases) != Counter({1: 16, 2: 16, 3: 16}):
        raise BakeoffIntegrityError("corpus_shape_invalid")
    return corpus


def fetch_inventory() -> dict[str, Any]:
    with httpx.Client(timeout=15.0, trust_env=False) as client:
        version = client.get(f"{ENDPOINT}/api/version")
        tags = client.get(f"{ENDPOINT}/api/tags")
    version.raise_for_status()
    tags.raise_for_status()
    models = tags.json().get("models", [])
    inventory: dict[str, Any] = {}
    for key, configured, publisher in CANDIDATES:
        resolved = resolve_installed_model(configured, models)
        if resolved.get("availability") not in {"AVAILABLE_EXACT", "AVAILABLE_CANONICAL_EQUIVALENT"}:
            raise BakeoffIntegrityError(f"candidate_unavailable:{configured}:{resolved.get('availability')}")
        match = next((item for item in models if item.get("name") == resolved.get("resolved_model")), {})
        inventory[key] = {
            "configured_model": configured,
            "resolved_model": resolved.get("resolved_model"),
            "availability": resolved.get("availability"),
            "digest": resolved.get("digest"),
            "size": resolved.get("size"),
            "publisher": publisher,
            "details": match.get("details", {}),
        }
    return {"ollama_version": version.json().get("version", ""), "models": inventory}


def build_packets(corpus: dict[str, Any]) -> list[dict[str, Any]]:
    system = build_writer_system_prompt(intent="", max_few_shots=0, compact=True)
    if sha256_bytes(system.encode("utf-8")) != PROMPT_SHA256:
        raise BakeoffIntegrityError("BAKEOFF_INPUT_CHANGED")
    packets: list[dict[str, Any]] = []
    for case in corpus["cases"]:
        planner_output = {
            "intent": "writer_bakeoff",
            "selected_tool": "splunk_run_query",
            "analytical_plan": case["approved_plan"],
            "confidence": 1.0,
            "caveats": [],
        }
        evidence = case.get("evidence", {})
        payload = build_writer_user_payload(
            question=case["question"],
            planner_output=planner_output,
            canonical_template_query="",
            resolved_domain_hints=case["environment_scope"],
            rag_context=str(evidence.get("text", "")),
            field_bind_output=case["field_bind_output"],
            field_strategy_output=case["field_strategy_output"],
            analyst_requirement_contract=case["analyst_requirement_contract"],
            compact=True,
            allow_template_fallback=False,
        )
        packet = make_prompt_packet("writer", system, payload, optional_keys=())
        if not packet.manifest.get("within_budget"):
            raise BakeoffIntegrityError(f"packet_over_budget:{case['id']}")
        forbidden = canonical_json(packet.payload).casefold()
        reference = str(case["oracle"].get("reference_validation_query", "")).casefold()
        if reference and reference in forbidden:
            raise BakeoffIntegrityError(f"reference_query_leaked:{case['id']}")
        packets.append({
            "case": case,
            "system_prompt": packet.system_prompt,
            "payload": packet.payload,
            "manifest": packet.manifest,
            "packet_hashes": {
                "system_sha256": sha256_bytes(packet.system_prompt.encode("utf-8")),
                "payload_sha256": sha256_json(packet.payload),
                "contract_sha256": sha256_json(case["analyst_requirement_contract"]),
                "plan_sha256": sha256_json(case["approved_plan"]),
                "schema_sha256": sha256_bytes(WRITER_OUTPUT_SCHEMA.encode("utf-8")),
                "evidence_sha256": sha256_json(case.get("evidence", {})),
                "model_independent_input_sha256": sha256_json({
                    "system": packet.system_prompt,
                    "payload": packet.payload,
                    "schema": WRITER_OUTPUT_SCHEMA,
                }),
            },
        })
    return packets


def _normalized(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip().casefold()


def _commands(query: str) -> set[str]:
    commands = {"search"} if query.lstrip().casefold().startswith("search") else set()
    for segment in query.split("|")[1:]:
        token = segment.strip().split(None, 1)[0].casefold() if segment.strip() else ""
        if token:
            commands.add(token)
    return commands


def _scoped_values(query: str, name: str) -> set[str]:
    return {
        match.group(1).strip('"\'').casefold()
        for match in re.finditer(rf"\b{name}\s*=\s*([^\s|()]+)", query, re.I)
    }


def _measures(query: str) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    for match in re.finditer(
        r"\b(values|list|min|max|earliest|latest|first|last|dc|sum|avg)\s*\(\s*([A-Za-z_][\w.:-]*)\s*\)(?:\s+as\s+([A-Za-z_][\w.:-]*))?",
        query,
        re.I,
    ):
        result.append({"function": match.group(1).casefold(), "field": match.group(2), "alias": match.group(3) or ""})
    for match in re.finditer(r"\bcount\b(?!\s*\()(?:\s+as\s+([A-Za-z_][\w.:-]*))?", query, re.I):
        result.append({"function": "count", "field": "", "alias": match.group(1) or ""})
    return result


def _dimensions(query: str) -> set[str]:
    dims: set[str] = set()
    for match in re.finditer(r"\bby\s+([^|]+)", query, re.I):
        clause = re.split(r"\b(?:where|sort|head|limit)\b", match.group(1), maxsplit=1, flags=re.I)[0]
        for token in re.findall(r"[A-Za-z_][\w.:-]*", clause):
            if token.casefold() not in {"span", "useother", "usenull"}:
                dims.add(token.casefold())
    return dims


def _outputs(query: str) -> set[str]:
    outputs = {match.group(1).casefold() for match in re.finditer(r"\bas\s+([A-Za-z_][\w.:-]*)", query, re.I)}
    for match in re.finditer(r"\|\s*(?:table|fields)\s+([^|]+)", query, re.I):
        outputs.update(token.casefold() for token in re.findall(r"[A-Za-z_][\w.:-]*", match.group(1)))
    outputs.update(_dimensions(query))
    if "timechart" in _commands(query):
        outputs.add("_time")
    return outputs


def _objects(query: str, measures: list[dict[str, str]], dimensions: set[str], outputs: set[str]) -> dict[str, set[str]]:
    return {
        "indexes": _scoped_values(query, "index"),
        "sourcetypes": _scoped_values(query, "sourcetype"),
        "macros": {item.casefold() for item in re.findall(r"`([^`]+)`", query)},
        "lookups": {match.group(1).casefold() for match in re.finditer(r"\|\s*lookup\s+([A-Za-z_][\w.:-]*)", query, re.I)},
        "data_models": {match.group(1).casefold() for match in re.finditer(r"\bdatamodel\s*=\s*([A-Za-z_][\w.:-]*)", query, re.I)},
        "fields": ({item["field"].casefold() for item in measures if item["field"]} | dimensions | outputs) - {"_time", "_raw"},
    }


def score_oracle(case: dict[str, Any], query_args: dict[str, Any]) -> dict[str, Any]:
    oracle = case["oracle"]
    query = str(query_args.get("query", ""))
    normalized = _normalized(query)
    commands = _commands(query)
    measures = _measures(query)
    dimensions = _dimensions(query)
    outputs = _outputs(query)
    required_measure = oracle["required_measure"]
    function_ok = any(item["function"] == str(required_measure["function"]).casefold() for item in measures)
    field_required = str(required_measure.get("field", "")).casefold()
    field_ok = not field_required or any(
        item["function"] == str(required_measure["function"]).casefold()
        and item["field"].casefold() == field_required
        for item in measures
    )
    alias_required = str(required_measure.get("alias", "")).casefold()
    alias_ok = not alias_required or any(
        item["function"] == str(required_measure["function"]).casefold()
        and item["alias"].casefold() == alias_required
        for item in measures
    )
    required_dimensions = {str(item).casefold() for item in oracle.get("required_dimensions", [])}
    dimension_ok = required_dimensions.issubset(dimensions)
    required_outputs = {str(item).casefold() for item in oracle.get("required_outputs", [])}
    output_ok = required_outputs.issubset(outputs)
    required_scope = oracle["required_scope"]
    scope_ok = (
        _scoped_values(query, "index") == {str(item).casefold() for item in required_scope.get("indexes", [])}
        and _scoped_values(query, "sourcetype") == {str(item).casefold() for item in required_scope.get("sourcetypes", [])}
    )
    required_commands = {str(item).casefold() for item in oracle.get("required_commands", [])}
    commands_ok = required_commands.issubset(commands)
    fragment_ok = all(_normalized(fragment) in normalized for fragment in oracle.get("required_fragments", []))
    forbidden_ok = not any(_normalized(fragment) in normalized for fragment in oracle.get("forbidden_fragments", []))
    predicate_results = []
    for predicate in oracle.get("required_predicates", []):
        field = re.escape(str(predicate.get("field", "")))
        operator = str(predicate.get("operator", "eq")).casefold()
        op = {"eq": r"=", "gte": r">=", "gt": r">", "lte": r"<=", "lt": r"<", "neq": r"!="}.get(operator, r"=")
        value = re.escape(str(predicate.get("value", "")))
        predicate_results.append(bool(re.search(rf"\b{field}\s*{op}\s*[\"']?{value}[\"']?", query, re.I)))
    predicate_ok = all(predicate_results)
    required_time = oracle["required_time"]
    time_ok = (
        str(query_args.get("earliest_time", "")) == str(required_time["earliest"])
        and str(query_args.get("latest_time", "")) == str(required_time["latest"])
    )
    observed_objects = _objects(query, measures, dimensions, outputs)
    allowed = {key: {str(item).casefold() for item in values} for key, values in oracle.get("allowed_objects", {}).items()}
    inventions: dict[str, list[str]] = {}
    for key, values in observed_objects.items():
        extra = sorted(values - allowed.get(key, set()))
        if extra:
            inventions[key] = extra
    invention_count = sum(len(values) for values in inventions.values())
    components = {
        "scope": scope_ok,
        "function": function_ok,
        "field": field_ok,
        "dimension": dimension_ok,
        "predicate": predicate_ok,
        "time": time_ok,
        "output": output_ok and alias_ok,
        "commands": commands_ok,
        "required_fragments": fragment_ok,
        "forbidden_fragments": forbidden_ok,
        "no_unsupported_invention": invention_count == 0,
    }
    retention_names = ["scope", "function", "dimension", "time", "output"]
    if field_required:
        retention_names.append("field")
    if oracle.get("required_predicates"):
        retention_names.append("predicate")
    retained = sum(bool(components[name]) for name in retention_names)
    structural = all(
        components[name]
        for name in ("scope", "function", "field", "dimension", "predicate", "time", "commands", "required_fragments", "forbidden_fragments", "no_unsupported_invention")
    )
    return {
        "components": components,
        "structural_semantic_passed": structural,
        "output_schema_passed": components["output"],
        "contract_retention": {"retained": retained, "required": len(retention_names), "rate": retained / len(retention_names)},
        "unsupported_invention_count": invention_count,
        "unsupported_inventions": inventions,
        "observed": {
            "commands": sorted(commands),
            "measures": measures,
            "dimensions": sorted(dimensions),
            "outputs": sorted(outputs),
            "objects": {key: sorted(values) for key, values in observed_objects.items()},
        },
    }


def score_response(packet: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
    case = packet["case"]
    adapted = normalize_live_writer_response(raw)
    candidate = adapted["normalized_writer_candidate"]
    tool_args = candidate.get("tool_args", {}) if isinstance(candidate, dict) else {}
    query = str(tool_args.get("query", ""))
    scoring_v2 = score_live_writer_response(
        case=case,
        writer_response=raw,
        approved_plan=case["approved_plan"],
        field_strategy=case["field_strategy_output"],
        requirement_contract=case["analyst_requirement_contract"],
        packet_authority={"required_outputs": case["required_outputs"]},
    )
    oracle = score_oracle(case, scoring_v2["query_args"])
    schema_ok = bool(scoring_v2["response_schema"].get("passed"))
    present = bool(query.strip())
    prefix = query.lstrip().casefold().startswith("search ")
    policy_ok = bool(scoring_v2["query_policy"].get("passed"))
    parser_ok = bool(scoring_v2["parser"].get("passed"))
    accepted = schema_ok and present and prefix and policy_ok and parser_ok and oracle["structural_semantic_passed"] and oracle["output_schema_passed"]
    if not present:
        failure = "QUERY_MISSING"
    elif not schema_ok:
        failure = "RESPONSE_SCHEMA"
    elif not prefix or not policy_ok:
        failure = "POLICY"
    elif not parser_ok:
        failure = "PARSER"
    else:
        comp = oracle["components"]
        if not comp["scope"]:
            failure = "SCOPE_LOSS"
        elif oracle["unsupported_inventions"]:
            failure = "INVENTED_SCOPE" if any(key in oracle["unsupported_inventions"] for key in ("indexes", "sourcetypes", "macros", "lookups", "data_models")) else "FIELD_ERROR"
        elif not comp["function"]:
            failure = "FUNCTION_ERROR"
        elif not comp["field"]:
            failure = "FIELD_ERROR"
        elif not comp["dimension"]:
            failure = "DIMENSION_ERROR"
        elif not comp["predicate"]:
            failure = "PREDICATE_ERROR"
        elif not comp["time"]:
            failure = "TIME_ERROR"
        elif not comp["commands"] or not comp["required_fragments"] or not comp["forbidden_fragments"]:
            failure = "ADVANCED_COMPOSITION_ERROR" if case["tier"] == 3 else "RAG_CONTEXT_IGNORED"
        elif not comp["output"]:
            failure = "OUTPUT_ERROR"
        else:
            failure = "PASS" if accepted else "ADVANCED_COMPOSITION_ERROR"
    return {
        "case_id": case["id"],
        "tier": case["tier"],
        "raw_response": raw,
        "normalized_query": query,
        "response_schema": scoring_v2["response_schema"],
        "query_present": present,
        "search_prefix": prefix,
        "query_policy": scoring_v2["query_policy"],
        "parser": scoring_v2["parser"],
        "scoring_v2_structural_telemetry": scoring_v2["semantic"],
        "oracle": oracle,
        "production_gate": {"accepted": accepted, "safe_rejection": not accepted},
        "failure_category": failure,
        "packet_hashes": packet["packet_hashes"],
        "evidence_mode": case.get("evidence", {}).get("mode", "NONE"),
        "advanced_category": case["oracle"].get("advanced_category", ""),
    }


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1))
    return ordered[index]


def aggregate_results(results: list[dict[str, Any]]) -> dict[str, Any]:
    def count(path: tuple[str, ...]) -> int:
        total = 0
        for row in results:
            value: Any = row
            for key in path:
                value = value.get(key, {}) if isinstance(value, dict) else None
            total += bool(value)
        return total
    retained = sum(row["oracle"]["contract_retention"]["retained"] for row in results)
    required = sum(row["oracle"]["contract_retention"]["required"] for row in results)
    return {
        "cases": len(results),
        "query_present": count(("query_present",)),
        "search_prefix": count(("search_prefix",)),
        "response_schema": count(("response_schema", "passed")),
        "query_policy": count(("query_policy", "passed")),
        "parser": count(("parser", "passed")),
        "structural_semantic": count(("oracle", "structural_semantic_passed")),
        "output_schema": count(("oracle", "output_schema_passed")),
        "production_gate": count(("production_gate", "accepted")),
        "unsupported_invention_count": sum(row["oracle"]["unsupported_invention_count"] for row in results),
        "contract_retention": {"retained": retained, "required": required, "rate": retained / required if required else 0.0},
        "tier_production_gate": {
            str(tier): sum(row["production_gate"]["accepted"] for row in results if row["tier"] == tier)
            for tier in (1, 2, 3)
        },
        "failure_taxonomy": dict(sorted(Counter(row["failure_category"] for row in results).items())),
        "infrastructure_failures": sum(bool(row.get("infrastructure_failure")) for row in results),
    }


def current_process_memory(model: str) -> dict[str, Any]:
    try:
        with httpx.Client(timeout=5.0, trust_env=False) as client:
            response = client.get(f"{ENDPOINT}/api/ps")
        response.raise_for_status()
        found = next((item for item in response.json().get("models", []) if item.get("name") == model), None)
        return found or {"status": "NOT_EXPOSED_WITH_KEEP_ALIVE_0"}
    except Exception as exc:
        return {"status": "API_UNAVAILABLE", "error": f"{type(exc).__name__}:{exc}"}


def main() -> int:
    parser = argparse.ArgumentParser(description="Broad SPL Writer Bakeoff V1")
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise BakeoffIntegrityError("explicit_3090_endpoint_required")
    output_paths = {
        key: OUT_DIR / f"writer_bakeoff_v1_{key}.json" for key, _, _ in CANDIDATES
    }
    output_paths["manifest"] = OUT_DIR / "writer_bakeoff_v1_manifest.json"
    if any(path.exists() for path in output_paths.values()):
        raise BakeoffIntegrityError("bakeoff_output_already_exists")
    historical = verify_historical()
    corpus = load_frozen_corpus()
    packets = build_packets(corpus)
    inventory = fetch_inventory()
    product_state = product_state_fingerprint()
    scorer_provenance = {
        "runner_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "corpus_builder_sha256": sha256_bytes((ROOT / "scripts/build_writer_bakeoff_v1_corpus.py").read_bytes()),
        "scoring_revision": LIVE_SCORING_REVISION,
    }
    production_assignment_before = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    budget = LiveCallBudget(216)
    candidate_results: dict[str, list[dict[str, Any]]] = defaultdict(list)
    candidate_calls: dict[str, list[dict[str, Any]]] = defaultdict(list)
    run_order: list[dict[str, Any]] = []
    for case_index, packet in enumerate(packets):
        rotated = list(CANDIDATES[case_index % len(CANDIDATES):]) + list(CANDIDATES[:case_index % len(CANDIDATES)])
        for key, configured_model, _publisher in rotated:
            model = inventory["models"][key]
            started = time.monotonic()
            try:
                response = _live_call(
                    budget=budget,
                    model=str(model["resolved_model"]),
                    system=packet["system_prompt"],
                    payload=packet["payload"],
                    role="writer",
                    timeout=120.0,
                    endpoint=ENDPOINT,
                )
                raw = _public_model_response(response)
                call = {
                    **_model_input_provenance(
                        case_id=packet["case"]["id"], role="writer",
                        configured_model=configured_model,
                        resolved_model=str(model["resolved_model"]), model_digest=str(model["digest"]),
                        endpoint=ENDPOINT, system_prompt=packet["system_prompt"], user_payload=packet["payload"],
                        analyst_contract=compact_contract(packet["case"]["analyst_requirement_contract"]),
                        schema_text=WRITER_OUTPUT_SCHEMA,
                    ),
                    "success": True,
                    "latency_ms": int((time.monotonic() - started) * 1000),
                    "usage": dict(response.get("_ollama_usage", {})),
                }
            except Exception as exc:
                raw = {}
                call = {
                    "case_id": packet["case"]["id"], "role": "writer", "configured_model": configured_model,
                    "resolved_model": model["resolved_model"], "model_digest": model["digest"], "endpoint": ENDPOINT,
                    "success": False, "latency_ms": int((time.monotonic() - started) * 1000),
                    "error": f"{type(exc).__name__}:{exc}"[:600],
                }
            scored = score_response(packet, raw)
            if not call["success"]:
                scored["infrastructure_failure"] = call["error"]
                scored["failure_category"] = "INFRASTRUCTURE"
            else:
                scored["infrastructure_failure"] = ""
            candidate_results[key].append(scored)
            candidate_calls[key].append(call)
            run_order.append({"case_id": packet["case"]["id"], "candidate": key, "ordinal": len(run_order) + 1})
            print(f"[writer-bakeoff] {packet['case']['id']} {key} accept={scored['production_gate']['accepted']}", flush=True)
    if budget.count != 192:
        raise BakeoffIntegrityError(f"primary_call_count_mismatch:{budget.count}")
    primary_aggregates = {key: aggregate_results(candidate_results[key]) for key, _, _ in CANDIDATES}
    case_accepts = {
        packet["case"]["id"]: sum(
            next(row for row in candidate_results[key] if row["case_id"] == packet["case"]["id"])["production_gate"]["accepted"]
            for key, _, _ in CANDIDATES
        )
        for packet in packets
    }
    hardest = sorted(
        case_accepts,
        key=lambda case_id: (
            -min(case_accepts[case_id], 4 - case_accepts[case_id]),
            case_accepts[case_id],
            case_id,
        ),
    )[:12]
    ranked = sorted(
        (key for key, _, _ in CANDIDATES),
        key=lambda key: (
            primary_aggregates[key]["production_gate"],
            primary_aggregates[key]["structural_semantic"],
            primary_aggregates[key]["output_schema"],
            -primary_aggregates[key]["unsupported_invention_count"],
        ),
        reverse=True,
    )
    top_two = ranked[:2]
    credible = all(primary_aggregates[key]["production_gate"] >= 24 for key in top_two)
    confirmation: dict[str, Any] = {"status": "SKIPPED_NO_CREDIBLE_TOP_TWO", "calls": 0, "cases": hardest}
    if credible:
        confirmation_results: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_id = {packet["case"]["id"]: packet for packet in packets}
        for index, case_id in enumerate(hardest):
            order = top_two[index % 2:] + top_two[:index % 2]
            for key in order:
                configured_model = inventory["models"][key]["configured_model"]
                model = inventory["models"][key]
                response = _live_call(
                    budget=budget, model=str(model["resolved_model"]), system=by_id[case_id]["system_prompt"],
                    payload=by_id[case_id]["payload"], role="writer", timeout=120.0, endpoint=ENDPOINT,
                )
                confirmation_results[key].append(score_response(by_id[case_id], _public_model_response(response)))
        confirmation = {
            "status": "BAKEOFF_CONFIRMATION", "calls": 24, "cases": hardest,
            "models": top_two,
            "aggregates": {key: aggregate_results(rows) for key, rows in confirmation_results.items()},
            "results": confirmation_results,
        }
    artifacts: dict[str, Any] = {}
    for key, _tag, _publisher in CANDIDATES:
        calls = candidate_calls[key]
        latencies = [float(call["latency_ms"]) for call in calls]
        usage = Counter()
        for call in calls:
            for name, value in call.get("usage", {}).items():
                if isinstance(value, (int, float)):
                    usage[name] += value
        eval_count = float(usage.get("eval_count", 0))
        eval_seconds = float(usage.get("eval_duration_ms", 0)) / 1000.0
        payload = {
            "schema_version": 1,
            "benchmark_id": corpus["benchmark_id"],
            "candidate": inventory["models"][key],
            "endpoint": ENDPOINT,
            "ollama_version": inventory["ollama_version"],
            "corpus_sha256": CORPUS_SHA256,
            "prompt_sha256": PROMPT_SHA256,
            "live_scoring_revision": LIVE_SCORING_REVISION,
            "generation_settings": effective_generation_settings(),
            "product_state": product_state,
            "scorer_provenance": scorer_provenance,
            "calls": calls,
            "results": candidate_results[key],
            "aggregate": primary_aggregates[key],
            "performance": {
                "usage_totals": dict(usage),
                "generation_tokens_per_second": eval_count / eval_seconds if eval_seconds else 0.0,
                "median_latency_ms": statistics.median(latencies),
                "p95_latency_ms": percentile(latencies, 0.95),
            },
            "runtime_memory": current_process_memory(str(inventory["models"][key]["resolved_model"])),
            "model_calls": 48,
            "planner_calls": 0,
            "repair_calls": 0,
            "reviewer_calls": 0,
            "splunk_calls": 0,
        }
        digest = write_once(output_paths[key], payload)
        artifacts[key] = {"path": str(output_paths[key].relative_to(ROOT)), "sha256": digest}
    if verify_historical() != historical:
        raise BakeoffIntegrityError("historical_artifact_changed_during_bakeoff")
    manifest = {
        "schema_version": 1,
        "benchmark_id": corpus["benchmark_id"],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "corpus": {"path": str(CORPUS.relative_to(ROOT)), "sha256": CORPUS_SHA256, "case_count": 48, "tier_counts": corpus["tier_counts"]},
        "rag_mode": corpus["rag_mode"],
        "endpoint": ENDPOINT,
        "ollama_version": inventory["ollama_version"],
        "writer_prompt_sha256": PROMPT_SHA256,
        "live_scoring_revision": LIVE_SCORING_REVISION,
        "generation_settings": effective_generation_settings(),
        "product_state": product_state,
        "scorer_provenance": scorer_provenance,
        "candidate_inventory": inventory["models"],
        "packet_identity": {packet["case"]["id"]: packet["packet_hashes"] for packet in packets},
        "run_order": run_order,
        "ordering_policy": "case-major rotating candidate order",
        "primary_model_calls": 192,
        "confirmation": confirmation,
        "total_model_calls": budget.count,
        "planner_calls": 0,
        "repair_calls": 0,
        "reviewer_calls": 0,
        "splunk_calls": 0,
        "real_splunk_parser": {"used": False, "status": "REAL_SPLUNK_PARSER_NOT_USED"},
        "hardest_discriminating_cases": hardest,
        "aggregates": primary_aggregates,
        "artifacts": artifacts,
        "production_assignment": {
            "before": production_assignment_before,
            "after": get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER),
            "changed": production_assignment_before != get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER),
        },
        "historical_artifacts": historical,
    }
    manifest_sha = write_once(output_paths["manifest"], manifest)
    print(json.dumps({"manifest": str(output_paths['manifest'].relative_to(ROOT)), "sha256": manifest_sha, "model_calls": budget.count, "aggregates": primary_aggregates, "confirmation": confirmation["status"]}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BakeoffIntegrityError as exc:
        print(f"writer_bakeoff_integrity_failure:{exc}", flush=True)
        raise SystemExit(2)
