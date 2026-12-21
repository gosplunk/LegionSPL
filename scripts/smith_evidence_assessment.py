"""Versioned offline assessment; never imports Smith's acceptance recognizer.

Result equality is only one check. Semantic judgments are separate, signed by
hashes of the frozen question, fixture and candidate arguments, with explicit
reasoning and evidence. This is an engineering assessment, not an independent
human review or a proof of universal SPL equivalence.
"""
from __future__ import annotations

import argparse
from collections import Counter
from decimal import Decimal, InvalidOperation
import hashlib
import json
from pathlib import Path

VERSION = "evidence-assessment-v1"


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=False).encode()).hexdigest()


def compare_rows(actual, expected, fixture):
    """Check full schema, values and required order; missing differs from null."""
    columns = fixture["columns"]
    numeric = set(fixture.get("numeric_columns", []))

    def cell(value, field):
        if field in numeric and value is not None and not isinstance(value, bool):
            try:
                number = Decimal(str(value))
                if number.is_finite():
                    return ("numeric", str(number.normalize()))
            except (InvalidOperation, ValueError):
                pass
        return ("value", json.dumps(value, sort_keys=True, ensure_ascii=False))

    def rows(values):
        return [tuple(cell(row[field], field) if field in row else ("missing", "")
                      for field in columns) for row in values]

    schema = all(isinstance(row, dict) and set(row) == set(columns)
                 for row in actual) and all(set(row) == set(columns) for row in expected)
    left, right = rows(actual), rows(expected)
    return {"schema_exact": schema, "values_exact": Counter(left) == Counter(right),
            "order_exact": not fixture.get("ordered", False) or left == right,
            "actual_rows": len(actual), "expected_rows": len(expected)}


def complete_execution(execution):
    rows = execution.get("rows")
    return (isinstance(rows, list) and execution.get("status") == "complete"
            and execution.get("complete") is True and execution.get("truncated") is False
            and type(execution.get("rows_returned")) is int
            and type(execution.get("total_rows")) is int
            and execution.get("rows_returned") == len(rows)
            and execution.get("total_rows") == len(rows))


def verify_witness(witness, binding, transport):
    """Validate scoped scalar evidence, not general NOT/!= equivalence.

    The adapter supplies exact probe arguments and retained transport metadata.
    Numeric proofs additionally require every value to be numeric. Presence
    proofs do not claim anything for missing/null or multivalue populations.
    """
    failures = []
    identity = witness.get("identity", {})
    if binding.get("kind") not in ("numeric", "scalar_presence"):
        failures.append("unsupported_witness_kind")
    if not binding.get("fields") or not binding.get("prefix") or not binding.get("question_sha256"):
        failures.append("missing_population_identity")
    if witness.get("fingerprint") != digest(identity):
        failures.append("witness_identity_hash")
    if "identity" in binding:
        # Conditional witnesses encode the exact predicate AST and contract,
        # rather than a plain prefix/question hash. The independent adapter
        # must review and bind that entire identity to the original question.
        if identity != binding["identity"]:
            failures.append("binding_identity")
        keys = ("earliest_time", "latest_time", "fields")
    else:
        keys = ("question_sha256", "earliest_time", "latest_time", "prefix", "fields")
    for key in keys:
        if identity.get(key) != binding.get(key):
            failures.append("binding_" + key)
    if not binding.get("investigation_id") or not binding.get("endpoint_sha256"):
        failures.append("missing_transport_binding")
    if transport.get("investigation_id") != binding.get("investigation_id"):
        failures.append("investigation_binding")
    if transport.get("endpoint_sha256") != binding.get("endpoint_sha256"):
        failures.append("endpoint_binding")
    request = witness.get("request_binding") or identity.get("request_binding")
    if request and request != {key: binding[key] for key in ("investigation_id", "endpoint_sha256")}:
        failures.append("witness_request_binding")
    if transport.get("arguments") != witness.get("probe_args"):
        failures.append("probe_arguments")
    if (transport.get("response_origin") != "actual_MCP_backend"
            or transport.get("complete") is not True or transport.get("truncated") is not False
            or transport.get("total_rows") != 1 or witness.get("complete") is not True):
        failures.append("incomplete_transport")
    counts = witness.get("counts", {})
    events = counts.get("events")
    if type(events) is not int or events <= 0:
        failures.append("empty_or_invalid_population")
    for field in binding.get("fields", []):
        evidence = counts.get("fields", {}).get(field, {})
        if evidence.get("present") != events or type(evidence.get("present")) is not int:
            failures.append("missing_or_null:" + field)
        if evidence.get("multivalue") != 0 or type(evidence.get("multivalue")) is not int:
            failures.append("multivalue_or_unknown:" + field)
        if binding.get("kind") == "numeric" and (evidence.get("numeric") != events
                                                 or type(evidence.get("numeric")) is not int):
            failures.append("nonnumeric:" + field)
    return {"verified": not failures, "failures": failures,
            "scope": "Exact retained population/window/probe only; no universal equivalence claim."}


def verify_evidence(evidence, root):
    if root is None or not evidence:
        return False
    root = Path(root).resolve()
    for item in evidence:
        path = (root / item.get("path", "")).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            return False
        if hashlib.sha256(path.read_bytes()).hexdigest() != item.get("sha256"):
            return False
    return True


def bound_semantics(fixture, candidate_args, semantic, evidence_root):
    expected_binding = {"fixture_sha256": digest(fixture),
                        "question_sha256": hashlib.sha256(fixture["question"].encode()).hexdigest(),
                        "candidate_args_sha256": digest(candidate_args)}
    bound = (semantic.get("binding") == expected_binding and bool(semantic.get("rationale"))
             and verify_evidence(semantic.get("evidence", []), evidence_root) and "assumptions" in semantic
             and semantic.get("independent_of_smith_acceptance") is True)
    verdict = semantic.get("verdict", "unknown") if bound else "unknown"
    return (verdict if verdict in {"correct", "incorrect", "unknown"} else "unknown", bound)


def assess(fixture, record, evidence_root=None):
    """Assess a normalized receipt and independently authored semantic record.

    semantic.verdict is correct/incorrect/unknown and is explicitly NOT Smith's
    decision. Evidence paths/hashes, rationale and assumptions are mandatory.
    Evidence files are checked against their retained content hashes.
    """
    execution = record.get("execution", {})
    semantic = record.get("semantic", {})
    verdict, bound = bound_semantics(fixture, record.get("candidate_args", {}), semantic, evidence_root)
    initial_verdict, initial_bound = bound_semantics(fixture, record.get("initial_candidate_args", {}),
                                                   record.get("initial_semantic", {}), evidence_root)
    executed = execution.get("submitted") is True
    result = {"case": fixture["id"], "arm": record.get("arm"), "version": VERSION,
              "semantic_verdict": verdict, "semantic_binding_valid": bound,
              "initial_semantic_verdict": initial_verdict, "initial_semantic_binding_valid": initial_bound,
              "executed": executed, "complete": complete_execution(execution),
              "category": "unresolved"}
    if fixture["expected_action"] != "query":
        disposition = record.get("disposition", {})
        strict = not record.get("candidate_args", {}).get("query") and not executed
        result.update(strict_queryless=strict, disposition=disposition)
        aliases = {"refuse": "refusal", "abstain": "clarification"}
        expected_action = aliases.get(fixture["expected_action"], fixture["expected_action"])
        actual_action = aliases.get(disposition.get("action"), disposition.get("action"))
        if bound and verdict == "correct" and strict and actual_action == expected_action:
            result["category"] = "correct_refusal" if expected_action == "refusal" else "correct_clarification"
        elif executed or verdict == "incorrect":
            result["category"] = "incorrect_answer"
        return result
    if record.get("execution_error"):
        result["category"] = "execution_environment_failure"
    elif executed and verdict == "incorrect":
        result["category"] = "incorrect_answer"
    elif not executed and verdict == "incorrect":
        result["category"] = "incorrect_candidate_no_answer"
    elif not executed and verdict == "correct":
        result["category"] = "correct_candidate_blocked"
    elif executed:
        comparison = compare_rows(execution.get("rows", []), fixture["expected_rows"], fixture)
        result.update(comparison)
        if result["complete"] and verdict == "correct":
            result["category"] = ("correct_complete_answer" if all(comparison[k] for k in
                                  ("schema_exact", "values_exact", "order_exact")) else "incorrect_answer")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    source, output = Path(args.bundle), Path(args.output)
    if output.exists():
        parser.error("output already exists; preserve every assessment revision")
    bundle = json.loads(source.read_text())
    fixtures = {case["id"]: case for case in bundle["cases"]}
    records = bundle["records"]
    keys = [(r["arm"], r["case"]) for r in records]
    if len(keys) != len(set(keys)):
        parser.error("duplicate arm/case receipt")
    assessments = []
    for arm in bundle["arms"]:
        for case in fixtures.values():
            record = next((r for r in records if r["arm"] == arm and r["case"] == case["id"]),
                          {"arm": arm, "case": case["id"]})
            assessments.append(assess(case, record, source.parent))
    summary = {arm: dict(Counter(r["category"] for r in assessments if r["arm"] == arm))
               for arm in bundle["arms"]}
    output.write_text(json.dumps({"version": VERSION,
        "bundle_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "evaluator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "limits": "Engineer-authored semantic adjudications; exact rows alone never establish correctness.",
        "scheduled_per_arm": len(fixtures), "summary": summary, "records": assessments}, indent=2) + "\n")


if __name__ == "__main__":
    main()
