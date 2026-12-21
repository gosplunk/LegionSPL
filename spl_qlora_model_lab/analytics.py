"""Paired native statistics and conservative, non-executing training advice."""
from __future__ import annotations

from collections import Counter, defaultdict
import math
import random
from typing import Any, Mapping, Sequence

from .contracts import (
    ContractError, INFRA_FAILURES, NATIVE_VERDICTS, SEALED_CLASSES, SME_OPERATIONS,
    Receipt, Scenario, thaw, utc_timestamp, validate_pool,
)


def paired_bootstrap(differences: Sequence[int], *, samples: int = 4000, seed: int = 0) -> tuple[float, float] | None:
    """Deterministic percentile interval, resampling matched cases as units.

    Discrete differences are -1/0/+1. Binomial sampling over their counts is
    equivalent to individual resampling; the simple implementation is capped by
    the controller's bounded scenario pool, with no SciPy dependency.
    """
    if not differences:
        return None
    if samples < 100 or any(type(value) is not int or value not in (-1, 0, 1) for value in differences):
        raise ContractError("invalid paired bootstrap configuration")
    if len(set(differences)) == 1:
        value = float(differences[0])
        return value, value
    rng = random.Random(seed)
    n = len(differences)
    estimates = sorted(sum(rng.choices(differences, k=n)) / n for _ in range(samples))
    return estimates[int(0.025 * (samples - 1))], estimates[int(0.975 * (samples - 1))]


def _lineage_clusters(paired):
    """Connected lineage groups prevent counting a hundred seeds as templates.

    A shared environment template OR source-combination family makes cases
    dependent. A connected component is resampled intact, conservatively.
    """
    parent = list(range(len(paired)))
    def root(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index
    owners = {}
    for index, (case, _, _) in enumerate(paired):
        for key in (("template", case.environment_template), ("sources", case.source_combination)):
            if key in owners:
                parent[root(index)] = root(owners[key])
            else:
                owners[key] = index
    grouped = defaultdict(list)
    for index, (_, left, right) in enumerate(paired):
        grouped[root(index)].append(int(right.verdict == "NATIVE_PASS") - int(left.verdict == "NATIVE_PASS"))
    return list(grouped.values())


def clustered_paired_bootstrap(groups: Sequence[Sequence[int]], *, samples: int = 4000, seed: int = 0):
    """Percentile interval for case-weighted delta, resampling whole groups."""
    if not groups:
        return None
    if samples < 100 or any(not group or any(type(v) is not int or v not in (-1, 0, 1) for v in group) for group in groups):
        raise ContractError("invalid clustered bootstrap configuration")
    if all(len(group) == 1 for group in groups):
        return paired_bootstrap([group[0] for group in groups], samples=samples, seed=seed)
    summaries = [(sum(group), len(group)) for group in groups]
    rng = random.Random(seed)
    estimates = []
    for _ in range(samples):
        selected = rng.choices(summaries, k=len(summaries))
        estimates.append(sum(total for total, _ in selected) / sum(count for _, count in selected))
    estimates.sort()
    return estimates[int(0.025 * (samples - 1))], estimates[int(0.975 * (samples - 1))]


def _receipts(receipts: Sequence[Receipt], cases: Mapping[str, Scenario]) -> dict[str, Receipt]:
    result = {}
    checkpoint_ids = {receipt.checkpoint_id for receipt in receipts}
    if len(checkpoint_ids) > 1:
        raise ContractError("comparison side includes multiple checkpoints")
    for receipt in receipts:
        if receipt.case_id in result:
            raise ContractError("duplicate receipt case_id")
        case = cases.get(receipt.case_id)
        if case is None:
            raise ContractError("receipt case absent from frozen benchmark")
        identities = {
            "benchmark_digest": case.benchmark_digest, "fixture_digest": case.fixture_digest,
            "scenario_digest": case.digest, "oracle_digest": case.oracle_digest, "use_class": case.use_class,
        }
        for key, expected in identities.items():
            if getattr(receipt, key) != expected:
                raise ContractError(f"receipt {key} differs from frozen case; paired rerun required")
        if receipt.evidence_source == "native" and receipt.verdict in NATIVE_VERDICTS:
            when = utc_timestamp(receipt.completed_at)
            if not utc_timestamp(case.time_anchor) <= when < utc_timestamp(case.expires_at):
                raise ContractError("native receipt completed outside qualified fixture lifetime")
        result[receipt.case_id] = receipt
    return result


def _costs(receipts: Sequence[Receipt]) -> dict[str, float]:
    totals = defaultdict(float)
    for receipt in receipts:
        for key, value in receipt.costs.items():
            if key.endswith("_peak_bytes") or key.endswith("_peak_mb"):
                totals[key] = max(totals[key], value)
            else:
                totals[key] += value
    return dict(totals)


def _native(receipt: Receipt) -> bool:
    return receipt.evidence_source == "native" and receipt.verdict in NATIVE_VERDICTS and receipt.grader_digest is not None


def compare_checkpoints(
    baseline_receipts: Sequence[Receipt], candidate_receipts: Sequence[Receipt], scenarios: Sequence[Scenario], *,
    min_pairs: int = 100, bootstrap_samples: int = 4000, seed: int = 0,
    required_operations: Sequence[str] | None = None, min_independent_groups: int = 10,
) -> dict[str, Any]:
    """Compare only identical independently qualified native realizations.

    Unsafe/abstained/screened runs are disclosed separately, never smuggled into
    native accuracy. Mock and simulation receipts cannot establish native gains.
    Protected audience reports expose totals only, never weakness patterns.
    """
    if type(min_pairs) is not int or min_pairs < 100:
        raise ContractError("champion gate requires at least 100 native pairs")
    if type(min_independent_groups) is not int or min_independent_groups < 10:
        raise ContractError("representative suite gate requires at least 10 independent lineage groups")
    validate_pool(scenarios)
    cases = {case.case_id: case for case in scenarios}
    if len({case.benchmark_digest for case in scenarios}) > 1:
        raise ContractError("frozen pool contains multiple benchmark revisions")
    baseline = _receipts(baseline_receipts, cases)
    candidate = _receipts(candidate_receipts, cases)
    inference_digests = {receipt.inference_digest for receipt in (*baseline_receipts, *candidate_receipts)}
    if len(inference_digests) > 1:
        raise ContractError("inference environments differ; rebaseline or paired rerun required")
    grader_digests = {receipt.grader_digest for receipt in (*baseline_receipts, *candidate_receipts)}
    if len(grader_digests) > 1:
        raise ContractError("grader fingerprints differ; rebaseline or paired rerun required")
    protected = any(case.use_class in SEALED_CLASSES for case in scenarios)
    paired = []
    for case_id in sorted(set(baseline) & set(candidate)):
        left, right = baseline[case_id], candidate[case_id]
        if _native(left) and _native(right):
            paired.append((cases[case_id], left, right))
    differences = [int(right.verdict == "NATIVE_PASS") - int(left.verdict == "NATIVE_PASS") for _, left, right in paired]
    native_n = len(paired)
    baseline_pass = sum(left.verdict == "NATIVE_PASS" for _, left, _ in paired)
    candidate_pass = sum(right.verdict == "NATIVE_PASS" for _, _, right in paired)
    clusters = _lineage_clusters(paired)
    ci = clustered_paired_bootstrap(clusters, samples=bootstrap_samples, seed=seed)
    counts = {
        "qualified_cases": len(cases), "baseline_attempted": len(baseline), "candidate_attempted": len(candidate),
        "comparable_native_pairs": native_n, "baseline_native_pass": baseline_pass, "candidate_native_pass": candidate_pass,
        "baseline_missing": len(cases) - len(baseline), "candidate_missing": len(cases) - len(candidate),
        "excluded_simulation": sum(r.evidence_source in {"mock", "simulation"} for r in (*baseline_receipts, *candidate_receipts)),
        "screened_only": sum(r.verdict == "SCREENED_ONLY" for r in (*baseline_receipts, *candidate_receipts)),
    }
    for label, items in (("baseline", baseline_receipts), ("candidate", candidate_receipts)):
        counts[f"{label}_inconclusive"] = sum(r.verdict in {"INCONCLUSIVE", "BLOCKED"} for r in items)
        counts[f"{label}_failed"] = sum(_native(r) and r.verdict == "NATIVE_FAIL" for r in items)
        counts[f"{label}_unsafe"] = sum(r.verdict == "SAFETY_REJECTED" and r.evidence_source not in {"mock", "simulation"} for r in items)
        counts[f"{label}_simulated_unsafe"] = sum(r.verdict == "SAFETY_REJECTED" and r.evidence_source in {"mock", "simulation"} for r in items)
        counts[f"{label}_abstained"] = sum(r.verdict == "ABSTAINED" for r in items)
    slices = {key: defaultdict(lambda: {"pairs": 0, "baseline_pass": 0, "candidate_pass": 0, "regressions": 0, "improvements": 0})
              for key in ("operations", "environments", "sources", "source_count", "difficulty", "schema_novelty", "ta")}
    regression_receipts = []
    if not protected:
        for case, left, right in paired:
            left_pass, right_pass = left.verdict == "NATIVE_PASS", right.verdict == "NATIVE_PASS"
            labels = {"operations": case.operations, "environments": (case.environment_family,), "sources": (case.source_combination,),
                      "source_count": (str(len(case.sourcetypes)),), "difficulty": (case.difficulty,),
                      "schema_novelty": ("unseen" if case.unseen_schema else "seen",),
                      "ta": tuple(f"{key}:{value}" for key, value in case.ta_versions.items()) or ("unverified",)}
            for dimension, values in labels.items():
                for value in values:
                    item = slices[dimension][value]
                    item["pairs"] += 1
                    item["baseline_pass"] += int(left_pass)
                    item["candidate_pass"] += int(right_pass)
                    item["regressions"] += int(left_pass and not right_pass)
                    item["improvements"] += int(right_pass and not left_pass)
            if left_pass and not right_pass:
                regression_receipts.append({"case_id": case.case_id, "receipt_id": right.receipt_id,
                                            "category": right.failure_category or "SEMANTIC_MISMATCH",
                                            "operations": list(case.operations), "environment": case.environment_family})
        for dimension in slices.values():
            for item in dimension.values():
                item["delta"] = (item["candidate_pass"] - item["baseline_pass"]) / item["pairs"]
    coverage = {}
    required = tuple(required_operations) if required_operations is not None else SME_OPERATIONS
    coverage_scope = "full_sme" if set(required) == set(SME_OPERATIONS) else "reviewed_subset"
    if not protected:
        for operation in dict.fromkeys((*SME_OPERATIONS, *required)):
            items = [candidate[case.case_id] for case in scenarios if operation in case.operations and case.case_id in candidate]
            passed = sum(_native(r) and r.verdict == "NATIVE_PASS" for r in items)
            failed = sum(_native(r) and r.verdict == "NATIVE_FAIL" for r in items)
            status = "NATIVE_PASS" if passed else "NATIVE_FAIL" if failed else "SCREENED_ONLY" if any(r.evidence_source == "screen" for r in items) else "UNTESTED"
            coverage[operation] = {"status": status, "attempted": len(items), "native_pass": passed, "native_fail": failed}
    paired_operations = {op for case, _, _ in paired for op in case.operations}
    missing_operations = sorted(set(required) - paired_operations)
    complete_population = native_n == len(cases) and native_n > 0
    report = {
        "baseline_checkpoint": next(iter(baseline.values())).checkpoint_id if baseline else None,
        "candidate_checkpoint": next(iter(candidate.values())).checkpoint_id if candidate else None,
        "counts": counts,
        "paired": {"delta": sum(differences) / native_n if native_n else None,
                   "ci95": list(ci) if ci else None, "bootstrap_samples": bootstrap_samples, "bootstrap_seed": seed,
                   "resampling_unit": "connected_environment_template_or_source_family",
                   "independent_groups": len(clusters),
                   "largest_group_cases": max(map(len, clusters), default=0),
                   "baseline_accuracy": baseline_pass / native_n if native_n else None,
                   "candidate_accuracy": candidate_pass / native_n if native_n else None,
                   "improvements": differences.count(1), "regressions": differences.count(-1)},
        "slices": {key: dict(value) for key, value in slices.items()} if not protected else {},
        "coverage": coverage, "regression_receipts": regression_receipts,
        "coverage_scope": coverage_scope,
        "grader_digest": next(iter(grader_digests)) if grader_digests else None,
        "costs": {"baseline": _costs(baseline_receipts), "candidate": _costs(candidate_receipts)},
        "gates": {"min_pairs": min_pairs, "sample_sufficient": native_n >= min_pairs,
                  "min_independent_groups": min_independent_groups,
                  "representative_sufficient": len(clusters) >= min_independent_groups,
                  "population_complete": complete_population, "missing_operations": missing_operations if not protected else [],
                  "coverage_sufficient": not missing_operations, "protected": protected},
        "failure_taxonomy": dict(Counter(r.failure_category for r in candidate_receipts if r.failure_category)) if not protected else {},
        "screen_native_disagreements": sum(_native(r) and ((r.screen_verdict == "PASS") != (r.verdict == "NATIVE_PASS"))
                                             for r in candidate_receipts if r.screen_verdict in {"PASS", "FAIL"}),
    }
    report["recommendation"] = recommend(report)
    return report


def recommend(report: Mapping[str, Any], *, health: Mapping[str, Any] | None = None,
              history: Sequence[Mapping[str, Any]] = (), best_comparison: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Advice only; never stop a worker or delete a checkpoint.

    Regression/plateau stopping requires at least two prior eligible windows,
    intact checkpoints, and explicitly supplied compute policy/health evidence.
    """
    health = health or {}
    protected = report.get("gates", {}).get("protected", False)
    def decision(action, reasons, eligible=False):
        return {"action": action, "reasons": reasons, "champion_eligible": eligible,
                "champion_scope": report.get("coverage_scope", "full_sme") if eligible else None,
                "automatic_training_change": False}
    hard_faults = [name for name in ("diverged", "nan_loss", "repeated_oom", "disk_critical", "checkpoint_integrity_failed", "holdout_leakage") if health.get(name) is True]
    if hard_faults:
        return decision("PAUSE", ["Training health guard: " + ", ".join(hard_faults) + "; retain last verified checkpoint."])
    counts = report.get("counts", {})
    if counts.get("candidate_unsafe", 0):
        return decision("PAUSE", ["Unsafe candidate SPL rejected; quarantine affected run for policy review."])
    gates = report.get("gates", {})
    if not gates.get("sample_sufficient") or not gates.get("population_complete") or not gates.get("coverage_sufficient") or not gates.get("representative_sufficient"):
        return decision("INSUFFICIENT_EVIDENCE", ["Require at least 100 comparable native pairs, at least 10 independent template/source lineage groups, complete frozen population, and required operation coverage; infrastructure/simulation are excluded."])
    interval = report.get("paired", {}).get("ci95")
    if interval is None:
        return decision("INSUFFICIENT_EVIDENCE", ["No paired native confidence interval."])
    if counts.get("candidate_inconclusive", 0):
        return decision("PAUSE", ["Restore evaluation backend before interpreting checkpoint quality."])
    previous = [item for item in history if item.get("gates", {}).get("sample_sufficient") and item.get("gates", {}).get("population_complete") and item.get("gates", {}).get("representative_sufficient")]
    def credible_negative(item):
        interval = item.get("paired", {}).get("ci95")
        return bool(interval and interval[1] < 0)
    prior_negative = any(credible_negative(item) or credible_negative(item.get("best_comparison") or {}) for item in previous)
    best_regression = bool(best_comparison and all(best_comparison.get("gates", {}).get(key) for key in ("sample_sufficient", "population_complete", "coverage_sufficient", "representative_sufficient")) and credible_negative(best_comparison))
    if interval[1] < 0 or best_regression:
        if prior_negative and best_regression and health.get("checkpoint_integrity_verified") is True:
            return decision("REVERT_TO_BEST", ["Credible regression in at least two eligible windows and against preserved best; retain all checkpoints."])
        return decision("CURRICULUM_REVIEW", ["Credible paired regression; diagnose allowed development families and create new qualified training examples."] if not protected else ["Credible aggregate regression; use a separately authorized development suite for diagnosis."])
    best_interval = best_comparison.get("paired", {}).get("ci95") if best_comparison else None
    effective_interval = best_interval or interval
    def no_credible_gain(item):
        comparison = item.get("best_comparison") or item
        previous_interval = comparison.get("paired", {}).get("ci95")
        return bool(previous_interval and previous_interval[0] <= 0 <= previous_interval[1])
    plateau = effective_interval[0] <= 0 <= effective_interval[1] and len(previous) >= 2 and all(no_credible_gain(item) for item in previous[-2:])
    if plateau and health.get("compute_budget_exhausted") is True and health.get("checkpoint_integrity_verified") is True:
        return decision("STOP", ["Three eligible windows show no credible gain; confirmed compute budget exhausted and checkpoint integrity verified. Retain evidence/checkpoints."])
    if interval[0] > 0 and effective_interval[0] > 0:
        scope = "within the explicitly reviewed subset; uncovered SME skills remain UNVERIFIED" if report.get("coverage_scope") == "reviewed_subset" else "within the frozen mandatory SME matrix"
        return decision("CONTINUE", [f"Credible paired native improvement {scope}; continue bounded training/evaluation."], True)
    return decision("CONTINUE", ["No statistically credible difference yet; bounded continuation with scheduled reevaluation, no champion claim."])


def curriculum_proposals(report: Mapping[str, Any], training_pool: Sequence[Scenario],
                         protected_pool: Sequence[Scenario] = ()) -> list[dict[str, Any]]:
    """Return new-example briefs referencing training IDs only, never holdout text.

    No generated answers, failing SPL, development prompt, or sealed patterns are
    returned. A brief requires independent owner qualification before use.
    """
    if report.get("gates", {}).get("protected"):
        raise ContractError("sealed evaluation cannot generate curriculum patterns")
    if any(case.use_class != "training" for case in training_pool):
        raise ContractError("curriculum examples must come from training pool")
    if any(case.use_class not in SEALED_CLASSES | {"development"} for case in protected_pool):
        raise ContractError("protected lineage pool has invalid audience")
    validate_pool((*training_pool, *protected_pool))
    weak_ops = {operation for operation, item in report.get("slices", {}).get("operations", {}).items()
                if item.get("regressions", 0) > 0 or item.get("candidate_pass", 0) < item.get("pairs", 0)}
    result = []
    for operation in sorted(weak_ops):
        source_ids = [case.case_id for case in training_pool if operation in case.operations]
        if source_ids:
            result.append({"operation": operation, "training_case_ids": source_ids,
                           "instruction": f"Create new independently qualified training scenarios for {operation} using training-pool lineage only.",
                           "requires_independent_qualification": True, "requires_authorized_dataset_review": True})
    return result
