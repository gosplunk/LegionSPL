"""Durable checkpoint evaluation orchestration; advice never mutates training."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import uuid

from .analytics import compare_checkpoints, curriculum_proposals, recommend
from .contracts import (Checkpoint, ContractError, InferenceContract, Receipt, Scenario,
                        SEALED_CLASSES, compare_rows, digest, validate_pool)
from .intake import validate_judge_mapping
from .policy import UnsafeQuery, UnsupportedQuery, extract_spl, scoped_query
from .store import Conflict
from .transports import EvaluationFault


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise ValueError("identifier must contain 1–128 letters/numbers/_.:-")
    return value


def utcnow():
    return datetime.now(timezone.utc).isoformat()


class Controller:
    def __init__(self, ledger, *, worker=None, native=None, judge=None, allowed_indexes=()):
        self.ledger = ledger
        self.worker, self.native, self.judge = worker, native, judge
        self.allowed_indexes = tuple(allowed_indexes)
        self.worker_id = f"model-lab:{os.getpid()}:{uuid.uuid4().hex[:8]}"
        # Persist evaluator identity alongside every result. Changes to policy,
        # comparison or transport semantics require a paired rerun/rebaseline.
        self.grader_digest = digest({name: hashlib.sha256((Path(__file__).parent / name).read_bytes()).hexdigest()
                                    for name in ("contracts.py", "policy.py", "intake.py", "transports.py", "controller.py", "analytics.py")})

    def register_inference(self, body):
        contract = InferenceContract.from_dict(body)
        self.ledger.put("inference", contract.digest, contract.to_dict())
        return contract

    def register_checkpoint(self, body):
        checkpoint = Checkpoint.from_dict(body)
        identifier(checkpoint.checkpoint_id)
        inference = InferenceContract.from_dict(self.ledger.get("inference", checkpoint.inference_digest))
        if checkpoint.tokenizer_revision != inference.tokenizer_revision:
            raise ContractError("checkpoint/inference tokenizer revision mismatch")
        self.ledger.put("checkpoint", checkpoint.checkpoint_id, checkpoint.to_dict())
        return checkpoint

    def admit_cases(self, cases, *, manifest_hash, issuer, evidence_source, judge_contracts=None):
        """Only trusted CLI intake calls this; never exposed to model/HTTP clients."""
        if evidence_source not in ("native", "simulation"):
            raise ContractError("intake requires native owner qualification or explicit simulation")
        current = [Scenario.from_dict(c) for c in self.ledger.list("scenario")]
        additions = [c for c in cases if c.case_id not in {old.case_id for old in current}]
        validate_pool((*current, *additions))
        for case in cases:
            identifier(case.case_id)
            if case.use_class in SEALED_CLASSES:
                raise ContractError("sealed evaluation requires separate process authorization")
            if not set(case.indexes) <= set(self.allowed_indexes):
                raise ContractError("case outside configured lab index allowlist")
            case.ensure_live()
        judge_contracts = judge_contracts or {}
        for case in cases:
            if case.case_id in judge_contracts:
                validate_judge_mapping(case, judge_contracts[case.case_id])
        for case in cases:
            # A case is executable only after both immutable admission and body
            # exist. An interrupted import can be repeated idempotently.
            self.ledger.put("scenario", case.case_id, case.to_dict())
            self.ledger.put("admission", case.case_id, {"manifest_hash": manifest_hash, "issuer": issuer,
                            "evidence_source": evidence_source, "scenario_digest": case.digest})
            if case.case_id in judge_contracts:
                self.ledger.put("judge_contract", case.case_id, judge_contracts[case.case_id])

    def create_campaign(self, body):
        if set(body) != {"id", "name", "baseline_id", "benchmark_id"}:
            raise ValueError("campaign requires id,name,baseline_id,benchmark_id")
        for key in ("id", "baseline_id", "benchmark_id"):
            identifier(body[key])
        if not isinstance(body["name"], str) or not body["name"].strip() or len(body["name"]) > 256:
            raise ValueError("campaign name required, maximum 256 characters")
        base = Checkpoint.from_dict(self.ledger.get("checkpoint", body["baseline_id"]))
        if base.adapter_digest is not None:
            raise ContractError("campaign baseline must be an actual base checkpoint")
        self.ledger.put("campaign", body["id"], body)
        return body

    def create_run(self, body):
        if set(body) != {"id", "campaign_id", "checkpoint_id", "case_ids"}:
            raise ValueError("run requires id,campaign_id,checkpoint_id,case_ids")
        for key in ("id", "campaign_id", "checkpoint_id"):
            identifier(body[key])
        if not isinstance(body["case_ids"], list) or len(body["case_ids"]) > 2000:
            raise ValueError("case_ids must be array, maximum 2000")
        if not body["case_ids"] or len(body["case_ids"]) != len(set(body["case_ids"])):
            raise ValueError("nonempty unique case_ids required")
        campaign = self.ledger.get("campaign", body["campaign_id"])
        checkpoint = Checkpoint.from_dict(self.ledger.get("checkpoint", body["checkpoint_id"]))
        baseline = Checkpoint.from_dict(self.ledger.get("checkpoint", campaign["baseline_id"]))
        if any(getattr(checkpoint, k) != getattr(baseline, k) for k in ("base_repo", "base_revision", "base_weight_digest", "inference_digest")):
            raise ContractError("checkpoint and baseline require identical frozen base and inference")
        cases = [Scenario.from_dict(self.ledger.get("scenario", identifier(c))) for c in body["case_ids"]]
        for case in cases:
            case.ensure_live()
            if case.benchmark_digest != campaign["benchmark_id"] or case.use_class != "development":
                raise ContractError("run requires matching frozen development benchmark")
            admission = self.ledger.get("admission", case.case_id)
            if admission["scenario_digest"] != case.digest:
                raise ContractError("case admission integrity mismatch")
        # All runs in a campaign freeze precisely the same eligible population.
        for prior in self.ledger.runs(campaign_id=body["campaign_id"]):
            if prior["campaign_id"] == body["campaign_id"] and {t["case_id"] for t in prior["tasks"]} != set(body["case_ids"]):
                raise ContractError("campaign population changed: create a new paired campaign")
        self.ledger.put("campaign_population", body["campaign_id"], {"case_ids": sorted(body["case_ids"])})
        return self.ledger.create_run(body["id"], body["campaign_id"], body["checkpoint_id"], body["case_ids"])

    def _receipt(self, checkpoint, case, verdict, *, category=None, source="controller", query=None,
                 response=None, screen=None, native_result=None, details=None, costs=None):
        native_result = native_result or {}
        return Receipt(receipt_id=uuid.uuid4().hex, checkpoint_id=checkpoint.checkpoint_id,
                       case_id=case.case_id, benchmark_digest=case.benchmark_digest,
                       inference_digest=checkpoint.inference_digest, fixture_digest=case.fixture_digest,
                       scenario_digest=case.digest, oracle_digest=case.oracle_digest,
                       use_class=case.use_class, verdict=verdict, evidence_source=source,
                       completed_at=utcnow(), failure_category=category,
                       native_job_id=native_result.get("job_id"), query_hash=digest(query) if query else None,
                       response_hash=digest(response) if response is not None else None,
                       screen_verdict=screen.get("verdict") if screen else None,
                       grader_digest=self.grader_digest,
                       details=details or {}, costs=costs or {}).to_dict()

    def evaluate(self, checkpoint, case):
        inference = InferenceContract.from_dict(self.ledger.get("inference", checkpoint.inference_digest))
        admission = self.ledger.get("admission", case.case_id)
        query, response, screen, costs = None, None, None, {}
        try:
            case.ensure_live()
            if case.use_class != "development" or case.task_family != "generate":
                raise EvaluationFault("ORACLE_INVALID")
            if not self.worker:
                raise EvaluationFault("RUNNER_FAILURE")
            if admission["evidence_source"] == "simulation" and getattr(self.worker, "evidence_source", "native") != "simulation":
                raise EvaluationFault("PROVENANCE_INVALID")
            response, costs = self.worker.infer(checkpoint, inference, case)
            case.ensure_live()
            candidate = extract_spl(response)
            query = scoped_query(candidate, case, self.allowed_indexes)
            if self.judge:
                try:
                    contract = self.ledger.get("judge_contract", case.case_id)
                    screen = self.judge.screen(validate_judge_mapping(case, contract), candidate)
                except KeyError:
                    screen = {"verdict": "UNKNOWN", "reason": "no explicit qualified V1 mapping"}
                except EvaluationFault:
                    screen = {"verdict": "UNKNOWN", "reason": "screening backend unavailable"}
            if not self.native:
                return self._receipt(checkpoint, case, "SCREENED_ONLY", source="screen", query=query,
                                     response=response, screen=screen, costs=costs,
                                     details={"candidate_spl": candidate, "native": "UNTESTED"})
            result = self.native.execute(query, case)
            case.ensure_live()
            comparison = compare_rows(result["rows"], case.expected_rows, columns=case.columns,
                                      column_types=case.column_types, ordered=case.ordered,
                                      numeric_tolerance=case.numeric_tolerance, qualified_zero=case.qualified_zero)
            if set(result.get("columns", ())) != set(case.columns):
                from .contracts import Comparison
                comparison = Comparison(False, "OUTPUT_SHAPE", "native field schema differs from qualified oracle")
            source = "native" if (getattr(self.native, "evidence_source", None) == "native" and
                     getattr(self.worker, "evidence_source", None) == "native" and admission["evidence_source"] == "native") else "simulation"
            costs = dict(costs) | {"native_seconds": result["elapsed_seconds"], "native_searches": result["native_searches"]}
            # Disagreement is a separate diagnostic, never overrides native truth.
            disagreement = screen is not None and screen.get("verdict") in ("PASS", "FAIL") and (screen["verdict"] == "PASS") != comparison.matched
            details = {"candidate_spl": candidate, "executed_spl": query, "comparison": comparison.to_dict(),
                       "actual_rows": result["rows"], "expected_row_count": len(case.expected_rows),
                       "actual_row_count": len(result["rows"]), "actual_rows_digest": digest(result["rows"]),
                       "screen_native_disagreement": disagreement, "diagnostic_category": "SCORER_CONFLICT" if disagreement else None,
                       "screen": screen, "operation": list(case.operations), "environment": case.environment_family,
                       "transport_types": result.get("transport_types", "simulation")}
            return self._receipt(checkpoint, case, "NATIVE_PASS" if comparison.matched else "NATIVE_FAIL",
                                 category=comparison.category, source=source, query=query, response=response,
                                 screen=screen, native_result=result, details=details, costs=costs)
        except UnsupportedQuery as exc:
            return self._receipt(checkpoint, case, "SCREENED_ONLY", source="screen", response=response,
                                 screen=screen, costs=costs, details={"policy_coverage": "UNTESTED", "reason": str(exc),
                                 "native": "UNTESTED", "model_error": False})
        except UnsafeQuery as exc:
            return self._receipt(checkpoint, case, "SAFETY_REJECTED", category="SAFETY", query=query,
                                 response=response, screen=screen, costs=costs,
                                 source="simulation" if getattr(self.worker, "evidence_source", None) == "simulation" else "controller",
                                 details={"reason": str(exc)})
        except ContractError as exc:
            category = "FIXTURE_EXPIRED" if "FIXTURE_EXPIRED" in str(exc) else "PROVENANCE_INVALID"
            return self._receipt(checkpoint, case, "BLOCKED", category=category, query=query,
                                 response=response, screen=screen, costs=costs)
        except EvaluationFault as exc:
            if exc.retryable:
                raise
            return self._receipt(checkpoint, case, "INCONCLUSIVE", category=exc.category, query=query,
                                 response=response, screen=screen, costs=costs)

    def run_once(self):
        self.ledger.worker_heartbeat(self.worker_id)
        task = self.ledger.claim(self.worker_id)
        if task is None:
            return False
        stop = threading.Event()
        def pulse():
            while not stop.wait(5):
                try:
                    self.ledger.heartbeat(task)
                    self.ledger.worker_heartbeat(self.worker_id)
                except (Conflict, OSError):
                    return
        thread = threading.Thread(target=pulse, daemon=True)
        thread.start()
        try:
            run = self.ledger.run(task["run_id"])
            checkpoint = Checkpoint.from_dict(self.ledger.get("checkpoint", run["checkpoint_id"]))
            case = Scenario.from_dict(self.ledger.get("scenario", task["case_id"]))
            try:
                receipt = self.evaluate(checkpoint, case)
            except EvaluationFault as exc:
                if task["attempt"] < 3:
                    self.ledger.retry(task, exc.category)
                    return True
                receipt = self._receipt(checkpoint, case, "INCONCLUSIVE", category=exc.category)
            self.ledger.finish(task, receipt)
        except Conflict:
            pass  # paused/revoked lease: stale inference cannot commit
        except (KeyError, ContractError, ValueError):
            self.ledger.retry(task, "PROVENANCE_INVALID")
        except Exception:
            # Library/protocol faults must not kill the durable worker or be
            # blamed on SPL semantics. Keep details out of evidence/logs.
            if task["attempt"] >= 3 and "checkpoint" in locals() and "case" in locals():
                self.ledger.finish(task, self._receipt(checkpoint, case, "INCONCLUSIVE", category="RUNNER_FAILURE"))
            else:
                self.ledger.retry(task, "RUNNER_FAILURE")
        finally:
            stop.set()
            thread.join(timeout=1)
        return True

    def register_health(self, body):
        from .contracts import TrainingHealth, utc_timestamp
        health = TrainingHealth.from_dict(body)
        checkpoint = Checkpoint.from_dict(self.ledger.get("checkpoint", health.checkpoint_id))
        if utc_timestamp(health.observed_at) < utc_timestamp(checkpoint.completed_at):
            raise ContractError("health snapshot predates checkpoint completion")
        self.ledger.put("training_health", health.checkpoint_id, health.to_dict())
        return health

    def register_coverage_policy(self, body):
        from .contracts import CoveragePolicy
        policy = CoveragePolicy.from_dict(body)
        self.ledger.get("campaign", policy.campaign_id)
        if self.ledger.runs(campaign_id=policy.campaign_id):
            raise ContractError("coverage policy must be frozen before campaign runs")
        self.ledger.put("campaign_coverage_policy", policy.campaign_id, policy.to_dict())
        return policy

    def report(self, run_id):
        run = self.ledger.run(run_id)
        campaign = self.ledger.get("campaign", run["campaign_id"])
        from .contracts import CoveragePolicy, SME_OPERATIONS
        try:
            policy = CoveragePolicy.from_dict(self.ledger.get("campaign_coverage_policy", run["campaign_id"]))
            required_operations = policy.required_operations
        except KeyError:
            policy, required_operations = None, SME_OPERATIONS
        cases = [Scenario.from_dict(self.ledger.get("scenario", t["case_id"])) for t in run["tasks"]]
        receipts = [Receipt.from_dict(r) for r in self.ledger.receipts(run_id, metadata_only=True)]
        campaign_runs = sorted(self.ledger.runs(campaign_id=run["campaign_id"]),
                               key=lambda item: (item["created"], item["id"]))
        # Earliest-created baseline is fixed even if a repeat completes first.
        baseline_run = next((r for r in campaign_runs if r["checkpoint_id"] == campaign["baseline_id"]), None)
        baseline = [Receipt.from_dict(r) for r in self.ledger.receipts(baseline_run["id"], metadata_only=True)] if baseline_run and baseline_run["state"] == "COMPLETED" else []
        baseline_identity = baseline_run["id"] if baseline else None
        cache = getattr(self, "_comparison_cache", {})
        self._comparison_cache = cache
        def comparison_for(left_run, left_receipts, right_run, right_receipts):
            # Complete receipts and completion digests are immutable. Cache only
            # complete comparisons; partial reports must refresh on every read.
            key = (left_run["id"], left_run["completion_digest"], right_run["id"], right_run["completion_digest"], tuple(required_operations))
            if key in cache:
                return cache[key]
            value = compare_checkpoints(left_receipts, right_receipts, cases, required_operations=required_operations)
            if left_run["state"] == right_run["state"] == "COMPLETED":
                if len(cache) >= 64:
                    cache.pop(next(iter(cache)))
                cache[key] = value
            return value
        report = dict(comparison_for(baseline_run, baseline, run, receipts)) if baseline else compare_checkpoints([], receipts, cases, required_operations=required_operations)
        report["coverage_policy"] = policy.to_dict() if policy else {"campaign_id": run["campaign_id"], "required_operations": list(SME_OPERATIONS), "review_reference": "docs/model-lab/MISSION.md"}
        report["baseline_run_id"] = baseline_identity
        current_checkpoint = Checkpoint.from_dict(self.ledger.get("checkpoint", run["checkpoint_id"]))
        best_run, best_receipts = baseline_run if baseline else None, baseline
        history = []
        # One completed run per earlier checkpoint; repeated seeds/reruns are
        # not additional windows. Step order is the training timeline.
        previous = {}
        for prior in campaign_runs:
            if prior["state"] != "COMPLETED" or prior["checkpoint_id"] in (campaign["baseline_id"], run["checkpoint_id"]):
                continue
            checkpoint = Checkpoint.from_dict(self.ledger.get("checkpoint", prior["checkpoint_id"]))
            if checkpoint.step >= current_checkpoint.step or prior["created"] > run["created"]:
                continue
            previous.setdefault(prior["checkpoint_id"], (checkpoint, prior))
        for checkpoint, prior in sorted(previous.values(), key=lambda item: (item[0].step, item[1]["created"], item[1]["id"])):
            prior_receipts = [Receipt.from_dict(r) for r in self.ledger.receipts(prior["id"], metadata_only=True)]
            if not baseline:
                continue
            prior_report = dict(comparison_for(baseline_run, baseline, prior, prior_receipts))
            against_best = comparison_for(best_run, best_receipts, prior, prior_receipts)
            prior_report["best_comparison"] = against_best
            history.append(prior_report)
            if against_best["recommendation"]["champion_eligible"]:
                best_run, best_receipts = prior, prior_receipts
        best_comparison = comparison_for(best_run, best_receipts, run, receipts) if best_run else None
        report["best_checkpoint"] = best_run["checkpoint_id"] if best_run else None
        report["best_run_id"] = best_run["id"] if best_run else None
        report["best_comparison"] = best_comparison
        report["history_windows"] = [{"checkpoint_id": prior["candidate_checkpoint"], "paired": prior["paired"],
                                       "gates": prior["gates"], "best_delta": prior["best_comparison"]["paired"]} for prior in history]
        try:
            from .contracts import TrainingHealth
            health = TrainingHealth.from_dict(self.ledger.get("training_health", run["checkpoint_id"])).to_dict()
        except KeyError:
            health = {}
        report["training_health"] = health
        report["recommendation"] = recommend(report, health=health, history=history, best_comparison=best_comparison)
        report["attempt_failures"] = self.ledger.attempts(run_id)
        training = [Scenario.from_dict(c) for c in self.ledger.list("scenario") if c["use_class"] == "training"]
        report["curriculum"] = curriculum_proposals(report, training, cases)
        report["run_state"] = run["state"]
        report["evidence_status"] = "NATIVE" if report["counts"]["comparable_native_pairs"] else "NO_COMPARABLE_NATIVE_PAIRS"
        return report

    def detail(self, run_id):
        page = self.receipt_page(run_id)
        return {"run": self.ledger.run(run_id), "report": self.report(run_id),
                "receipts": page["receipts"], "receipt_page": {k: v for k, v in page.items() if k != "receipts"}}

    def receipt_page(self, run_id, page=0):
        run = self.ledger.run(run_id)
        if type(page) is not int or not 0 <= page <= 100000:
            raise ValueError("receipt page outside limits")
        # Defence in depth even if a future authorized sealed runner is added.
        for task in run["tasks"]:
            if self.ledger.get("scenario", task["case_id"])["use_class"] in SEALED_CLASSES:
                return {"receipts": [], "total": 0, "page": page, "page_size": 20, "has_more": False, "sealed": True}
        total = self.ledger.receipt_count(run_id)
        receipts = []
        for body in self.ledger.receipts(run_id, limit=20, offset=page*20):
            receipt = Receipt.from_dict(body).public_dict()
            details = receipt.get("details", {})
            if "actual_rows" in details:
                rows = details["actual_rows"]
                preview = rows[:20]
                if len(json.dumps(preview).encode()) > 8192:
                    preview = []
                details.update(actual_rows=preview, actual_row_count=len(rows), actual_rows_digest=digest(rows),
                               actual_rows_truncated=len(preview) != len(rows))
            receipts.append(receipt)
        return {"receipts": receipts, "total": total, "page": page, "page_size": 20,
                "has_more": (page+1)*20 < total, "sealed": False}

    def workspace(self):
        return {"health": self.ledger.health(), "campaigns": self.ledger.list("campaign"),
                "checkpoints": self.ledger.list("checkpoint"), "runs": self.ledger.runs(),
                "case_ids": [c["case_id"] for c in self.ledger.list("scenario") if c["use_class"] == "development"]}
