"""Explicit saved-stack validation through the existing bounded provider client.

This module is never invoked by automatic availability polling. Synthetic model
output is inspected locally and is never submitted to Splunk.
"""
from __future__ import annotations

import copy
import math
import time

from scripts.investigation_context import InvestigationCancelled, check_investigation_cancelled
from scripts.model_provider_config import canonical_role_key
from scripts.model_provider_health import (
    current_capability_identity, qualification_evidence, qualification_for,
    remember_role_qualification, validation_settings_for_role,
)
from scripts.model_provider_transport import qualify_connection
from scripts.runtime_config import bound_investigation_timeout


def _public_evidence(result: dict, *, cached: bool = False) -> dict:
    evidence = copy.deepcopy(result["validation"])
    evidence.update(cache_hit=cached, freshness="current" if evidence.get("tested_at") else "not_checked")
    for stage in ("generation", "structured_output"):
        evidence[stage] = copy.deepcopy(result.get(stage, {"status": "unknown", "detail": "not_checked"}))
    for key in ('completion', 'test_budget_seconds', 'reasoning_control_verification', 'tested_capability_identity'):
        if key in result:
            evidence[key] = copy.deepcopy(result[key])
    return evidence


def validate_stack_roles(connections: dict, roles: dict, values: dict, timeout: float = 20.0) -> list[dict]:
    """Use one deadline across roles, retaining exact assignment/settings identity.

    A repeated explicit validation can reuse a current result and proceed to the
    next role. Passing a writer smoke test proves its transport/output contract,
    never dataset authorization, memory fit, or task accuracy.
    """
    timeout = float(timeout)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("model_validation_requires_finite_positive_deadline")
    deadline = time.monotonic() + bound_investigation_timeout(timeout)
    evidence = []
    priority = {'OLLAMA_MODEL_QUERY_WRITER': 0, 'OLLAMA_MODEL_QUERY_REPAIR': 1}
    ordered = sorted(roles.items(), key=lambda item: priority.get(canonical_role_key(item[0]), 2))
    # Provider IDs may contain commas. A migrated ordered chain has explicit slots.
    candidates = ((key, {**assignment, "model": model})
                  for key, assignment in ordered
                  for model in (assignment.get("fallback_model_ids") or [assignment.get("model", "")]))
    for key, assignment in candidates:
        check_investigation_cancelled()
        role = canonical_role_key(key)
        model = str(assignment.get("model") or "")
        connection = connections.get(assignment.get("connection_id", ""), {})
        settings = validation_settings_for_role(role, values)
        capability_identity = current_capability_identity(connection, model) if connection and model else ""
        proof = qualification_for(connection, model, role=role, settings=settings,
                                  capability_identity=capability_identity)
        from scripts.inference_capabilities import cached_capabilities, role_verification_requires_renewal
        capabilities = cached_capabilities(connection, model) if connection and model else None
        renewal_needed = (settings['thinking_control'] == 'default' and capabilities is not None
                          and role_verification_requires_renewal(capabilities, role))
        if proof.get("validation") and not renewal_needed:
            evidence.append(_public_evidence(proof, cached=True))
            continue

        unavailable = (not connection or not connection.get("enabled", True) or
                       assignment.get("config_error") or not model)
        legacy_list = assignment.get("legacy_fallback_list") and "," in model
        remaining = deadline - time.monotonic()
        if unavailable or legacy_list or remaining <= .01:
            reason = ("invalid_or_unassigned_connection" if unavailable else
                      "validate_legacy_fallback_candidates_individually" if legacy_list else
                      "stack_validation_deadline_exhausted")
            skipped = {"generation": {"status": "skipped", "detail": reason},
                       "structured_output": {"status": "skipped", "detail": reason}}
            receipt = qualification_evidence(connection, model, skipped, role=role, settings=settings,
                                              capability_identity=capability_identity)
            receipt["tested_at"] = None
            evidence.append(_public_evidence({**skipped, "validation": receipt}))
            continue
        try:
            options = {"num_ctx": int(settings["num_ctx"]), "num_predict": int(settings["num_predict"]),
                       "temperature": float(settings["temperature"]), "seed": int(settings["seed"])}
            if not math.isfinite(options["temperature"]):
                raise ValueError("model_validation_invalid_temperature")
            result = qualify_connection(connection, model, timeout=remaining, role=role,
                generation_options=options, thinking_control=settings["thinking_control"])
        except InvestigationCancelled:
            raise
        except Exception as exc:
            from scripts.inference_contract import transport_failure
            # Arbitrary provider exception prose can contain credentials or user
            # prompts. Keep only fixed classification here, and retain no raw body.
            kind = getattr(exc, "failure_kind", None) or transport_failure(exc)
            result = {"generation": {"status": "fail", "detail": "model_validation_" + kind},
                      "structured_output": {"status": "skipped", "detail": "generation_not_confirmed"}}
        capability_identity = result.get("capability_identity") or current_capability_identity(connection, model)
        proof = remember_role_qualification(connection, model, result, role=role, settings=settings,
                                            capability_identity=capability_identity)
        evidence.append(_public_evidence(proof))
    return evidence
