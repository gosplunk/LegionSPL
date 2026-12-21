"""Validate a proposed runner switch before publishing any routes."""
from __future__ import annotations

import time

from ollama_client import bounded_generation_options

from scripts.investigation_context import InvestigationCancelled
from scripts.model_provider_health import remember_role_qualification, validation_runtime_role, validation_settings_for_role
from scripts.model_provider_transport import ProviderError, qualify_connection
from scripts.role_output_contracts import switch_role_contracts


def verify_switch_roles(connection: dict, roles: list[dict], values: dict) -> dict:
    """Run fresh checks against the proposed connection only, without using a fallback."""
    checks = {"generation": {"status": "skipped", "message": "No role generated a response."},
              "role_checks": {"status": "skipped", "message": "No role checked."}}
    failures = []
    deadline = time.monotonic() + 600
    # Test the critical machine-final contract first so a broken writer is actionable early.
    ordered = sorted(roles, key=lambda row: row["role"] != "OLLAMA_MODEL_QUERY_WRITER")
    completed = 0
    for row in ordered:
        role, model = row["role"], row["model_id"]
        scope = ""
        generated = False
        try:
            for index, contract in enumerate(switch_role_contracts(role)):
                scope = contract["evidence_scope"]
                call_role = contract.get("call_role", role)
                settings = validation_settings_for_role(call_role, values)
                try:
                    options = bounded_generation_options(validation_runtime_role(call_role, values), values=values)
                except ValueError:
                    raise ProviderError("role_generation_budget_invalid") from None
                options.update(contract.get("generation_options", {}))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ProviderError("switch_verification_deadline_exhausted")
                timeout = min(remaining, float(values.get("AGTSMITH_OLLAMA_REQUEST_TIMEOUT_SEC") or 180))
                result = qualify_connection(connection, model, timeout=timeout, role=call_role,
                    generation_options=options, thinking_control=settings["thinking_control"], switch_contract=contract)
                generated = result["generation"]["status"] == "pass"
                if result["structured_output"]["status"] != "pass" or result["role_output_contract"]["status"] != "pass":
                    raise ProviderError(result["structured_output"]["detail"])
                if index == 0:
                    primary_result = result
            settings = validation_settings_for_role(role, values)
            remember_role_qualification(connection, model, primary_result, role=role, settings=settings,
                                        capability_identity=primary_result.get("capability_identity", ""))
            completed += 1
        except InvestigationCancelled:
            raise
        except Exception as exc:
            reason = str(exc) if isinstance(exc, ProviderError) else "role_validation_failed"
            failures.append({"role": role, "label": row["label"], "model_id": model, "reason": reason, "contract": scope})
            checks["generation"] = {"status": "pass" if generated else "error",
                                    "message": "Model generated a final response." if generated else reason}
            checks["role_checks"] = {"status": "error", "message": f'{row["label"]}: {reason}'}
            break
    if roles and not failures:
        checks["generation"] = {"status": "pass", "message": "All assigned models generated final responses."}
        checks["role_checks"] = {"status": "pass", "message": f"{completed} role assignments passed."}
    return {"checks": checks, "failures": failures, "roles_passed": completed}
