"""Synthetic role compatibility remains distinct from inventory and SPL accuracy."""
from concurrent.futures import ThreadPoolExecutor
import copy
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from scripts import model_provider_health

from scripts.model_provider_health import (
    assess_provider_health, connection_fingerprint, qualification_evidence,
    qualification_for, remember_qualification, remember_role_qualification,
    validation_settings_for_role,
)


CONNECTION = dict(connection_id="role-fixture", provider="openai_compatible", runner="vllm",
                  endpoint="http://fixture/v1", api_key="private-fixture-key", enabled=True,
                  verify_tls=True)
MODEL = "organization/exact-identity"
ROLE = "OLLAMA_MODEL_QUERY_WRITER"
SETTINGS = validation_settings_for_role(ROLE, {})
PROOF = dict(connectivity={"status": "pass"}, discovery={"status": "pass"}, models=[MODEL],
             generation={"status": "pass"}, structured_output={"status": "pass"})


@pytest.fixture(autouse=True)
def isolated_qualification_cache():
    with patch.object(model_provider_health, "_QUALIFICATIONS", {}):
        yield


def assess(values=None):
    with ThreadPoolExecutor(max_workers=3) as pool, patch(
        "scripts.model_provider_transport.discover_connection", return_value=PROOF
    ) as discover:
        service = SimpleNamespace(_pool=pool, budget=1, mcp_probe=lambda values:
            dict(status="pass", message="OK", control="cfg-splunk-mcp"))
        result = assess_provider_health(service, dict(provider_connections={CONNECTION["connection_id"]: CONNECTION},
            provider_roles={ROLE: dict(connection_id=CONNECTION["connection_id"], model=MODEL)},
            values={"ENV_PROFILE_AUTO_REFRESH_ENABLED": "0", **(values or {})}, environment={"ready": True}))
    assert discover.call_count == 1  # inventory only; no synthetic generation on health polling
    return result


def test_generic_json_smoke_does_not_establish_role_contract_memory_or_accuracy():
    evidence = qualification_evidence(CONNECTION, MODEL, PROOF, role=ROLE, settings=SETTINGS)
    assert evidence["endpoint_reachable"]["status"] == "pass"
    assert evidence["model_available"]["status"] == "pass"
    for dimension in ("role_output_contract", "memory_fit", "task_accuracy"):
        assert evidence[dimension]["status"] == "unknown"
    assert "private-fixture-key" not in json.dumps(evidence)
    assert evidence["runner_version"] is None
    assert evidence["model_digest"] is None


def test_explicit_role_proof_preserves_test_identity_and_does_not_claim_accuracy():
    proof = {**PROOF, "role_output_contract": {"status": "pass", "detail": "complete_writer_schema"},
             "task_accuracy": {"status": "pass"}, "memory_fit": {"status": "pass"}}
    evidence = remember_role_qualification(CONNECTION, MODEL, proof, role=ROLE, settings=SETTINGS)["validation"]
    assert evidence["role_output_contract"]["status"] == "pass"
    assert evidence["tested_at"].endswith("+00:00")
    assert evidence["model"] == MODEL
    assert evidence["settings"] == SETTINGS
    assert evidence["memory_fit"]["status"] == evidence["task_accuracy"]["status"] == "unknown"
    assert qualification_for(CONNECTION, MODEL, role="planner", settings=SETTINGS) == {}


def test_role_proof_is_stale_after_settings_endpoint_artifact_or_runner_change():
    proof = {**PROOF, "role_output_contract": {"status": "pass"}}
    remember_role_qualification(CONNECTION, MODEL, proof, role=ROLE, settings=SETTINGS)
    assert qualification_for(CONNECTION, MODEL, role=ROLE, settings=SETTINGS)
    for change in ({"endpoint": "http://other/v1"}, {"runner_version": "new"},
                   {"model_digest": "updated-artifact"}, {"capability_overrides": {"json_mode": True}},
                   {"runner": "llama_cpp"}):
        assert qualification_for({**CONNECTION, **change}, MODEL, role=ROLE, settings=SETTINGS) == {}
    assert qualification_for(CONNECTION, MODEL, role=ROLE,
                             settings={**SETTINGS, "num_predict": "1024"}) == {}


def test_capability_snapshot_change_invalidates_role_proof():
    remember_role_qualification(CONNECTION, MODEL, PROOF, role=ROLE, settings=SETTINGS, capability_identity="first")
    assert qualification_for(CONNECTION, MODEL, role=ROLE, settings=SETTINGS, capability_identity="first")
    assert qualification_for(CONNECTION, MODEL, role=ROLE, settings=SETTINGS, capability_identity="next") == {}


def test_health_inventory_is_not_role_contract_proof():
    result = assess()
    row = result["models"][0]
    assert row["status"] == "available"
    assert row["validation"]["model_available"]["status"] == "pass"
    assert row["validation"]["role_output_contract"]["status"] == "unknown"
    assert row["validation"]["tested_at"] is None
    assert row["validation"]["freshness"] == "not_checked"
    assert not result["accuracy_validated"]


def test_health_reports_cached_failure_separately_from_model_available():
    remember_role_qualification(CONNECTION, MODEL, {**PROOF,
        "role_output_contract": {"status": "fail", "detail": "reasoning_only_exhaustion"}}, role=ROLE, settings=SETTINGS)
    result = assess()
    row = result["models"][0]
    assert row["status"] == "available"
    assert row["validation"]["role_output_contract"]["status"] == "fail"
    assert row["validation"]["freshness"] == "current"
    assert any(check["id"] == "role-contract-" + ROLE and check["status"] == "error" for check in result["checks"])
    changed = assess({"OLLAMA_WRITER_THINKING_CONTROL": "disabled"})
    assert changed["models"][0]["validation"]["role_output_contract"]["status"] == "unknown"
    assert changed["models"][0]["validation"]["freshness"] == "stale"


def test_validation_settings_follow_role_overrides_and_preserve_zero_temperature():
    values = {"OLLAMA_NUM_CTX": "4096", "OLLAMA_NUM_PREDICT": "1024",
              "OLLAMA_WRITER_NUM_PREDICT": "512", "OLLAMA_WRITER_THINKING_CONTROL": "disabled",
              "OLLAMA_STRUCTURED_TEMPERATURE": "0"}
    settings = validation_settings_for_role(ROLE, values)
    assert settings == validation_settings_for_role("writer", values)
    assert settings["num_ctx"] == "4096"
    assert settings["num_predict"] == "512"
    assert settings["thinking_control"] == "disabled"
    assert settings["temperature"] == "0"
    assert validation_settings_for_role("planner", values)["thinking_control"] == "default"


def test_cache_cannot_be_mutated_by_callers():
    proof = copy.deepcopy(PROOF)
    remember_qualification(CONNECTION, "copy-fixture", proof)
    proof["models"].append("unreviewed")
    returned = qualification_for(CONNECTION, "copy-fixture")
    returned["generation"]["status"] = "fail"
    assert qualification_for(CONNECTION, "copy-fixture")["generation"]["status"] == "pass"
    assert "unreviewed" not in qualification_for(CONNECTION, "copy-fixture")["models"]


def test_explicit_capability_override_change_stales_settings_without_exposing_contents():
    values = {"MODEL_CAPABILITY_OVERRIDES": '[{"private":"not a capability"}]'}
    settings = validation_settings_for_role(ROLE, values)
    assert "private" not in json.dumps(settings)
    assert settings != validation_settings_for_role(ROLE, {})


def test_identity_hash_contains_no_credentials_or_endpoint_secrets():
    identity = connection_fingerprint(CONNECTION, MODEL, role=ROLE, settings=SETTINGS)
    assert len(identity) == 64
    assert "fixture" not in identity
