"""Operator acceptance: atomic readiness publishing and real process recovery."""
from copy import deepcopy
import json

import pytest

from scripts.tests.test_model_lab_worker import publish_readiness as fake_snapshot
from spl_qlora_model_lab.contracts import ContractError
from spl_qlora_model_lab.smoke import run_smoke
from spl_qlora_model_lab.store import CapacityError
from spl_qlora_model_lab.worker import CompletedSnapshot, publish_readiness
from tests.model_lab.test_controller import setup_controller, run_body, drain


def test_publish_worker_receipt_atomically_without_overwriting(tmp_path):
    fixture = fake_snapshot(tmp_path, adapter=True)
    target = tmp_path / "published.json"
    result = publish_readiness(base_path=fixture["base_path"], adapter_path=fixture["adapter_path"],
                inference=fixture["inference"], checkpoint_metadata=fixture["checkpoint"], output=target)
    CompletedSnapshot(result).ensure_unchanged()
    assert json.loads(target.read_text()) == result
    first_bytes = target.read_bytes()
    with pytest.raises(ContractError):
        publish_readiness(base_path=fixture["base_path"], adapter_path=fixture["adapter_path"],
            inference=fixture["inference"], checkpoint_metadata=fixture["checkpoint"], output=target)
    assert target.read_bytes() == first_bytes
    assert not list(tmp_path.glob(".model-lab-ready-*"))


def test_publisher_never_writes_into_checkpoint_directory(tmp_path):
    fixture = fake_snapshot(tmp_path)
    from pathlib import Path
    target = Path(fixture["base_path"]) / "receipt.json"
    with pytest.raises(ContractError):
        publish_readiness(base_path=fixture["base_path"], adapter_path=None, inference=fixture["inference"],
                          checkpoint_metadata=fixture["checkpoint"], output=target)
    assert not target.exists()


def test_actual_process_crash_recovery_and_restart(tmp_path):
    result = run_smoke(tmp_path)
    assert result["status"] == "SIMULATION_ACCEPTANCE_PASS"
    assert result["comparable_native_pairs"] == 0
    assert result["crashed_worker_lease_recovered"] is True
    assert len(result["api_processes_started_and_stopped"]) == 2
    assert result["service_running"] is False
    assert result["native_acceptance"] == "BLOCKED"


def test_receipt_pagination_does_not_mutate_durable_rows(tmp_path):
    c, _, _, _ = setup_controller(tmp_path)
    c.create_run(run_body())
    drain(c)
    before = c.ledger.receipts("base-run")
    page = c.receipt_page("base-run")
    assert page["total"] == 3
    assert page["page_size"] == 20
    assert page["has_more"] is False
    assert c.receipt_page("base-run", 1)["receipts"] == []
    assert c.ledger.receipts("base-run") == before
    assert all(r["details"]["actual_rows_digest"] for r in page["receipts"])


def test_store_quota_pause_is_visible_without_destroying_evidence(tmp_path):
    c, _, _, _ = setup_controller(tmp_path)
    c.ledger.max_store_bytes = 1
    assert c.ledger.health()["status"] == "protected_pause"
    with pytest.raises(CapacityError):
        c.ledger.put("new", "new", {})
    assert len(c.ledger.list("checkpoint")) == 2
