"""The distinction between visible inventory, saved role hints and native proof."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json

import pytest

import domain_investigation as domains
from scripts.investigation_context import SOURCE_ENVIRONMENT
from spl_rag_context import build_resolved_domain_hints


QUESTION = "Which accounts had failed sign-ins preceding a successful sign-in on the same destination host?"
ROW = {
    "index": "lab",
    "sourcetype": "audit:system",
    "enabled": True,
    "capability": "authentication",
    "bindings": {"account": "actor", "destination": "endpoint", "outcome": "status", "realm": "tenant"},
    "outcomes": {"failure": "denied", "success": "granted"},
    "context": [{"field": "svc", "value": "login"}],
}
INVENTORY = {"indexes": [{"index": "lab", "sourcetypes": ["audit:system", "edge:network", "other:auth"]}]}
SAMPLE = {
    "account": "sample",
    "destination": "node01",
    "host": "node01",
    "realm": "example",
    "outcome": "granted",
    "raw": '{"type":"login", "status":"granted"}',
}
RESULT = {
    "index": "lab",
    "sourcetype": "audit:system",
    "failure_count": "5",
    "success_count": "2",
    "bound_count": "7",
    "records": "11",
    "witness": json.dumps(SAMPLE),
}


def test_atomic_settings_preserve_sibling_domains_and_do_not_appear_outside_visible_scope(tmp_path):
    path = tmp_path / "settings.json"
    network = {
        **ROW,
        "capability": "network",
        "sourcetype": "edge:network",
        "bindings": {},
        "context": [],
        "outcomes": {},
    }
    with ThreadPoolExecutor(max_workers=2) as pool:
        calls = [
            pool.submit(domains.save_domain_setting, row, INVENTORY, path=path) for row in (ROW, network)
        ]
        for call in calls:
            call.result()
    rows = domains.load_domain_settings(path)
    assert len(rows) == 2
    assert domains.visible_settings(QUESTION, {}, rows) == []
    assert domains.visible_settings("network connection activity?", INVENTORY, rows) == [network]
    assert domains.visible_settings(QUESTION, INVENTORY, rows) == [ROW]
    with pytest.raises(ValueError):
        domains.save_domain_setting(dict(ROW, index="other"), INVENTORY, path=path)
    with pytest.raises(ValueError):
        domains.save_domain_setting(dict(ROW, bindings={"outcome": "eval(a)"}), INVENTORY, path=path)


def test_selected_mapping_requires_window_proof_and_tampering_invalidates_source(monkeypatch, tmp_path):
    monkeypatch.setattr(domains, "SETTINGS_PATH", tmp_path / "settings.json")
    domains.save_domain_setting(ROW, INVENTORY)
    candidates = domains.sequence_candidates(QUESTION, {}, INVENTORY)
    query_args = []

    def run(args, **kw):
        assert kw["intent"] == "domain_mapping_verification"
        query_args.append(args)
        return {"structured": {"truncated": False, "results": [deepcopy(RESULT)]}}

    check = domains.verify_sequence_sources(candidates, "1000", "2000", run)
    assert len(query_args) == 1 and query_args[0]["earliest_time"] == "1000"
    assert "other:auth" not in query_args[0]["query"]
    (source,) = check["verified_sources"]
    assert source["account_field"] == "actor" and source["destination_field"] == "endpoint"
    assert check["unverified_sources"][0]["dataset"]["sourcetype"] == "other:auth"
    assert domains.validate_sequence_source(source, "1000", "2000")
    assert not domains.validate_sequence_source(source, "900", "2000")
    assert not domains.validate_sequence_source(dict(source, destination_field="client"), "1000", "2000")
    forged = deepcopy(source)
    forged["verification"]["result"]["failure_count"] = "400"
    assert not domains.validate_sequence_source(forged, "1000", "2000")
    domains.save_domain_setting(dict(ROW, enabled=False), INVENTORY)
    assert not domains.validate_sequence_source(source, "1000", "2000")
    disabled = domains.verify_sequence_sources(
        domains.sequence_candidates(QUESTION, {}, INVENTORY),
        "1000",
        "2000",
        lambda *a, **k: pytest.fail("No enabled mappings"),
    )
    assert not disabled["verified_sources"]
    assert "Domain mapping disabled" in [r["reason"] for r in disabled["unverified_sources"]]


def test_only_completed_native_probes_qualify_a_mapping():
    candidates = domains.sequence_candidates(QUESTION, {}, INVENTORY, settings=[ROW])
    for response in (
        {"results": [], "truncated": False},
        {"results": [RESULT], "truncated": True},
        {"results": [dict(RESULT, witness="null")], "truncated": False},
    ):
        discovered = domains.verify_sequence_sources(
            candidates, "1000", "2000", lambda *a, **k: {"structured": response}
        )
        assert not discovered["verified_sources"] and discovered["unverified_sources"]


def test_rag_advisory_names_configured_roles_only_for_visible_relevant_pairs(tmp_path, monkeypatch):
    monkeypatch.setattr(domains, "SETTINGS_PATH", tmp_path / "settings.json")
    monkeypatch.setattr("spl_rag_context.resolve_authoritative_domains_for_question", lambda *a, **k: [])
    domains.save_domain_setting(ROW, INVENTORY)
    token = SOURCE_ENVIRONMENT.set(INVENTORY)
    try:
        packet = build_resolved_domain_hints(QUESTION, intent="authentication_activity")
        assert "configured authentication domain" in packet and "account=actor" in packet
        assert "endpoint" in packet and "denied" not in packet
        assert not build_resolved_domain_hints("Network flow activity?", intent="connection_activity")
    finally:
        SOURCE_ENVIRONMENT.reset(token)


def test_linux_ssh_witness_rejects_client_host_sudo_or_ambiguous_credential_scope():
    setting = dict(
        ROW,
        bindings={"account": "acct", "destination": "host", "outcome": "res"},
        outcomes={"success": "success", "failure": "failed"},
        context=[
            {"field": "type", "value": "USER_AUTH"},
            {"field": "exe", "value": "/usr/sbin/sshd"},
            {"field": "terminal", "value": "ssh"},
        ],
    )
    sample = {
        "outcome": "success",
        "account": "jane",
        "destination": "server",
        "host": "server",
        "raw": 'type=USER_AUTH msg=audit(123:1): op=PAM:authentication acct="jane" exe="/usr/sbin/sshd" '
        "hostname=client terminal=ssh res=success",
    }
    assert domains._witness(setting, sample)
    assert not domains._witness(setting, {**sample, "destination": "client"})
    assert not domains._witness(
        setting, {**sample, "raw": sample["raw"].replace("/usr/sbin/sshd", "/usr/bin/sudo")}
    )
    assert not domains._witness(dict(setting, context=[]), sample)


def test_second_domain_changes_native_probe_priority_without_granting_execution(tmp_path, monkeypatch):
    from source_selection import evidence_requirements, order_candidates

    monkeypatch.setattr(domains, "SETTINGS_PATH", tmp_path / "settings.json")
    process = dict(ROW, sourcetype="edge:network", capability="process", bindings={}, outcomes={}, context=[])
    domains.save_domain_setting(ROW, INVENTORY)
    domains.save_domain_setting(process, INVENTORY)
    request = evidence_requirements("Show process creation records")
    candidates = [{"dataset": {k: row[k] for k in ("index", "sourcetype")}} for row in (ROW, process)]
    ranked = order_candidates(candidates, INVENTORY, request)
    assert ranked[0]["dataset"] == candidates[1]["dataset"]
    first = ranked[0]["assessment"]
    assert first["semantic_status"] == first["execution_readiness"] == "unverified"
    assert first["supporting_evidence"][-1]["supports"] == "probe_priority_only"
    assert first["supporting_evidence"][-1]["terms"] == ["process"]


def test_lookback_census_keeps_answer_and_preceding_failures_distinct():
    candidates = domains.sequence_candidates(QUESTION, {}, INVENTORY, settings=[ROW])
    args = []

    def execute(query_args, **_):
        args.append(query_args)
        row = dict(RESULT, context_failures="3", context_bound_failures="2")
        return {"structured": {"truncated": False, "results": [row]}}

    verified = domains.verify_sequence_sources(candidates, "1000", "2000", execute, context_earliest="400")
    assert args[0]["earliest_time"] == "400" and args[0]["latest_time"] == "2000"
    assert "lg_answer=if(_time>=1000,1,0)" in args[0]["query"]
    (source,) = verified["verified_sources"]
    assert source["evidence"]["failure_records"] == 5
    assert source["evidence"]["context_bound_failure_records"] == 2
    assert source["evidence"]["incomplete_entity_records"] == 1
    assert domains.validate_sequence_source(source, "1000", "2000", context_earliest="400")
    assert not domains.validate_sequence_source(source, "400", "2000", context_earliest="400")
    assert not domains.validate_sequence_source(source, "1000", "2000")


def test_witness_must_have_observed_roles_and_outcome_and_complete_native_xml():
    assert domains._witness(ROW, SAMPLE)
    for changes in (
        {"account": "-"},
        {"destination": ""},
        {"realm": None},
        {"outcome": "unknown"},
        {"raw": "<Event xmlns='windows'><System>"},
    ):
        assert not domains._witness(ROW, {**SAMPLE, **changes})
