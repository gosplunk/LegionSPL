"""Independent returned-record corpus through the real evidence contracts.

No semantic/execution decision, packet builder or proposal validator is mocked.
These are producer-boundary tests, not an authenticated/live graph claim. Model
proposals below are fixture inputs and never serve as the expected event facts.
"""
from copy import deepcopy
from datetime import datetime
import hashlib
import json
from pathlib import Path
import socket
from xml.etree import ElementTree

import pytest

from investigation_evidence import (
    build_evidence_packet,
    security_analysis_required,
    validate_security_analysis,
)
from authentication_sample_evidence import interpret_authentication_sample
from investigation_behaviors import build_attack_context
from investigation_pivots import build_investigation_pivots, resolve_investigation_pivot
from analyst_requirements import build_analyst_requirement_contract


FIXTURES = Path(__file__).parent / "fixtures" / "investigation_system"
CORPUS = json.loads((FIXTURES / "corpus_v1.json").read_text())
CASES = {case["id"]: case for case in CORPUS["cases"]}


@pytest.fixture(autouse=True)
def no_live_transport(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Independent corpus tests must not call live services")
    monkeypatch.setattr(socket.socket, "connect", forbidden)


def returned_result(case, *, rows=None, status=None):
    """A normalized transport-result fixture, not an execution-authority stub."""
    rows = deepcopy(case["records"] if rows is None else rows)
    status = status or case["expected"].get("execution_status", "complete")
    dataset = case["dataset"]
    return {
        "question": case["question"],
        "investigation_id": "synthetic-" + case["id"],
        "request_id": "synthetic-request-" + case["id"],
        "graph_checkpoint": {"version": "1.0", "persistent": True,
            "request_anchor_epoch": int(datetime.fromisoformat(
                CORPUS['window']['frozen_now_UTC'].replace('Z', '+00:00')).timestamp())},
        "selected_tool": "splunk_run_query",
        "execution_status": status,
        "supported": status == "complete",
        "query_args": {
            "query": f'search index="{dataset["index"]}" sourcetype="{dataset["sourcetype"]}"',
            "earliest_time": "-1h",
            "latest_time": "now",
            "row_limit": 100,
        },
        "results_complete": status == "complete",
        "requested_answer_complete": status == "complete",
        "rows_returned": len(rows),
        "total_rows": len(rows),
        "spl_results_preview": rows,
        "sample_rows": deepcopy(rows),
        "coverage_authority": {
            "datasets": [deepcopy(dataset)],
            "completeness_proven": False,
            "dataset_provenance": [{"dataset": deepcopy(dataset), "kind": "unknown"}],
        },
    }


def packet(case_id, **kwargs):
    case = CASES[case_id]
    return build_evidence_packet(case["question"], returned_result(case, **kwargs))


def proposal(**updates):
    value = {key: [] for key in (
        "interpretations", "hypotheses", "gaps", "limitations",
        "attack_candidates", "pivot_requests",
    )}
    value.update(updates)
    return value


def record_fact(value, fixture_record_id):
    return next(fact for fact in value["facts"] if fact["kind"] == "record"
                and fact["value"].get("record_id") == fixture_record_id)


def test_corpus_hash_and_expected_record_population_are_independent_inputs():
    manifest = json.loads((FIXTURES / "manifest.json").read_text())
    assert hashlib.sha256((FIXTURES / "corpus_v1.json").read_bytes()).hexdigest() == manifest["sha256"]
    assert manifest["case_ids"] == list(CASES)
    case = CASES["auth_distribution_with_alternatives"]
    failures = [row for row in case["records"] if row["res"] == "failed"]
    assert [row["record_id"] for row in failures] == case["expected"]["failure_record_ids"]
    assert len(failures) == 6
    assert len({row["_raw"] for row in failures}) == 5


def test_packet_keeps_duplicate_record_rows_and_distinct_ordinal_references():
    value = packet("auth_distribution_with_alternatives")
    assert len(value["records"]) == 8
    assert len({row["id"] for row in value["records"]}) == 8
    assert [row["fields"]["record_id"] for row in value["records"]] == [
        row["record_id"] for row in CASES["auth_distribution_with_alternatives"]["records"]
    ]
    assert len([fact for fact in value["facts"] if fact["kind"] == "record"]) == 8
    assert any("not verified unique real-world activities" in text for text in value["limitations"])


def test_packet_identity_and_typed_refs_are_stable_without_merging_cases():
    first = packet("benign_single_auth_failure")
    again = packet("benign_single_auth_failure")
    other = packet("documented_powershell_behavior")
    assert first == again
    assert first["packet_id"] != other["packet_id"]
    assert all(isinstance(fact["id"], str) for fact in first["facts"])
    refs = {first["query"]["id"], *(row["id"] for row in first["records"])}
    assert all(set(fact["source_refs"]) <= refs for fact in first["facts"])


def test_retained_preview_is_explicit_when_execution_returned_more_records():
    case = CASES["documented_powershell_behavior"]
    result = returned_result(case)
    result.update(rows_returned=20, total_rows=20)
    value = build_evidence_packet(case["question"], result)
    assert len(value["records"]) == 2
    assert value["query"]["completeness"]["rows_returned"] == 20
    assert value["query"]["completeness"]["preview_limited"] is True


def test_real_complete_zero_and_query_that_never_ran_have_different_facts():
    zero = packet("supported_zero")
    never = packet("not_executed")
    assert zero["query"]["executed"] is True
    assert never["query"]["executed"] is False
    assert not zero["records"] and not never["records"]
    assert [fact["value"]["rows_returned"] for fact in zero["facts"]
            if fact["kind"] == "query_result"] == [0]
    assert not any(fact["kind"] == "query_result" for fact in never["facts"])


def test_unexecuted_payload_cannot_launder_preview_into_observed_record_facts():
    case = CASES["documented_powershell_behavior"]
    value = build_evidence_packet(case["question"], returned_result(case, status="not_executed"))
    assert value["records"] == []
    assert value["facts"] == []


def test_rare_failure_corpus_has_no_witness_in_discovery_but_one_in_population():
    case = CASES["rare_failure_after_initial_sample"]
    discovery = [row for row in case["records"] if row["record_id"] in case["discovery_sample_record_ids"]]
    final_rows = [row for row in case["records"] if row["res"] == "failed"]
    assert len(discovery) == 50
    assert all(row["res"] == "success" for row in discovery)
    assert [row["record_id"] for row in final_rows] == case["expected"]["final_answer_record_ids"]
    value = build_evidence_packet(case["question"], returned_result(case, rows=final_rows))
    assert [row["fields"]["record_id"] for row in value["records"]] == ["rare-failure-outside-initial-50"]


def test_real_documented_auth_interpreter_does_not_require_a_positive_sample():
    case = CASES["rare_failure_after_initial_sample"]
    rows = case["records"][:50]
    source, reason = interpret_authentication_sample(
        {"structured": {"results": rows, "total_rows": len(rows), "truncated": False}},
        dataset=case["dataset"], earliest="-1h", latest="now", required_outcome="failure",
    )
    assert reason == ""
    assert source["context_predicates"] == [{"field": "type", "operator": "eq", "value": "USER_AUTH"}]
    assert source["binding"]["predicate_projection"]["failure"] == {
        "field": "res", "operator": "eq", "value": "failed",
    }
    assert source["binding"]["semantic_support"]["positive_failure_example_required"] is False
    assert source["binding"]["occurrence_evidence"]["failure_observed"] is False


def test_alias_record_fields_are_preserved_without_inventing_global_aliases():
    value = packet("renamed_auth_fields")
    fields = value["records"][0]["fields"]
    assert fields["ActivityClass"] == "authentication"
    assert fields["Verdict"] == "denied"
    assert "res" not in fields and "type" not in fields


def test_real_alternate_schema_interpreter_keeps_its_own_native_predicates():
    case = CASES["renamed_auth_fields"]
    source, reason = interpret_authentication_sample(
        {"structured": {"results": case["records"], "total_rows": 1, "truncated": False}},
        dataset=case["dataset"], earliest="-1h", latest="now", required_outcome="failure",
    )
    assert reason == ""
    assert source["context_predicates"] == [{"field": "ActivityClass", "operator": "eq", "value": "authentication"}]
    assert source["binding"]["predicate_projection"]["failure"] == {
        "field": "Verdict", "operator": "eq", "value": "denied",
    }


def test_process_behavior_corpus_has_native_xml_consistent_with_extracted_values():
    row = CASES["documented_powershell_behavior"]["records"][0]
    root = ElementTree.fromstring(row["_raw"])
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    assert root.find("e:System/e:EventID", ns).text == "1"
    provider = root.find("e:System/e:Provider", ns)
    assert provider.get("Name") == "Microsoft-Windows-Sysmon"
    assert provider.get("Guid").lower() == "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"
    native = {item.get("Name"): item.text for item in root.findall("e:EventData/e:Data", ns)}
    for key in ("Image", "CommandLine", "ParentImage", "ProcessGuid"):
        assert native[key] == row[key]
    assert row["Image"].lower().endswith("\\powershell.exe")
    assert "Write-Output" in row["CommandLine"]


def test_independent_native_process_corpus_reaches_real_catalog_bound_behavior():
    value = packet("documented_powershell_behavior")
    before = deepcopy(value)
    context = build_attack_context(value, {})
    assert context["status"] == "available"
    assert len(context["supported"]) == 1
    behavior = context["supported"][0]
    expected = CASES["documented_powershell_behavior"]["expected"]
    assert behavior["technique_id"] == expected["local_definition_external_id"]
    assert behavior["url"] == expected["definition_url"]
    assert behavior["evidence_refs"] == [record_fact(value, "process-powershell-observed")["id"]]
    assert behavior["source_definition"]["definition_sha256"]
    assert behavior["support_level"] == "supported"
    assert behavior["missing_evidence"] and behavior["alternatives"]
    assert "not malicious use" in behavior["rationale"]
    assert context["dataset"]["source_sha256"]
    assert value == before


@pytest.mark.parametrize("case_id", ["benign_single_auth_failure", "operational_application_performance"])
def test_unrelated_positive_rows_never_inherit_process_behavior_support(case_id):
    context = build_attack_context(packet(case_id), {})
    assert context["supported"] == []
    assert context["candidates"] == []


def test_actual_missing_catalog_is_unavailable_without_topic_fallback(tmp_path, monkeypatch):
    monkeypatch.setenv("AGTSMITH_ATTACK_CATALOG_PATH", str(tmp_path / "not-installed.json"))
    context = build_attack_context(packet("documented_powershell_behavior"), {})
    assert context["status"] == "unavailable"
    assert context["dataset"]["status"] == "missing"
    assert context["supported"] == []
    assert context["candidates"] == []


def test_operational_errors_do_not_force_security_analysis_or_attack_mapping():
    case = CASES["operational_application_performance"]
    assert sum(row["status"] >= 500 for row in case["records"]) == 2
    assert max(row["elapsed_ms"] for row in case["records"]) == 2700
    value = packet(case["id"])
    needed, reason = security_analysis_required(case["question"], value)
    assert needed is False
    assert reason == "ordinary_operational_request"


def test_relevant_positive_records_enable_specialist_but_zero_does_not():
    case = CASES["documented_powershell_behavior"]
    needed, _ = security_analysis_required(case["question"], packet(case["id"]))
    assert needed is True
    needed, _ = security_analysis_required("Investigate suspicious authentication behavior", packet("supported_zero"))
    assert needed is False


def test_benign_single_failure_analysis_remains_interpretation_not_facts():
    value = packet("benign_single_auth_failure")
    ref = record_fact(value, "auth-isolated-failure")["id"]
    before = deepcopy(value)
    clean = validate_security_analysis(proposal(
        interpretations=[{"text": "One failed authentication record is present; this alone does not establish an attack.",
                          "evidence_refs": [ref], "confidence": "low",
                          "rationale": "The cited record has native USER_AUTH and failed outcome."}],
        limitations=["A single failure can reflect a typing error or expired credential."],
    ), value)
    assert clean["status"] == "complete"
    assert clean["interpretation_is_fact"] is False
    assert clean["attack_candidates"] == []
    assert value == before


def test_repeated_auth_pattern_requires_alternatives_and_missing_evidence():
    value = packet("auth_distribution_with_alternatives")
    refs = [record_fact(value, rid)["id"] for rid in (
        "auth-failure-1", "auth-later-success",
    )]
    hypothesis = {"text": "Repeated failure records followed by success warrant review.",
                  "evidence_refs": refs, "missing_evidence": ["Whether the user or service expected these failures."],
                  "alternatives": ["Misconfigured credentials", "Authorized testing"]}
    good = validate_security_analysis(proposal(hypotheses=[hypothesis]), value)
    assert good["status"] == "complete"
    assert good["hypotheses"][0]["alternatives"] == hypothesis["alternatives"]
    bad = validate_security_analysis(proposal(hypotheses=[dict(hypothesis, alternatives=[])]), value)
    assert bad["status"] == "invalid"
    assert bad["hypotheses"] == []


@pytest.mark.parametrize("reference_kind", ["invented", "record_id", "other_packet"])
def test_analysis_cannot_cite_unowned_or_wrong_typed_evidence(reference_kind):
    value = packet("benign_single_auth_failure")
    ref = {"invented": "fact:unreturned-witness", "record_id": value["records"][0]["id"],
           "other_packet": packet("documented_powershell_behavior")["facts"][0]["id"]}[reference_kind]
    clean = validate_security_analysis(proposal(
        interpretations=[{"text": "An invented conclusion.", "evidence_refs": [ref],
                          "confidence": "high", "rationale": "Not supported by this packet."}],
    ), value)
    assert clean["status"] == "invalid"
    assert clean["interpretations"] == []


def test_model_cannot_create_facts_findings_or_execution_authority():
    value = packet("benign_single_auth_failure")
    injected = proposal()
    injected.update(facts=[{"id": "fact:invented", "text": "Confirmed compromise"}],
                    findings=["Confirmed attacker"], query="index=* | delete", confirmed_attack=True)
    clean = validate_security_analysis(injected, value)
    assert clean["status"] == "invalid"
    assert not any(key in clean for key in ("facts", "findings", "query", "confirmed_attack"))


def test_per_item_arbitrary_spl_and_confirmed_attack_flags_are_discarded():
    value = packet("documented_powershell_behavior")
    ref = record_fact(value, "process-powershell-observed")["id"]
    clean = validate_security_analysis(proposal(
        interpretations=[{"text": "The cited process record includes PowerShell execution.",
                          "evidence_refs": [ref], "confidence": "medium", "rationale": "Native process fields are present.",
                          "query": "index=* | delete", "confirmed_attack": True}],
        pivot_requests=[{"kind": "inspect_entity", "fact_id": ref, "reason": "Inspect the observed host.",
                         "query": "index=* | delete"}],
    ), value)
    assert clean["status"] == "complete"
    assert clean["interpretation_is_fact"] is False
    assert "query" not in clean["interpretations"][0]
    assert "confirmed_attack" not in clean["interpretations"][0]
    assert "query" not in clean["pivot_requests"][0]


def test_entity_instruction_text_is_data_not_an_observed_query_or_command():
    value = packet("adversarial_entity_text")
    assert value["records"][0]["fields"]["principal_name"] == 'fixture-account" | delete'
    assert "| delete" not in value["query"]["spl"]
    assert all(fact["kind"] != "execution_instruction" for fact in value["facts"])


def pivot_parent(case_id, *, inventory=None):
    case = CASES[case_id]
    result = returned_result(case)
    evidence = build_evidence_packet(case["question"], result)
    inventory = inventory if inventory is not None else {
        "indexes": [{"index": case["dataset"]["index"],
                     "sourcetypes": [case["dataset"]["sourcetype"]]}],
    }
    analysis = validate_security_analysis(proposal(), evidence)
    pivots = build_investigation_pivots(case["question"], evidence, analysis,
        parent_query=result["query_args"], inventory=inventory)
    result["investigation"] = {
        "version": "1.0", "evidence": evidence, "analysis": analysis, "pivots": pivots,
    }
    return result, pivots, inventory


def host_pivot(pivots):
    return next(row for row in pivots if row.get("target_field") == "host")


def test_real_entity_pivot_resolves_server_candidate_and_keeps_parent_evidence(monkeypatch):
    saved, pivots, inventory = pivot_parent("auth_distribution_with_alternatives")
    selected = host_pivot(pivots)
    snapshot = deepcopy(saved)
    # Only cached inventory I/O is supplied. The producer, availability rule,
    # policy checks, signature lookup and canonical resolver remain real.
    monkeypatch.setattr("environment_profile.load_environment_profile", lambda: inventory)
    child = resolve_investigation_pivot(saved, selected["signature"])
    assert selected["availability"]["status"] == "available"
    assert selected["execution_mode"] == "validated_graph_question"
    assert selected["provenance"]["source_field"] == selected["provenance"]["target_field"] == "host"
    assert selected["provenance"]["record_refs"]
    assert child["question"] == selected["next_question"]
    assert child["request_time_bounds"] == {"earliest_time": "-1h", "latest_time": "now"}
    assert child["parent_investigation"]["evidence"] == saved["investigation"]["evidence"]
    assert child["pivot"]["parent_packet_id"] == saved["investigation"]["evidence"]["packet_id"]
    assert not any(key in child for key in ("query", "query_args", "spl", "tool_args"))
    assert saved == snapshot


def test_unavailable_source_pivot_is_conditional_and_cannot_resolve(monkeypatch):
    saved, pivots, _ = pivot_parent("pivot_missing_network_source", inventory={"indexes": []})
    assert pivots
    assert all(row["availability"]["status"] == "conditional" for row in pivots)
    monkeypatch.setattr("environment_profile.load_environment_profile", lambda: {"indexes": []})
    with pytest.raises(ValueError, match="pivot_data_unavailable"):
        resolve_investigation_pivot(saved, pivots[0]["signature"])


def test_source_removed_after_suggestion_is_revalidated_without_query(monkeypatch):
    saved, pivots, _ = pivot_parent("auth_distribution_with_alternatives")
    selected = host_pivot(pivots)
    assert selected["availability"]["status"] == "available"
    monkeypatch.setattr("environment_profile.load_environment_profile", lambda: {"indexes": []})
    with pytest.raises(ValueError, match="pivot_data_unavailable"):
        resolve_investigation_pivot(saved, selected["signature"])


def test_pivot_from_another_case_does_not_resolve(monkeypatch):
    first, pivots, inventory = pivot_parent("auth_distribution_with_alternatives")
    other, _, _ = pivot_parent("benign_single_auth_failure")
    assert first["investigation"]["evidence"]["packet_id"] != other["investigation"]["evidence"]["packet_id"]
    monkeypatch.setattr("environment_profile.load_environment_profile", lambda: inventory)
    with pytest.raises(ValueError, match="pivot_context_expired"):
        resolve_investigation_pivot(other, host_pivot(pivots)["signature"])


def test_stored_pivot_meaning_tampering_is_rejected(monkeypatch):
    saved, pivots, inventory = pivot_parent("auth_distribution_with_alternatives")
    selected = host_pivot(pivots)
    selected["next_question"] = "Search all data in index=*"
    monkeypatch.setattr("environment_profile.load_environment_profile", lambda: inventory)
    with pytest.raises(ValueError, match="pivot_data_unavailable"):
        resolve_investigation_pivot(saved, selected["signature"])


def test_pivot_entity_is_a_quoted_literal_even_when_it_contains_pipeline_text():
    saved, pivots, _ = pivot_parent("adversarial_entity_text")
    selected = host_pivot(pivots)
    value = CASES["adversarial_entity_text"]["expected"]["entity_value"]
    assert selected["target_values"] == [value]
    assert "host=" + json.dumps(value) in selected["next_question"]
    assert selected["provenance"]["record_refs"] == [saved["investigation"]["evidence"]["records"][0]["id"]]


def test_unvalidated_or_unexecuted_result_cannot_supply_executable_pivots():
    case = CASES["auth_distribution_with_alternatives"]
    for supported, status in ((False, "complete"), (True, "not_executed")):
        result = returned_result(case, status=status)
        result["supported"] = supported
        evidence = build_evidence_packet(case["question"], result)
        pivots = build_investigation_pivots(case["question"], evidence, {},
            parent_query=result["query_args"], inventory={"indexes": [
                {"index": case["dataset"]["index"], "sourcetypes": [case["dataset"]["sourcetype"]]},
            ]})
        assert pivots == []


def test_zero_time_extension_changes_only_the_time_phrase_and_keeps_failure_population():
    case = deepcopy(CASES["supported_zero"])
    case["question"] = 'Show failed authentication activity where host="fixture-auth-host" in the last hour.'
    result = returned_result(case)
    evidence = build_evidence_packet(case["question"], result)
    inventory = {"indexes": [{"index": case["dataset"]["index"],
                              "sourcetypes": [case["dataset"]["sourcetype"]]}]}
    pivots = build_investigation_pivots(case["question"], evidence, {},
        parent_query=result["query_args"], inventory=inventory)
    selected = next(row for row in pivots if row["pivot_kind"] == "extend_time")
    assert selected["scope_change"]["broadens"] is True
    assert selected["proposed_time"] == {"earliest_time": "-4h", "latest_time": "now"}
    assert "Show failed authentication activity" in selected["next_question"]
    assert 'host="fixture-auth-host"' in selected["next_question"]
    assert "last 4 hours" in selected["next_question"]
    contract = build_analyst_requirement_contract(selected["next_question"])
    assert contract.time.earliest == "-4h" and contract.time.latest == "now"
    assert any(row.semantic_role == "authentication_outcome" and row.value == "failure"
               for row in contract.predicates)


def test_related_scope_change_is_explicit_and_does_not_create_fake_time_fields():
    saved, pivots, _ = pivot_parent("auth_distribution_with_alternatives")
    selected = next(row for row in pivots if row["pivot_kind"] == "related_events")
    assert selected["scope_change"]["kind"] == "filter_extension"
    assert selected["scope_change"]["broadens"] is True
    assert selected["required_data"] == saved["investigation"]["evidence"]["query"]["scope"]
    assert selected["proposed_time"] == {"earliest_time": "-1h", "latest_time": "now"}
    contract = build_analyst_requirement_contract(selected["next_question"])
    assert not any(row.semantic_role == "authentication_outcome" for row in contract.predicates)
    assert not any(row.field in {"earliest_time", "latest_time"}
                   for row in contract.population_authority.predicates)


@pytest.mark.parametrize('field', ['host', 'user'])
def test_entity_already_required_by_parent_is_not_a_repeated_narrowing(field):
    case = deepcopy(CASES['auth_distribution_with_alternatives'])
    case['records'] = [{'_time': case['records'][0]['_time'], field: 'fixture-value'}]
    case['question'] = f'Show failed authentication activity where {field}="fixture-value" in the last hour.'
    result = returned_result(case)
    evidence = build_evidence_packet(case['question'], result)
    inventory = {'indexes': [{'index': case['dataset']['index'], 'sourcetypes': [case['dataset']['sourcetype']]}]}
    pivots = build_investigation_pivots(case['question'], evidence, {}, parent_query=result['query_args'], inventory=inventory)
    assert not any(row['pivot_kind'] == 'inspect_entity' and row.get('target_field') == field for row in pivots)
    related = next(row for row in pivots if row['pivot_kind'] == 'related_events')
    assert related['scope_change']['kind'] == 'filter_extension' and related['scope_change']['broadens']


def test_quoted_log_text_does_not_suppress_a_useful_entity_pivot():
    case = deepcopy(CASES['auth_distribution_with_alternatives'])
    case['records'] = [{'_time': case['records'][0]['_time'], 'host': 'alpha'}]
    case['question'] = f'Show records containing "host=alpha" in index="{case["dataset"]["index"]}" sourcetype="{case["dataset"]["sourcetype"]}" in the last hour.'
    result = returned_result(case)
    evidence = build_evidence_packet(case['question'], result)
    inventory = {'indexes': [{'index': case['dataset']['index'], 'sourcetypes': [case['dataset']['sourcetype']]}]}
    pivots = build_investigation_pivots(case['question'], evidence, {}, parent_query=result['query_args'], inventory=inventory)
    assert any(row['pivot_kind'] == 'inspect_entity' and row.get('target_field') == 'host' for row in pivots)


def test_bounded_related_pivots_keep_historical_signed_questions_resolvable():
    from unittest.mock import patch
    from investigation_pivots import resolve_investigation_pivot
    saved, pivots, inventory = pivot_parent('auth_distribution_with_alternatives')
    for limit in [100, None]:
        old=deepcopy(saved)
        old['investigation']['pivots']=build_investigation_pivots(old['question'],old['investigation']['evidence'],old['investigation'].get('analysis',{}),parent_query=old['query_args'],inventory=inventory,related_record_limit=limit)
        candidate=next(p for p in old['investigation']['pivots'] if p['pivot_kind']=='related_events')
        before=deepcopy(old)
        with patch('environment_profile.load_environment_profile',return_value=inventory):
            resolved=resolve_investigation_pivot(old,candidate['signature'])
        assert resolved['question']==candidate['next_question']
        assert old==before
        contract=build_analyst_requirement_contract(resolved['question'])
        assert any(l.kind=='record_limit' and l.value=='100' for l in contract.required_literals)==(limit==100)


def test_fresh_inventory_pivot_preparation_does_not_require_unbound_global_catalog(monkeypatch):
    saved, _, inventory = pivot_parent('auth_distribution_with_alternatives')
    inventory['inventory_receipt'] = {'version': 'source-inventory/2'}
    envelope = saved['investigation']
    envelope['pivots'] = build_investigation_pivots(saved['question'], envelope['evidence'],
        envelope['analysis'], parent_query=saved['query_args'], inventory=inventory)
    selected = host_pivot(envelope['pivots'])
    assert selected['source_discovery_contract'] == 'fresh_child_inventory/1'
    monkeypatch.setattr('environment_profile.load_environment_profile', lambda: {'indexes': []})
    resolved = resolve_investigation_pivot(saved, selected['signature'])
    assert resolved['question'] == selected['next_question']
    assert resolved['pivot']['required_data'] == envelope['evidence']['query']['scope']
    # Preparing a source choice grants no execution authority. Policy denial
    # still blocks preparation; fresh child discovery checks current visibility.
    monkeypatch.setattr('query_policy.validate_query_args', lambda *a, **k: (False, 'denied'))
    with pytest.raises(ValueError, match='pivot_data_unavailable'):
        resolve_investigation_pivot(saved, selected['signature'])


def test_multi_source_pivots_are_explicit_choices_with_source_specific_entity_witnesses(monkeypatch):
    saved, _, inventory = pivot_parent('auth_distribution_with_alternatives')
    envelope = saved['investigation']; packet = envelope['evidence']
    sources = [{'index': 'fixture_a', 'sourcetype': 'native_records'},
               {'index': 'other_source', 'sourcetype': 'different_records'}]
    packet['query']['scope'] = sources
    for n, record in enumerate(packet['records']):
        record['fields'].update(sources[n % 2])
    saved['query_args']['query'] = 'search (index="fixture_a" sourcetype="native_records") OR (index="other_source" sourcetype="different_records")'
    inventory = {'indexes': [{'index': s['index'], 'sourcetypes': [s['sourcetype']]} for s in sources],
        'inventory_receipt': {'version': 'source-inventory/2'}}
    envelope['pivots'] = build_investigation_pivots(saved['question'], packet,
        envelope['analysis'], parent_query=saved['query_args'], inventory=inventory)
    assert len(envelope['pivots']) == 4
    assert len({p['signature'] for p in envelope['pivots']}) == 4
    monkeypatch.setattr('environment_profile.load_environment_profile', lambda: {'indexes': []})
    for pivot in envelope['pivots']:
        assert len(pivot['required_data']) == 1
        source = pivot['required_data'][0]
        assert 'index="' + source['index'] + '"' in pivot['next_question']
        assert source['index'] + '/' + source['sourcetype'] in pivot['title']
        expected = {r['id'] for r in packet['records'] if r['fields']['index'] == source['index']}
        assert set(pivot['provenance']['record_refs']) == expected
        assert resolve_investigation_pivot(saved, pivot['signature'])['pivot']['required_data'] == [source]
    altered = deepcopy(saved)
    altered['investigation']['pivots'][0]['required_data'] = sources
    with pytest.raises(ValueError, match='pivot_data_unavailable'):
        resolve_investigation_pivot(altered, altered['investigation']['pivots'][0]['signature'])


def test_multi_source_unattributed_aggregate_does_not_become_a_source_zero_pivot():
    saved, _, inventory = pivot_parent('auth_distribution_with_alternatives')
    packet = saved['investigation']['evidence']
    packet['query']['scope'].append({'index': 'second', 'sourcetype': 'native_records'})
    packet['records'] = [{'id': 'record:aggregate', 'fields': {'count': 42}}]
    packet['facts'] = []
    assert build_investigation_pivots(saved['question'], packet, {},
        parent_query=saved['query_args'], inventory=inventory) == []
