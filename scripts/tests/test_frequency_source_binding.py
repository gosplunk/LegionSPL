"""Source-level regressions for the grouped count proof boundary."""

import json
from copy import deepcopy

import pytest
from frequency_source_binding import (
    frequency_search_prefix,
    validate_frequency_binding,
    verify_frequency_sources,
)

REQUIREMENT = {"population": "windows_event_log", "dimension": "event_id"}
STATE = {
    "question": "What were the five most common Windows event IDs in the last hour?",
    "source_inventory_receipt": {
        "status": "observed",
        "interface": "search_visible_tstats_metadata",
        "truncated": False,
        "response_sha256": "inventory",
    },
    "source_environment": {
        "indexes": [
            {"index": "alpha", "sourcetypes": ["opaque", "WinEventLog"]},
            {"index": "beta", "sourcetypes": ["opaque", "telemetry"]},
        ]
    },
}


def counted(index, sourcetype, family, n, **aliases):
    return {
        "index": index,
        "sourcetype": sourcetype,
        "lg_format": family,
        "lg_events": str(n),
        "lg_bound": str(n if family in ("xml", "classic") else 0),
        "lg_alias_0": str(aliases.get("EventCode", 0)),
        "lg_alias_1": str(aliases.get("EventID", 0)),
    }


def test_all_eligible_windows_pairs_receive_cohort_specific_bindings_in_one_pass():
    rows = [
        counted("alpha", "opaque", "xml", 8, EventID=8),
        counted("alpha", "WinEventLog", "classic", 2, EventCode=2),
        counted("beta", "opaque", "xml", 7, EventCode=7, EventID=3),
        counted("beta", "telemetry", "other", 100),
    ]
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        return {
            "structured": {
                "results": [{"lg_total": str(len(rows)), "lg_cards": [json.dumps(r) for r in rows]}],
                "truncated": False,
                "total_rows": 1,
            }
        }

    bound = verify_frequency_sources(STATE, REQUIREMENT, "1000", "2000", run)
    assert len(calls) == 1 and calls[0]["earliest_time"] == "1000" and calls[0]["latest_time"] == "2000"
    assert validate_frequency_binding(bound, REQUIREMENT, "1000", "2000")
    assert {(s["dataset"]["index"], s["format"], s["field"]) for s in bound["verified_sources"]} == {
        ("alpha", "xml", "EventID"),
        ("alpha", "classic", "EventCode"),
        ("beta", "xml", "EventCode"),
    }
    query = frequency_search_prefix(bound, REQUIREMENT)
    assert "telemetry" not in query and "| append" not in query and "| head " not in query
    changed = deepcopy(bound)
    changed["verified_sources"][0]["field"] = "ProcessID"
    assert not validate_frequency_binding(changed, REQUIREMENT, "1000", "2000")
    with pytest.raises(ValueError):
        frequency_search_prefix(changed, REQUIREMENT)


def response(*rows):
    return {
        "structured": {
            "results": [{"lg_total": str(len(rows)), "lg_cards": [json.dumps(r) for r in rows]}],
            "truncated": False,
            "total_rows": 1,
        }
    }


def test_empty_needs_native_history_attribution_and_final_search_keeps_answer_bounds():
    runs = []

    def run(args, **kwargs):
        runs.append((kwargs["intent"], args))
        if kwargs["intent"] == "frequency_empty_source_history":
            assert 'index="beta"' not in args["query"]
            return response(counted("alpha", "WinEventLog", "classic", 9, EventCode=9))
        return response()

    proof = verify_frequency_sources(STATE, REQUIREMENT, "1000", "2000", run)
    (source,) = proof["verified_sources"]
    assert source["status"] == "verified_empty" and source["contributing_count"] == 0
    assert validate_frequency_binding(proof, REQUIREMENT, "1000", "2000")
    assert not validate_frequency_binding(proof, REQUIREMENT, "1", "1000")
    assert [a["earliest_time"] for _, a in runs] == ["1000", "1"]
    assert 'index="alpha"' in frequency_search_prefix(proof, REQUIREMENT)
    unverified = verify_frequency_sources(STATE, REQUIREMENT, "1000", "2000", lambda *a, **k: response())
    assert not unverified["verified_sources"] and not validate_frequency_binding(
        unverified, REQUIREMENT, "1000", "2000"
    )


def test_permission_truncation_and_partial_coverage_do_not_become_complete_zero():
    denied = verify_frequency_sources(
        STATE, REQUIREMENT, "1000", "2000", lambda *a, **k: {"status_code": 403, "error": "denied"}
    )
    assert not denied["verified_sources"] and all(
        c["status"] == "permission_denied" for c in denied["coverage"]
    )
    bad = response(counted("alpha", "WinEventLog", "classic", 3, EventCode=3))
    bad["structured"]["results"][0]["lg_total"] = "99"
    proof = verify_frequency_sources(STATE, REQUIREMENT, "1000", "2000", lambda *a, **k: bad)
    assert not proof["verified_sources"] and not proof["complete_within_observed_scope"]
    mixed = response(
        counted("alpha", "opaque", "xml", 3, EventCode=3),
        counted("alpha", "WinEventLog", "invalid", 1),
        counted("alpha", "opaque", "other", 4),
        counted("beta", "telemetry", "other", 8),
    )
    partial = verify_frequency_sources(STATE, REQUIREMENT, "1000", "2000", lambda *a, **k: mixed)
    assert (
        validate_frequency_binding(partial, REQUIREMENT, "1000", "2000")
        and not partial["complete_within_observed_scope"]
    )
    assert "lg_format=" in frequency_search_prefix(partial, REQUIREMENT)
    assert any(c.get("unverified_count") == 1 for c in partial["coverage"])


def test_renamed_enabled_domain_nominates_history_without_becoming_a_scope_filter(monkeypatch):
    config = [{"index": "beta", "sourcetype": "opaque", "enabled": True, "capability": "process"}]
    monkeypatch.setattr("domain_investigation.load_domain_settings", lambda: config)

    def run(args, **kwargs):
        if kwargs["intent"] == "frequency_empty_source_history":
            return response(counted("beta", "opaque", "xml", 50, EventCode=50))
        return response(
            counted("alpha", "opaque", "xml", 25, EventCode=25),
            counted("alpha", "WinEventLog", "classic", 2, EventCode=2),
        )

    proof = verify_frequency_sources(STATE, REQUIREMENT, "1000", "2000", run)
    assert len(proof["verified_sources"]) == 3
    source = next(s for s in proof["verified_sources"] if s["dataset"]["index"] == "beta")
    assert source["status"] == "verified_empty" and source["configured_domain"]["capability"] == "process"


def test_wrong_populations_time_or_data_cannot_mint_source_proof():
    proof = verify_frequency_sources(
        STATE,
        REQUIREMENT,
        "1000",
        "2000",
        lambda *a, **k: response(counted("alpha", "WinEventLog", "classic", 2, EventCode=2)),
    )
    assert validate_frequency_binding(proof, REQUIREMENT, "1000", "2000")
    assert not validate_frequency_binding(proof, {**REQUIREMENT, "dimension": "provider"}, "1000", "2000")
    original = deepcopy(proof)
    proof["verification"]["batches"][0]["pairs"].append({"index": "forged", "sourcetype": "WinEventLog"})
    assert not validate_frequency_binding(proof, REQUIREMENT, "1000", "2000")
    original["verification"]["batches"][0]["rows"][0]["lg_events"] = "8"
    assert not validate_frequency_binding(original, REQUIREMENT, "1000", "2000")


def test_prior_non_windows_domain_is_distinct_from_unverified_history(monkeypatch):
    monkeypatch.setattr(
        "domain_investigation.load_domain_settings",
        lambda: [{"index": "beta", "sourcetype": "opaque", "enabled": True, "capability": "authentication"}],
    )

    def scope(history):
        def run(args, **kw):
            return history if kw["intent"] == "frequency_empty_source_history" else response()

        proof = verify_frequency_sources(STATE, REQUIREMENT, "1000", "2000", run)
        return next(
            c["status"]
            for c in proof["coverage"]
            if c["dataset"] == {"index": "beta", "sourcetype": "opaque"}
        )

    assert scope(response(counted("beta", "opaque", "other", 100))) == "not_applicable"
    assert scope(response()) == "unverified"
    assert (
        scope(response(counted("beta", "opaque", "other", 100), counted("beta", "opaque", "invalid", 1)))
        == "unverified"
    )
    assert scope({"status_code": 403, "error": "denied"}) == "permission_denied"


def test_pure_xml_keeps_a_native_population_guard_for_late_arriving_rows():
    # The seen fields are complete. A later, unrelated record with EventCode
    # must still pass the actual native Windows event-envelope check.
    proof = verify_frequency_sources(
        STATE,
        REQUIREMENT,
        "1000",
        "2000",
        lambda *a, **k: response(
            counted("alpha", "opaque", "xml", 8, EventCode=8),
            counted("alpha", "WinEventLog", "xml", 1, EventCode=1),
        ),
    )
    query = frequency_search_prefix(proof, REQUIREMENT)
    assert "match(_raw," in query and "Event.System.EventID" in query and "tonumber('EventCode')" in query
    assert "lg_classic" not in query
