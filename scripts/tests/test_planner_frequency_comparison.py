"""Native comparisons for planner-nominated, source-qualified fields."""

from copy import deepcopy

import pytest
import hashlib

from frequency_source_binding import frequency_search_prefix, validate_frequency_binding, verify_frequency_sources
from source_selection import digest
from test_frequency_source_binding import counted, response, REQUIREMENT, STATE


def proposed(**overrides):
    return {"index": "alpha", "sourcetype": "opaque", "role": "event_id",
            "field": "Custom.Id", "rival": "Custom.ID", "status": "proposed", **overrides}


def verify(choices, agreements=(8, 3, 5), *, empty=False, observed=(8, 8), rival_diff=0):
    state = deepcopy(STATE)
    if not empty:
        state["source_environment"] = {"indexes": [{"index": i, "sourcetypes": ["opaque"]} for i in ("alpha", "beta")]}
    state["planner_output"] = {"domain_field_grounding": {
        "choices": choices, "status": "model_proposed", "authority": "advisory", "model": "fixture-planner"}}
    queries = []

    def run(args, **kwargs):
        q = args["query"]
        queries.append(q)
        if empty and kwargs["intent"] == "frequency_field_census":
            return response()
        rows = [counted("alpha", "WinEventLog" if empty else "opaque", "xml", 8, EventCode=8)]
        if not empty:
            rows.append(counted("beta", "opaque", "xml", 6, EventCode=6))
        if "lg_pick_agrees" in q:
            for i, r in enumerate(rows):
                values = agreements if i == 0 else (0, 0, 0)
                r.update(zip(("lg_pick_agrees", "lg_rival_agrees", "lg_distinguishes"), values))
                if "lg_rival_dist" in q:
                    r.update(lg_pick_seen=observed[0] if not i else 0,
                             lg_rival_seen=observed[1] if not i else 0,
                             lg_rival_dist=rival_diff if not i else 0)
        return response(*rows)

    proof = verify_frequency_sources(state, REQUIREMENT, "1000", "2000", run)
    return proof, queries


@pytest.mark.parametrize("agrees,expected,disposition", [
    ((8, 3, 5), "Custom.Id", "confirmed"),
    ((7, 3, 4), "EventCode", "mismatch"),
    ((8, 8, 0), "EventCode", "ambiguous"),
    ((8, 0, 0), "EventCode", "ambiguous"),  # missing rival values do not distinguish meanings
])
def test_native_refutes_or_supports_precisely_scoped_planner_proposal(agrees, expected, disposition):
    proof, queries = verify([proposed()], agrees)
    assert len(queries) == 1
    q = queries[0]
    assert 'index="alpha" AND sourcetype="opaque",\'Custom.Id\'' in q
    assert 'index="alpha" AND sourcetype="opaque",\'Custom.ID\'' in q
    assert validate_frequency_binding(proof, REQUIREMENT, "1000", "2000")
    sources = {s["dataset"]["index"]: s for s in proof["verified_sources"]}
    assert sources["alpha"]["field"] == expected
    check = sources["alpha"]["planner_field_check"]
    assert (check["reference_count"], check["proposed_agreement"], check["rival_agreement"],
            check["distinguishing_count"], check["disposition"]) == (8, *agrees, disposition)
    assert sources["beta"]["field"] == "EventCode" and "planner_field_check" not in sources["beta"]
    if disposition == "confirmed":
        query = frequency_search_prefix(proof, REQUIREMENT)
        assert "tonumber('Custom.Id')" in query and "lg_native)" in query


@pytest.mark.parametrize("change", [
    {"index": "elsewhere"}, {"sourcetype": "Opaque"}, {"role": "provider"}, {"status": "abstain"},
    {"field": "x')| table secret"}, {"field": "Lg_Native"}, {"rival": "bad name"},
    {"rival": "Custom.Id"},
])
def test_unmapped_or_invalid_nominations_leave_native_query_unchanged(change):
    base, queries = verify([])
    result, actual = verify([proposed(**change)])
    assert actual == queries and result == base


def test_candidate_without_rival_is_limited_to_native_window_agreement():
    result, _ = verify([proposed(rival="")])
    choice = next(row for row in result["verified_sources"] if row["dataset"]["index"] == "alpha")
    assert choice["field"] == "Custom.Id" and choice["planner_field_check"]["reference_count"] == 8
    assert "rival_agreement" not in choice["planner_field_check"]


def test_empty_window_preserves_historical_baseline_binding():
    result, queries = verify([proposed(sourcetype="WinEventLog")], empty=True)
    (card,) = result["verified_sources"]
    assert card["status"] == "verified_empty" and card["field"] == "EventCode"
    assert card["planner_field_check"]["disposition"] == "historical_only"
    assert "reference_count" not in card["planner_field_check"]
    assert len(queries) == 2 and "Custom.Id" not in queries[1]
    assert validate_frequency_binding(result, REQUIREMENT, "1000", "2000")


def test_denied_or_inconsistent_census_cannot_run_answer():
    proof, _ = verify([proposed()], (8, 8, 5))
    assert not proof["verified_sources"]
    assert not validate_frequency_binding(proof, REQUIREMENT, "1000", "2000")


def test_forged_planner_choices_and_omitted_receipt_cannot_reconstruct_binding():
    proof, _ = verify([proposed()])
    modified = deepcopy(proof)
    pair = next(p for p in modified["verification"]["batches"][0]["pairs"] if "planner_candidate" in p)
    pair["planner_candidate"]["field"] = "Other.Id"
    assert not validate_frequency_binding(modified, REQUIREMENT, "1000", "2000")
    pair["planner_candidate"]["field"] = "Unsafe')|foo"
    assert not validate_frequency_binding(modified, REQUIREMENT, "1000", "2000")
    proof["probe_receipts"] = []
    proof["verification"]["projection_sha256"] = digest({k: v for k, v in proof.items() if k != "verification"})
    assert not validate_frequency_binding(proof, REQUIREMENT, "1000", "2000")


def test_optional_candidates_never_split_existing_native_batch(monkeypatch):
    _, baseline = verify([])
    monkeypatch.setattr("frequency_source_binding.MAX_NATIVE_QUERY_CHARS", len(baseline[0]) + 1)
    result, actual = verify([proposed()])
    assert actual == baseline
    assert all("planner_field_check" not in s for s in result["verified_sources"])


def test_public_check_includes_only_the_native_projection():
    from public_result_projection import project_public_result
    from test_frequency_result_projection import frequency_result

    result = frequency_result()
    source = result["event_frequency"]["verified_sources"][0]
    source["planner_field_check"] = {"proposed_field": "my.Field", "rival_field": "my.field",
                    "disposition": "confirmed", "reference_count": 10, "proposed_agreement": 10,
                    "rival_agreement": 3, "distinguishing_count": 7, "raw": "SECRET-EXAMPLE"}
    view = project_public_result(result)
    check = view["event_frequency"]["verified_sources"][0]["planner_field_check"]
    assert check == {k: v for k, v in source["planner_field_check"].items() if k != "raw"}
    assert "SECRET-EXAMPLE" not in str(view)


def test_no_fallback_or_unattributed_proposal_can_supply_fields():
    from frequency_source_binding import _nominations

    for receipt in (None, "damaged", {"choices": [proposed()]},
                    {"status": "model_proposed", "authority": "advisory", "model": "", "choices": [proposed()]}):
        assert not _nominations({"planner_output": {"domain_field_grounding": receipt}}, "event_id")


def test_disabling_grounding_ignores_previous_proposal_on_new_native_probe(monkeypatch):
    monkeypatch.setenv("SPL_DOMAIN_FIELD_GROUNDING_ENABLED", "0")
    with_proposal, queries = verify([proposed()])
    legacy, expected = verify([])
    assert with_proposal == legacy and queries == expected


@pytest.mark.parametrize("agreements,observed,rival_diff,chosen,outcome", [
    ((6, 8, 0), (8, 8), 2, "Custom.ID", "rival_confirmed"),
    ((6, 8, 0), (7, 8), 1, "Custom.ID", "rival_confirmed"),
    ((6, 8, 0), (6, 8), 0, "EventCode", "ambiguous"),
    ((0, 8, 0), (0, 8), 0, "EventCode", "ambiguous"),
    ((6, 7, 0), (7, 7), 1, "EventCode", "mismatch"),
])
def test_rival_can_win_only_with_current_complete_agreement_and_a_comparable_counterexample(
    agreements, observed, rival_diff, chosen, outcome
):
    proof, queries = verify([proposed()], agreements, observed=observed, rival_diff=rival_diff)
    assert len(queries) == 1
    assert "lg_r=2 AND lg_p=1" in queries[0] and "lg_p=2 AND lg_r=1" in queries[0]
    assert validate_frequency_binding(proof, REQUIREMENT, "1000", "2000")
    source = next(s for s in proof["verified_sources"] if s["dataset"]["index"] == "alpha")
    check = source["planner_field_check"]
    assert (check["disposition"], source["field"]) == (outcome, chosen)
    assert (check["proposed_observed"], check["rival_observed"], check["rival_distinguishing_count"]) == (*observed, rival_diff)
    if outcome == "rival_confirmed":
        query = frequency_search_prefix(proof, REQUIREMENT)
        assert "tonumber('Custom.ID')" in query
        assert "if(mvcount('Custom.ID')=1" in query


def test_partial_or_inconsistent_counterexample_counts_cannot_confirm_rival():
    proof, _ = verify([proposed()], (6,8,0), observed=(6,8), rival_diff=2)
    assert not proof["verified_sources"]


def test_unversioned_saved_mismatch_retains_original_projection_query_and_digest(monkeypatch):
    import frequency_source_binding as native

    current = native._nominations

    def unversioned(state, dimension):
        return {key: {"field": value["field"], "rival": value["rival"]}
                for key, value in current(state, dimension).items()}

    monkeypatch.setattr(native, "_nominations", unversioned)
    old, queries = verify([proposed()], (6, 8, 0))
    # SHA recorded against the original one-direction witness before this change.
    assert hashlib.sha256(queries[0].encode()).hexdigest() == "789df1c3cbfa2b4760e867c305a5a3043df3e559d863197a96d433030f415a65"
    assert validate_frequency_binding(old, REQUIREMENT, "1000", "2000")
    source = next(s for s in old["verified_sources"] if s["dataset"]["index"] == "alpha")
    assert source["field"] == "EventCode" and source["planner_field_check"]["disposition"] == "mismatch"
    assert "rival_distinguishing_count" not in source["planner_field_check"]
    modified = deepcopy(old)
    p = next(p for p in modified["verification"]["batches"][0]["pairs"] if p.get("planner_candidate"))
    p["planner_candidate"]["comparison_version"] = 2
    assert not validate_frequency_binding(modified, REQUIREMENT, "1000", "2000")
