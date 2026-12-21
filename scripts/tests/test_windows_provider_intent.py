"""Provider family is an analyst decision only when it changes the meaning of a row."""
import pytest

from analyst_requirements import authoritative_requirement_preflight, build_analyst_requirement_contract
from windows_event_request import clarification_needed, requirement

PANEL = "In the past 45 minutes, which three Windows event IDs occurred most often, and how many times did each occur?"

@pytest.mark.parametrize("question,kind,scope,ask", [
    (PANEL, "rank", "", True),
    ("How many Windows events arrived in the past 45 minutes?", "volume", "", False),
    ("Which three Sysmon event IDs occurred most often?", "rank", "sysmon", False),
    ("Which event IDs occurred most often in the Windows Security log?", "rank", "security", False),
    ("Across Sysmon and standard Windows logs, rank the top three event types and show their providers", "rank", "both", False),
    ("Count all records with numeric event ID 1 across all Windows providers, regardless of what it means", "id_count", "both", False),
    ("What did Windows event ID 1 mean on host JUPITER?", "meaning", "", False),
    ("Rank the top three Windows event codes, excluding Sysmon.", "rank", "standard", False),
])
def test_request_and_verified_families(question, kind, scope, ask):
    request = requirement(build_analyst_requirement_contract(question))
    assert (request["kind"], request["scope"]) == (kind, scope)
    assert clarification_needed(request, {"available_families":["standard","sysmon"]}) is ask
    assert not clarification_needed(request, {"available_families":["standard"]})
    if kind == "meaning":
        assert request["host"] == "JUPITER"
        assert request["event_id"] == 1

def test_original_scope_is_bound_to_named_parent():
    question = PANEL.replace("occurred most often", "on host TEST-23 occurred most often")
    context = {"original_question":question, "windows_provider_scope":"both",
               "identity_verification":"request_and_investigation"}
    request = requirement(build_analyst_requirement_contract(question, clarification_context=context))
    assert (request["scope"], request["limit"], request["host"]) == ("both", 3, "TEST-23")
    assert requirement(build_analyst_requirement_contract(PANEL, clarification_context=context))["scope"] == ""

def test_extra_conditions_cannot_authorize_an_unfiltered_rank():
    for text in ("excluding host foo", "for failed logins", "where Severity > 3", "on host A or host B"):
        contract = build_analyst_requirement_contract(PANEL + " " + text)
        assert not requirement(contract)
        assert authoritative_requirement_preflight(contract)


@pytest.mark.parametrize("extra", ["separately for each provider", "by channel"])
def test_global_rank_cannot_replace_partitioned_or_channel_specific_rank(extra):
    contract = build_analyst_requirement_contract(f"Rank the top three Windows event IDs {extra}.")
    assert not requirement(contract)
    assert authoritative_requirement_preflight(contract)


@pytest.mark.parametrize("modifier", ["busiest", "most frequent", "leading", "most common"])
def test_rank_modifiers_preserve_spoken_cardinality(modifier):
    request = requirement(build_analyst_requirement_contract(
        f"List the seven {modifier} Windows event codes and their frequencies."))
    assert request["limit"] == 7 and request["scope"] == ""


@pytest.mark.parametrize("verb", ["list", "listing", "show", "showing", "give", "giving"])
def test_output_clause_inflections_preserve_explicit_sources(verb):
    question = f"Across standard Windows logs and Sysmon, rank the top two event IDs, {verb} the provider and count."
    request = requirement(build_analyst_requirement_contract(question))
    assert (request["kind"], request["scope"], request["limit"]) == ("rank", "both", 2)


def test_incomplete_or_pooled_rows_cannot_complete_provider_rank():
    from windows_event_request import results_match

    request = {"kind": "rank", "limit": 2}
    rows = [{"provider": "Publisher A", "event_id": "1", "events": "3"},
            {"provider": "Provider unavailable", "event_id": "1", "events": "2"}]
    assert results_match(request, rows)
    assert not results_match(request, [{"event_id": "1", "events": "5"}])
    assert not results_match(request, [rows[0], rows[0]])


def test_numeric_count_names_searched_sources_even_if_only_one_family_matched():
    from public_result_projection import _windows_event_projection

    proof = {"requirement": {"kind": "id_count", "scope": "both", "event_id": 7},
             "coverage": [{"format": "winlog", "family": "sysmon"}, {"format": "xml", "family": "standard"}],
             "available_families": ["standard"], "channels": {"standard": ["System"]}}
    view = {"execution_reproduction": {"status": "available"}, "execution_status": "complete",
            "spl_results_preview": [{"events": "2"}]}
    _windows_event_projection({"windows_events": proof}, view, False)
    assert "in standard Windows logs and Sysmon" in view["summary"]
    assert "Matching records appeared in System" in view["summary"]
