import pytest

from observation_display import check_display, read_display


def form(**changes):
    return dict(member_names=False, original_records=False, period_counts=False,
                difference=False, percentage=False) | changes


def plan(*operations, calculations=()):
    return {"aggregates": [{"function": fn, "field": operand} for fn, operand in operations],
            "calculations": [{"function": fn} for fn in calculations]}


def test_completed_card_cannot_omit_members_or_invent_a_comparison():
    # The same logical draft as req_524c07ab, with unrelated physical fields.
    incomplete = plan(("dc", "coating"), ("count", "sample"))
    with pytest.raises(ValueError, match="member"):
        check_display(incomplete, form(member_names=True))
    with pytest.raises(ValueError, match="difference"):
        check_display(plan(("dc", "coating"), ("values", "coating"), ("count", "sample"),
                           calculations=["difference"]), form(member_names=True))
    check_display(plan(("dc", "coating"), ("values", "coating"), ("count", "sample")), form(member_names=True))


def test_no_aggregate_justifies_a_claim_of_individual_original_evidence():
    with pytest.raises(ValueError, match="original records"):
        check_display(plan(("values", "x"), ("count", "")), form(original_records=True))


def test_periods_and_ratios_keep_distinct_display_requirements():
    periods = {"aggregates": [{"function":"count_period", "period":key, "field":""}
                               for key in ("first_half", "second_half")],
               "calculations":[{"function":"difference"}]}
    check_display(periods, form(period_counts=True, difference=True))
    with pytest.raises(ValueError, match="period"):
        check_display(plan(("count", ""), calculations=["difference"]), form(period_counts=True, difference=True))
    with pytest.raises(ValueError, match="percentage"):
        check_display(plan(("count", "x")), form(percentage=True))


def test_independent_language_read_uses_only_analyst_text_and_keeps_exact_statement_citations():
    captures = []
    def reader(**kwargs):
        captures.append(kwargs)
        return {key:("s2" if key=="member_names" else "absent") for key in form()}
    state = {"question":"Which rack was busiest? Show the finishes used.",
             "raw_planner_proposal":{"secret":"suggested answer only"}, "field_bind_output":{"secret":"native expected rows"}}
    record = read_display(state, "local-planner", "planner", reader)
    assert record["required"] == form(member_names=True)
    assert record["citations"]["member_names"] == "Show the finishes used."
    assert "suggested answer only" not in str(captures) and "native expected rows" not in str(captures)
    with pytest.raises(ValueError):
        read_display(state,"local-planner","planner",lambda **kwargs:dict.fromkeys(form(),"s888"))
