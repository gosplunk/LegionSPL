import pytest

from average_time_results import temporal_rows, describe_rows
from public_result_projection import _average_projection
from scalar_average_request import confirmed_average_rows


# Independent, synthetic readings in two requested half-open UTC windows.
# The final data inspection uses only the matching, contributing counts.
PROOF = {"request": {"source": "probe", "measure": "temperature", "temporal": "comparison", "timezone": "UTC",
                     "windows": [{"earliest": "3600", "latest": "7200"},
                                 {"earliest": "10800", "latest": "14400"}]},
         "earliest": "3600", "latest": "14400", "status": "verified", "display_unit": "degrees Celsius",
         "answer_query_sha256": "matched"}


def test_render_zero_and_missing_from_complete_native_response():
    native = [{"bucket": "3600", "average": "0", "readings": "3"}]
    assert confirmed_average_rows(native, PROOF)
    view = {"execution_status": "complete", "results_complete": True, "requested_answer_complete": True,
            "executed_query_args": {"earliest_time": "3600", "latest_time": "14400"},
            "execution_reproduction": {"status": "available", "query_sha256": "matched"}, "spl_results_preview": native}
    _average_projection({"scalar_average": PROOF}, view)
    first, second = view["average_time_rows"]
    assert (first["average"], first["readings"]) == ("0", 3)
    assert (second["average"], second["readings"]) == ("Unavailable", 0)
    assert "01:00 UTC" in first["window"] and "03:00 UTC" in second["window"]
    assert "Change unavailable" in view["summary"]
    assert view["spl_results_preview"] == native


@pytest.mark.parametrize("rows", [
    [{"bucket": "7200", "average": "10", "readings": "1"}],
    [{"bucket": "3600", "average": "10", "readings": "0"}],
    [{"bucket": "3600", "readings": "1"}],
    [{"bucket": "3600", "average": "inf", "readings": "2"}],
    [{"bucket": "3600", "average": "0", "readings": "1"}] * 2,
])
def test_wrong_bucket_count_or_operand_fails_result_validation(rows):
    assert not confirmed_average_rows(rows, PROOF)


def test_direction_comes_from_requested_order_not_native_row_order():
    rows = [{"bucket": "10800", "average": "-1.2", "readings": "7"},
            {"bucket": "3600", "average": "1.3", "readings": "4"}]
    assert "-2.5 degrees Celsius" in describe_rows(temporal_rows(rows, PROOF), PROOF)


def test_incomplete_receipt_cannot_invent_empty_buckets():
    view = {"execution_status": "incomplete", "results_complete": False, "spl_results_preview": []}
    _average_projection({"scalar_average": PROOF}, view)
    assert "average_time_rows" not in view


def test_partial_hours_and_half_hour_timezone():
    proof = {**PROOF, "earliest": "3000", "latest": "8300",
             "request": {**PROOF["request"], "temporal": "hourly", "timezone": "Asia/Kolkata"}}
    rows = temporal_rows([{"bucket": 5400, "average": 12, "readings": 1}], proof)
    assert len(rows) == 2 and [r["readings"] for r in rows] == [0, 1]
    assert rows[0]["window"].endswith("07:00 IST") and "06:20 IST" in rows[0]["window"]


def test_temporal_empty_census_requires_final_zero_and_both_source_receipts():
    from scripts.tests.test_quiet_average_answer import empty_receipt, completed_result

    proof = {**empty_receipt(), **PROOF, "status": "verified_empty"}
    view = {**completed_result(), "spl_results_preview": [],
            "executed_query_args": {"earliest_time": "3600", "latest_time": "14400"},
            "execution_reproduction": {"status": "available", "query_sha256": "matched"}}
    _average_projection({"scalar_average": proof}, view)
    assert [row["average"] for row in view["average_time_rows"]] == ["Unavailable", "Unavailable"]
    changed = [{"bucket": "3600", "readings": "1", "average": "0"}]
    assert not confirmed_average_rows(changed, proof)
    proof["receipts"].pop()
    stale_view = {k: v for k, v in view.items() if k != "average_time_rows"}
    _average_projection({"scalar_average": proof}, stale_view)
    assert not stale_view["requested_answer_complete"] and "average_time_rows" not in stale_view


def test_other_plans_cannot_execute_just_the_comparison_envelope():
    from analyst_execution_gate import require_analyst_query_authorized
    question = "Count events on December 2, 2026 from 10 to 11 am versus 1 to 2 pm Eastern."
    with pytest.raises(PermissionError, match="TIME_AGGREGATE_WRITER_PROOF_REQUIRED"):
        require_analyst_query_authorized(question, {
            "query": "search index=power | stats count",
            "earliest_time": "1796223600", "latest_time": "1796238000", "row_limit": 100})
