from analyst_requirements import _literal_query_output_fields, _query_ordering
from spl_field_order import sort_before_field_creation

STATE = {"field_strategy_output": {"source_field_inventory": {"observed_fields": ["_time", "value", "unit"]}}}


def test_reports_late_rename_and_keeps_group_sort():
    q = "search index=x | sort 0 order_key, unit | streamstats current=f last(value) as before by unit | rename _time as order_key | table order_key unit before"
    issues = sort_before_field_creation(q, STATE)
    assert [(v["field"], v["using_stage"], v["creation_stage"]) for v in issues] == [("order_key", 2, 4)]
    assert issues[0]["using_command"] == "sort 0 order_key, unit"
    assert not sort_before_field_creation(q.replace("sort 0 order_key, unit", "sort 0 _time, unit"), STATE)


def test_source_field_is_available_even_if_overwritten_later():
    q = "search index=x | sort 0 value, unit | eval value=abs(value), order_key=_time"
    assert not sort_before_field_creation(q, STATE)


def test_valid_projection_after_eval_and_streamstats():
    q = "search index=x | eval order_key=_time, reading=value | sort 0 order_key, unit | streamstats current=f last(reading) as before by unit | table order_key, unit, reading, before | sort 0 order_key, unit"
    assert not sort_before_field_creation(q, STATE)
    assert _literal_query_output_fields(q) == {"order_key", "unit", "reading", "before"}
    assert _query_ordering(q) == [("order_key", "asc"), ("unit", "asc")]


def test_stats_closed_namespace_does_not_create_table_fields():
    assert _literal_query_output_fields("search index=x | stats count by unit | table stamp count unit") == {"count", "unit"}

