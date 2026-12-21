"""Typed semantic operation registry; complexity is independent of model performance."""
from .models import Operation

OPERATIONS = {
 "count_by": (1, "Count all events per entity, sorted by entity.", {"entity":"string","value":"integer"}),
 "distinct_by": (2, "Count distinct object IDs per entity, sorted by entity; repeated objects count once.", {"entity":"string","value":"integer"}),
 "sum_by": (2, "Sum the numeric measurement per entity, sorted by entity.", {"entity":"string","value":"decimal"}),
 "avg_by": (2, "Average the numeric measurement per entity, sorted by entity.", {"entity":"string","value":"decimal"}),
 "ratio_by": (4, "For each entity return failed count divided by successful count; null if denominator is zero. Sort by entity.", {"entity":"string","value":"decimal?"}),
 "top_numeric": (3, "Return the two entities with largest measurement totals. Break ties by entity ascending.", {"entity":"string","value":"decimal"}),
 "filtered_sum": (3, "Exclude failed events and zone-b, then sum measurements per entity, sorted by entity.", {"entity":"string","value":"decimal"}),
 "filter_after": (3, "Count events per entity and retain groups with at least 13 events, sorted by entity.", {"entity":"string","value":"integer"}),
 "eventstats": (4, "Annotate every event with its entity total; return ordinal, entity and total in ordinal order.", {"seq":"integer","entity":"string","value":"decimal"}),
 "cumulative": (5, "In epoch then ordinal order, compute running measurement total partitioned by entity and zone. Return ordinal, entity and running total.", {"seq":"integer","entity":"string","value":"decimal"}),
 "previous": (5, "In epoch then ordinal order, return each event's previous measurement within entity and zone; null for the first. Return ordinal, entity and previous value.", {"seq":"integer","entity":"string","value":"decimal?"}),
 "time_window": (3, "Count events per entity in the declared half-open [start+10,start+30) time window, sorted by entity.", {"entity":"string","value":"integer"}),
 "first_last": (5, "Select the last measurement per entity by epoch then ordinal, sorted by entity.", {"entity":"string","value":"decimal"}),
 "mv_counts": (4, "Expand labels, counting label occurrences including repeats; sort by label.", {"tag":"string","value":"integer"}),
 "null_counts": (4, "Count optional-note states separately: missing key, explicit JSON null, empty string, and nonempty string. Sort by state.", {"kind":"string","value":"integer"}),
 "transitions": (6, "In epoch then ordinal order count status changes within entity and zone, excluding each first event. Sort by entity.", {"entity":"string","value":"integer"}),
}


def operation(name: str, anchor: int) -> Operation:
    _,_,out=OPERATIONS[name]
    return Operation(name,out,True,{"window_start":anchor+10,"window_end":anchor+30,"group_minimum":13,"top_n":2})
