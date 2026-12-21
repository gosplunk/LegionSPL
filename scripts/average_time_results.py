"""Validate and label native mean/count rows against the requested event-time buckets."""
from datetime import datetime
from decimal import Decimal, InvalidOperation
import re
from zoneinfo import ZoneInfo

from result_collection_budget import POLICY_MAX_ROWS


def _epoch(value):
    if re.fullmatch(r"[0-9]{1,12}", str(value)):
        return int(value)
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None or stamp.microsecond:
        raise ValueError("Time bounds must be absolute whole seconds")
    return int(stamp.timestamp())


def hour_offset_seconds(start, timezone_name):
    offset = datetime.fromtimestamp(int(start), ZoneInfo(timezone_name)).utcoffset()
    return -int(offset.total_seconds()) % 3600


def bucket_intervals(proof):
    request = proof["request"]
    start, end = int(proof["earliest"]), int(proof["latest"])
    if start >= end:
        raise ValueError("Invalid transport bounds")
    if request["temporal"] == "comparison":
        spans = [(_epoch(w["earliest"]), _epoch(w["latest"])) for w in request["windows"]]
        if (len(spans) != 2 or any(a >= b for a, b in spans)
                or sorted(spans)[0][1] > sorted(spans)[1][0]
                or min(a for a, b in spans) != start or max(b for a, b in spans) != end):
            raise ValueError("Comparison windows must be disjoint and match the transport bounds")
        return [(a, a, b) for a, b in spans]
    if request["temporal"] != "hourly":
        raise ValueError("Unknown time aggregation")
    offset = hour_offset_seconds(start, request["timezone"])
    if offset != hour_offset_seconds(end - 1, request["timezone"]):
        raise ValueError("The local hour alignment changes inside this window")
    first = start - (start - offset) % 3600
    buckets = range(first, end, 3600)
    if len(buckets) > POLICY_MAX_ROWS:
        raise ValueError("Bucket count exceeds the collection limit")
    return [(b, max(b, start), min(b + 3600, end)) for b in buckets]


def temporal_rows(rows, proof):
    """A missing group can be filled only by the caller holding a complete result receipt."""
    try:
        spans = bucket_intervals(proof)
        zone = ZoneInfo(proof["request"]["timezone"])
        allowed = {bucket for bucket, _, _ in spans}
        observed = {}
        if not isinstance(rows, list):
            return None
        for row in rows:
            if not isinstance(row, dict) or set(row) not in ({"bucket", "average", "readings"}, {"bucket", "readings"}):
                return None
            if not re.fullmatch(r"[0-9]{1,12}(?:\.0+)?", str(row["bucket"])):
                return None
            bucket = int(Decimal(str(row["bucket"])))
            if bucket not in allowed or bucket in observed or not re.fullmatch(r"(?:0|[1-9][0-9]{0,18})", str(row["readings"])):
                return None
            count = int(row["readings"])
            average = row.get("average")
            if count:
                value = Decimal(str(average))
                if (proof.get("status") == "verified_empty" or not value.is_finite()
                        or not value.is_zero() and abs(value.adjusted()) > 324):
                    return None
            elif average not in ("", None):
                return None
            observed[bucket] = (average, count)
        result = []
        for bucket, start, end in spans:
            a, b = (datetime.fromtimestamp(t, zone) for t in (start, end))
            end_format = "%H:%M %Z" if a.date() == b.date() else "%Y-%m-%d %H:%M %Z"
            label = f"{a:%Y-%m-%d %H:%M %Z} – {b.strftime(end_format)}"
            average, count = observed.get(bucket, (None, 0))
            result.append({"window": label, "average": average if count else "Unavailable", "readings": count})
        return result
    except (KeyError, TypeError, AttributeError, ValueError, OSError, OverflowError, InvalidOperation):
        return None


def describe_rows(rows, proof):
    unit = proof.get("display_unit") or (proof.get("family") or {}).get("unit", "")
    suffix = " " + unit if unit else ""
    measure = proof["request"]["measure"].capitalize()
    selected = (proof.get("population") or {}).get("selected") or []
    population = ", ".join(c.replace("_", " ") for c in selected)
    lines = [f"{measure} for {proof['request']['source']}" + (f" ({population})" if population else "") + "."]
    for row in rows:
        mean = str(row["average"]) + suffix if row["readings"] else "average unavailable"
        lines.append(f"{row['window']}: {mean} ({row['readings']} readings).")
    if proof["request"]["temporal"] == "comparison":
        if all(row["readings"] for row in rows):
            delta = Decimal(str(rows[1]["average"])) - Decimal(str(rows[0]["average"]))
            lines.append(f"Change (second window minus first): {delta:+f}{suffix}.")
        else:
            lines.append("Change unavailable because one or both windows have no contributing readings.")
    return "\n".join(lines)
