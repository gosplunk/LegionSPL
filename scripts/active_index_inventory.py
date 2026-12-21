"""Request-scoped metadata aggregation for an explicitly requested index dimension."""
import json
import re

from model_first_semantics import require


def requested(contract):
    from intent_scope import authoritative_index_inventory_plan

    plan = authoritative_index_inventory_plan(contract)
    return plan is not None


def operation(contract, question, profile):
    from domain_catalog_context import _authorized_inventory, _permitted_sources
    from event_frequency import bounds
    from scripts.investigation_context import SOURCE_ENVIRONMENT

    require(requested(contract), "The request does not authorize an index activity inventory.")
    env = profile if profile is not None else SOURCE_ENVIRONMENT.get()
    receipt = (env or {}).get("inventory_receipt", {})
    require(_authorized_inventory(env) and receipt.get("interface") == "search_visible_tstats_metadata"
            and receipt.get("truncated") is False, "The authorized source inventory is unavailable or incomplete.")
    earliest, latest = bounds(contract["time"])
    require(bounds(receipt["window"]) == (earliest, latest), "The inventory covers a different request window.")
    from environment_profile import load_dataset_provenance_registry
    require(load_dataset_provenance_registry().get("status") not in {"invalid", "environment_mismatch"},
            "The current environment scope could not be verified.")
    allowed = {(row["dataset"]["index"], row["dataset"]["sourcetype"])
               for row in _permitted_sources(question, env) if not row["dataset"]["index"].startswith("_")}
    # Bind the native aggregation to every permitted source, including those
    # absent from field samples. A negative list could admit a newly added
    # source between the inventory and answer searches.
    branches = []
    indexes = sorted({i for i, _ in allowed})
    for index in indexes:
        sources = sorted(st for i, st in allowed if i == index)
        names = [index, *sources]
        require(all(re.fullmatch(r"[A-Za-z0-9_.:-]+", name) for name in names),
                "An eligible source cannot be represented safely.")
        selector = ("sourcetype=" + json.dumps(sources[0]) if len(sources) == 1 else
                    "sourcetype IN (" + ", ".join(json.dumps(st) for st in sources) + ")")
        branches.append("(index=" + json.dumps(index) + " " + selector + ")")
    # An observed, complete, empty scope still gets an executed aggregation.
    scope = " OR ".join(branches) or "(index=* NOT index=_* NOT index=*)"
    ranking = contract.get("ranking") or {}
    return {"operation": "index_activity", "scope": scope, **ranking,
            "authorized_index_count": len(indexes), "columns": ["index", contract["measures"][0]["name"]],
            "earliest_time": earliest, "latest_time": latest}


def validate(query, spec):
    # Only the requested count, grouping and optional rank can establish activity.
    name = re.escape(spec["columns"][1])
    alias = r"(?:\s+as\s+count)?" if name == "count" else r"\s+as\s+" + name
    scope = "(?P<scope>.+?)"
    aggregate = r"count" + alias
    # Metadata counts can differ from records returned by an event search.
    # In particular, a search-time extraction may yield several rows per indexed event.
    require(not re.match(r"\s*\|?\s*tstats\b", query, re.I),
            "Count the matching event records with search and stats count by index. "
            "The metadata count can differ for the same sources.")
    search = r"search\s+" + scope + r"\s*\|\s*stats\s+" + aggregate + r"\s+by\s+index"
    projection = r"(?:\s*\|\s*(?:table|fields)\s+index[\s,]+" + name + r")?"
    order = ""
    if spec.get("limit"):
        sign = "-" if spec["direction"] == "desc" else r"\+"
        order = (r"\s*\|\s*sort\s+0\s+" + sign + r"\s*" + name +
                 r"(?:[\s,]+\+?\s*index)\s*\|\s*head\s+" + str(spec["limit"]))
    matched = re.fullmatch(search + order + projection, query.strip(), re.I | re.S)
    message = "Use the supplied scope verbatim and count by index with no row limit or extra filters."
    if order:
        message = ("Use the supplied scope and count by index. Sort all groups by the requested count "
                   "direction and then index ascending before taking the requested number of rows.")
    require(matched, message)
    # A verbatim WHERE is already proved by the authorized inventory and
    # needs no Boolean expansion, regardless of the number of sourcetypes.
    if matched["scope"] == spec["scope"]:
        return
    # Compare trees without expanding Boolean branches. Allow a set as large as
    # the supplied inventory. The parser's token and nesting bounds still apply.
    from selection_ast import parse_selection
    trusted = spec["scope"]
    set_limit = max(16, trusted.count(",") + 1)
    require(parse_selection(matched["scope"], max_set_values=set_limit)
            == parse_selection(trusted, max_set_values=set_limit), message)
