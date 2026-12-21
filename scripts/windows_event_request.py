"""What a Windows result row represents, independently of where events are stored."""
from __future__ import annotations

import json
import re

from event_frequency import _NUMBERS, _N

DOMAIN = re.compile(r"\b(?:windows|wineventlog|sysmon)\b", re.I)
IDENTIFIER = r"(?:event\s*(?:ids?|codes?|identifiers?|numbers?|types?)|eventlog\s+ids?)"
RANK = r"\b(?:rank(?:ed|ing)?|top|common(?:est)?|most|least|frequen\w*|often|busiest|highest|lowest|prevalent|popular|leading)\b"
CHANNELS = {"security", "application", "system"}
VALUE = r"""(?:"([^"\n]{1,128})"|'([^'\n]{1,128})'|([\w](?:[-.\w:/@]{0,126}[\w:/@-])?))"""
# Content that describes the ranking/count itself, after consuming every
# population selector. Do not accept arbitrary adjectives as population scope.
PROSE = set("""
a across activity all also an and any are arrive arrived as associated at be both breakdown broken
busiest by came can channel channels code codes come common commonest computer conventional
corresponding could count counted counts did different display distinct do does down each emitted
entries entry event eventcode eventcodes eventid eventids eventlog eventtypes events example explain
families family find first for from frequent frequently frequency generated get give got group grouped
groups had happen happened happens has have highest hits how id identifier identifiers ids in include
including individual ingested instances integer into is it its just leading least less limit list log
logged logs look looking lowest many matching me mean meaning means meant message messages more most
much my name named names native non number numbers numeric numerical observed occur occurred occurrence
occurrences occurring occurs of often on only or order ordered ordinary our out overall per please
plus popular prevalent produced provider providers rank ranked ranking receive received record recorded
records recurring regular report reported represent represents respective results retrieve return rows
same saw say says see seeing seen separately show showed shows shown signifies signify since sort sorted
source sources standard sysmon tally tallies tell that the their them then these they this those through
time times to together top total traditional type types up us volume was we were what when where whether
which who whose window windows wineventlog with would you your appear appeared appears bottom combined
desc descending ascending describe detail regardless indicate indicates describes is equals equal of
""".split())
EXCLUDE = r"(?:excluding|exclude|except(?:\s+for)?|without|omit(?:ting)?|not\s+including|but\s+not|non[- ])"
STANDARD = r"(?:standard|regular|traditional|conventional|ordinary|non[- ]sysmon)(?:\s+windows)?(?:\s+event)?(?:\s+logs?)?"
KEY = "windows_event_request"


# Bind a quantity to either an explicit ranking directive, its modifier,
# or its dimension. Use the identical spans for validation and consumption.
RANK_QUANTITY = re.compile(
    rf"\b(?:top|bottom|first|return|limit(?:\s+to)?)\s+({_N})\b|"
    rf"\b({_N})\s+(?={RANK}|\b(?:windows|standard|sysmon|event|ids?|codes?)\b)", re.I)


def _quantity(text):
    numbers = [match[1] or match[2] for match in RANK_QUANTITY.finditer(text)]
    values = {int(word) if word.isdecimal() else _NUMBERS[word] for word in numbers}
    if len(values) > 1 or any(value > 200 for value in values):
        return None
    return next(iter(values), 10)


def _descriptive_word(word):
    if word in PROSE:
        return True
    # Inflections of an admitted operation or output word do not introduce a
    # population predicate. Keep unrecognized roots available to the scope guard.
    if word.endswith("ies"):
        return word[:-3] + "y" in PROSE
    for suffix in ("ing", "ed", "s"):
        if word.endswith(suffix):
            stem = word[:-len(suffix)]
            if stem in PROSE or stem + "e" in PROSE or (
                    len(stem) > 2 and stem[-1] == stem[-2] and stem[:-1] in PROSE):
                return True
    return False


def provider_ranking_requested(question):
    """Reserve provider-sensitive event type rankings even when a qualifier is unsupported."""
    from raw_event_xml import mentions_raw_xml
    return bool(DOMAIN.search(question) and re.search(IDENTIFIER, question, re.I)
                and re.search(RANK, question, re.I) and not mentions_raw_xml(question.casefold())
                and not re.search(r"\b(?:rex|regex|extract(?:ed|ion)?)\b", question, re.I))


def shape(question, context=None):
    from question_intelligence import remove_outer_time_phrases
    from raw_event_xml import mentions_raw_xml

    if not DOMAIN.search(question) or mentions_raw_xml(question.casefold()) or re.search(r"\b(?:rex|regex)\b", question, re.I):
        return {}
    text = remove_outer_time_phrases(question)
    text = re.sub(r"\b(?:earliest|latest)(?:_time)?\s*=\s*\d+\b", " ", text, flags=re.I)
    q = text.casefold()
    if not re.search(r"\b(?:event\w*|logs?|records?|entries|ids?|codes?)\b", q):
        return {}
    if re.search(RANK, q) and not re.search(r"\b" + IDENTIFIER + r"\b|\b(?:ids?|codes?)\b", q):
        return {}  # A channel or provider ranking keeps its existing grouping dimension.
    group = re.search(r"\b" + IDENTIFIER + r"\b|\b(?:ids?|codes?)\b", q)
    id_match = re.search(r"\b(?:event\s*)?(?:id|code|identifier|number)\s*(?:(?:equals?|is|of)\s+|=\s*|#\s*)?(\d{1,10})\b", q)
    if group and re.search(RANK, q) and not id_match:
        kind = "rank"
    elif id_match and re.search(r"\b(?:mean(?:ing|t|s)?|represent\w*|signif\w*|indicat\w*|explain|describ\w*)\b", q) and not re.search(r"\b(?:count|how many|tally|total)\b", q):
        kind = "meaning"
    elif re.search(r"\b(?:how\s+many|(?:total\s+)?number\s+of|count|tally|volume|how\s+often)\b", q):
        kind = "id_count" if id_match else "volume"
        if group and not id_match:
            return {}
    else:
        return {}

    request = {"kind": kind, "scope": ""}
    if kind == "rank":
        limit = _quantity(q)
        if not limit:
            return {}
        request.update(limit=limit, direction="asc" if re.search(r"\b(?:least|lowest|bottom)\b", q) else "desc")
    if id_match:
        request["event_id"] = int(id_match[1])
        text = text[:id_match.start(1)] + " " + text[id_match.end(1):]

    partition = r"\b(?:per|within each|for each)\s+(?:windows\s+)?(?:provider|channel|host|source)|\bby\s+(?:channel|host|source)\b|\b(?:order(?:ed)?|sort(?:ed)?)\s+(?:ascending|descending|by)\b(?!\s+(?:count|frequency))"
    if kind == "rank" and re.search(partition, q):
        return {}
    if kind in {"volume", "id_count"} and re.search(r"\b(?:per|by|grouped by|split by|for each)\s+(?:provider|channel|host|event)", q):
        return {}  # A grouped count cannot be represented by a scalar.
    if re.search(r"\b(?:distinct|unique)\s+(?:windows\s+)?(?:events?|records?|ids?|types?|providers?|channels?|sources?)\b|\b(?:per|for each)\s+host\b", q):
        return {}
    filters = {}
    def record(match):
        name = match[1].casefold()
        value = next(s for s in match.groups()[1:] if s is not None)
        if name in filters and filters[name] != value:
            return " conflicting_filters "
        filters[name] = value
        return " "
    text = re.sub(r"\b(host|computer|user|index|source|sourcetype|provider|channel)\s*=\s*" + VALUE, record, text, flags=re.I)
    text = re.sub(r"\b(?:on|from|for|by)\s+(?:the\s+)?(host|computer|user|provider|channel)\s+(?:named\s+)?" + VALUE,
                  record, text, flags=re.I)
    if re.search(r"\b(?:this|that)\s+(?:host|computer)\b", text, re.I):
        request["needs_host"] = not ("host" in filters or "computer" in filters)
        text = re.sub(r"\b(?:this|that)\s+(?:host|computer)\b", " ", text, flags=re.I)
    # An unquoted hostname is valid in ordinary "on NAME" wording. Consume
    # it only after dates and explicit "on host"/channel clauses were removed.
    def bare_host(match):
        value = match[1].rstrip(".")
        if value.casefold() in PROSE | CHANNELS | {"host", "that", "this", "each"}:
            return match[0]
        if "host" in filters and filters["host"] != value:
            return " conflicting_filters "
        filters["host"] = value
        return " "
    text = re.sub(r"\bon\s+([\w][-.\w]{0,126})(?=\s|[.,?!;]|$)", bare_host, text, flags=re.I)
    # Windows ships this publisher under a native manifest name. Its alias
    # may nominate an exact provider filter; only matching events can verify it.
    alias = re.search(r"\b(?:microsoft[- ]+)?windows[- ]+security[- ]+auditing\b", text, re.I)
    if alias:
        if filters.get("provider", "Microsoft-Windows-Security-Auditing").casefold() != "microsoft-windows-security-auditing":
            return {}
        filters["provider"] = "Microsoft-Windows-Security-Auditing"
        text = text[:alias.start()] + " " + text[alias.end():]
    q = text.casefold()
    named_channels = set(re.findall(r"\b(security|application|system)\s+(?:event\s+)?(?:logs?|channels?)\b", q))
    channel = filters.pop("channel", "") or next(iter(named_channels), "")
    provider = filters.pop("provider", "")
    exclude_sysmon = re.search(r"\b" + EXCLUDE + r"\s*(?:the\s+)?sysmon\b", q)
    exclude_standard = re.search(r"\b" + EXCLUDE + r"\s+(?:the\s+)?" + STANDARD + r"\b", q)
    standard = re.search(r"\b" + STANDARD + r"\b", q)
    sysmon = re.search(r"\bsysmon\b", q)
    both = re.search(r"\b(?:all|both|every)\s+(?:the\s+)?(?:windows\s+)?(?:event\s+)?(?:providers?|families|logs?|channels?)\b", q)
    if sysmon and (re.search(r"\b(?:including|alongside|as well as)\s+(?:the\s+)?sysmon", q)
                    or re.search(r"\bwindows(?:\s+(?:event\s+)?logs?)?\s+(?:and|plus)\s+sysmon\b", q)):
        both = bool(re.search(r"\bwindows\b", q))
    if len(named_channels) > 1 or exclude_standard and exclude_sysmon or channel and (exclude_standard or exclude_sysmon):
        return {}
    if sysmon and (channel or provider):
        # Preserve the narrower named standard source inside an explicit union.
        if (channel and provider or exclude_standard or exclude_sysmon
                or not re.search(r"\b(?:and|plus|alongside|both|including)\b", q)):
            return {}
        request["scope"] = "both"
        request["include_with_sysmon"] = {"channel": channel} if channel else {"provider": provider}
    elif channel:
        request.update(scope=channel.lower() if channel.lower() in CHANNELS else "channel", channel=channel)
    elif provider:
        request["scope"] = "provider"
    elif exclude_sysmon:
        request["scope"] = "standard"
    elif exclude_standard:
        request["scope"] = "sysmon"
    elif both or sysmon and standard:
        request["scope"] = "both"
    elif sysmon or standard:
        request["scope"] = "sysmon" if sysmon else "standard"
    if not request["scope"] and re.search(
            r"\b(?:show|include|with|list)\s+(?:their|the|each|its)?\s*providers?\b|\bprovider[- /]+(?:and[- /]+)?event[- /]+id\s+pairs?\b", q):
        request["scope"] = "both"
    if provider and not request.get("include_with_sysmon"):
        request["provider"] = provider
    if filters:
        request["filters"] = filters
        if "host" in filters:
            request["host"] = filters["host"]

    # Reject unfinished/unimplemented predicates, joins, groupings and mutations.
    if re.search(r"\b(?:or|except|excluding|without|not|omit|exclude)\b", re.sub(
            r"\b" + EXCLUDE + rf"\s*(?:the\s+)?(?:sysmon|{STANDARD})\b", " ", q)):
        return {}
    remainder = re.sub(r"\b(?:security|application|system)\s+(?:event\s+)?(?:log|channel)s?\b", "", q)
    remainder = re.sub(r"\b" + EXCLUDE + rf"\s*(?:the\s+)?(?:sysmon|{STANDARD})\b", " ", remainder)
    remainder = RANK_QUANTITY.sub(" ", remainder)
    if re.search(r"[<>=|*]", remainder) or not all(_descriptive_word(word) for word in re.findall(r"[\w]+", remainder)):
        return {}
    if (kind == "rank" and not request["scope"] and isinstance(context, dict)
            and (context.get("effective_objective") or context.get("original_question")) == question
            and context.get("identity_verification") in {"request", "request_and_investigation", "legacy_investigation_only"}
            and context.get("windows_provider_scope") in {"standard", "sysmon", "both"}):
        request["scope"] = context["windows_provider_scope"]
        request["scope_reply"] = True
        selector = context.get("windows_provider_filter")
        if isinstance(selector, dict) and len(selector) == 1:
            for key, value in selector.items():
                if key in {"provider", "channel"} and isinstance(value, str) and 0 < len(value) <= 128:
                    request[key] = value
    return request


def requirement(contract):
    literals = (contract.to_dict() if hasattr(contract, "to_dict") else contract or {}).get("required_literals", [])
    return next((json.loads(v["value"]) for v in literals if v.get("kind") == KEY), {})


def clarification_needed(request, proof):
    return (request.get("kind") == "rank" and not request.get("scope")
            and {"standard", "sysmon"}.issubset(proof.get("available_families", ())))


def results_match(request, rows):
    """Verify returned row identities before an answer can be marked complete."""
    def integer(value):
        return type(value) is int and value >= 0 or isinstance(value, str) and value.isascii() and value.isdigit()

    if request["kind"] in {"volume", "id_count"}:
        return len(rows) == 1 and isinstance(rows[0], dict) and integer(rows[0].get("events"))
    if request["kind"] == "rank" and len(rows) > request["limit"]:
        return False
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or not integer(row.get("events")) or not integer(row.get("event_id")):
            return False
        provider = row.get("provider")
        if not isinstance(provider, str) or not provider.strip():
            return False
        identity = provider, int(row["event_id"])
        if identity in seen or request.get("event_id", identity[1]) != identity[1]:
            return False
        seen.add(identity)
    return True
