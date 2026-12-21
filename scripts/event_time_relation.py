"""Identify a bounded gap between events without treating it as a search date."""
import re


_WORD_NUMBERS = "one two three four five six seven eight nine ten eleven twelve".split()
_INTERVAL = re.compile(
    r"\bwithin\s+(?:(?:the\s+)?(?:next|following|previous|preceding)\s+)?(?P<count>[1-9]\d{0,2}|"
    + "|".join(_WORD_NUMBERS) + r")\s+(?P<unit>seconds?|minutes?|hours?)\b", re.I)
_PAIR = re.compile(
    r"\b(?:followed\s+by|preceded\s+by)\b|"
    r"\b(?:failed|unsuccessful|successful)\b[^.?!;]+?\b(?:after|before|then|follow(?:s|ed|ing)?|precede[sd]?)\b[^.?!;]+?\b(?:failed|unsuccessful|successful)\b|"
    r"\bdid\s+(?:a|an|any|each)\b[^.?!;]*?\bhave\s+(?:a|an|any)\b", re.I)


def event_gap(text):
    """Require two related events in one clause. A clock-relative request stays intact."""
    for gap in _INTERVAL.finditer(text):
        prefix = re.split(r"[.?!;]", text[:gap.start()])[-1]
        tail = text[gap.end():].lstrip()
        if re.match(r"(?:from|starting) now\b", tail, re.I):
            continue
        if tail and tail[0] not in ".?!;," and not re.match(r"(?:for|on|today|yesterday|during|since|in|over|from|between)\b", tail, re.I):
            continue
        prefix = re.split(r"\b(?:and then |and )?(?:show|list|search|predict|forecast)\s+(?:me\s+)?(?:events|activity|counts)\b", prefix, flags=re.I)[-1]
        if _PAIR.search(prefix) and not re.search(r"\b(?:from now|starting now|forecast|predict)\b", prefix, re.I):
            return gap
    return None


def gap_seconds(gap):
    count = gap["count"].lower()
    n = int(count) if count.isdigit() else _WORD_NUMBERS.index(count) + 1
    return n * {"s": 1, "m": 60, "h": 3600}[gap["unit"][0].lower()]
