"""Analyst-facing Windows log-family choice and bounded typed replies."""
from itertools import islice
import re


REASON = "clarification_required:windows_provider_scope"
PROMPT = "I found both Sysmon and standard Windows event logs. Which should I include?"
_LABELS = (("standard", "Standard Windows logs"), ("sysmon", "Sysmon only"), ("both", "Both"))


def public_provider_names(values):
    """Native names offered for a typed narrowing of a family button."""
    if not isinstance(values, list) or len(values) > 128:
        return []
    names = []
    for item in values:
        if not isinstance(item, dict):
            return []
        family, field, value = (item.get(k) for k in ("family", "field", "value"))
        if (family not in ("sysmon", "standard") or field not in ("provider", "channel")
                or not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ./_:-]{0,155}", value)):
            return []
        names.append({"family": family, "field": field, "value": value})
    return names


def provider_scope_clarification(proof=None):
    def observed():
        for field, group in (("channel", "channels"), ("provider", "providers")):
            for family in ("standard", "sysmon"):
                values = ((proof or {}).get(group) or {}).get(family, [])
                if isinstance(values, list):
                    for value in values:
                        yield from public_provider_names([{"family":family, "field":field, "value":value}])
    names = list(islice(observed(), 128))
    return {"required": True, "prompt": PROMPT, "label": "Windows event logs", "reasons": [REASON],
            "choices": [{"id": key, "label": label} for key, label in _LABELS],
            **({"windows_provider_names": names} if names else {})}


def _reply_words(text):
    if not isinstance(text, str):
        return None
    words = " ".join(text.lower().strip(" .!?").split())
    words = re.sub(r"^(?:please )?(?:(?:include|use|show me|choose) )?(?:just |only )?(?:the )?", "", words)
    words = re.sub(r"(?: only)?(?: please)?$", "", words)
    return words


def provider_reply(text):
    words = _reply_words(text) or ""
    if re.fullmatch(r"(?:standard|regular)(?: windows)?(?: event)?(?: logs?)?", words):
        return "standard"
    if re.fullmatch(r"sysmon(?: event)?(?: logs?)?", words):
        return "sysmon"
    if re.fullmatch(r"both(?: (?:groups|families|sources|logs)(?: together)?)?", words):
        return "both"
    return None


def provider_filter_reply(text, names):
    words = _reply_words(text) or ""
    def native_words(value):
        return " ".join(re.split(r"[-_./\s]+", value.casefold())).strip()
    target = native_words(words)
    matches = set()
    for item in names:
        full = native_words(item["value"])
        aliases = {full, full.removeprefix("microsoft ")}
        if target in aliases or target in {f"{alias} {item['field']}" for alias in aliases}:
            matches.add((item["family"], item["field"], item["value"]))
    if len(matches) == 1:
        family, field, value = matches.pop()
        return family, {field: value}
    return None, {}


def asks_about_standard_logs(text):
    if not isinstance(text, str):
        return False
    words = " ".join(text.casefold().strip(" .?!").split()).translate(str.maketrans("", "", "\"'“”‘’"))
    family = r"(?:the )?standard (?:windows )?(?:event )?logs?"
    return bool(re.fullmatch(
        rf"(?:what (?:do|does|would) {family} (?:cover|include|mean)|what (?:are|is) {family}|"
        rf"(?:what|which) (?:channels|logs|sources) (?:are (?:included )?in|make up) {family}|"
        rf"(?:what is|whats) (?:included )?in {family}|what do you mean by {family}|"
        rf"which {family} (?:did you (?:see|find)|were observed))", words))


def standard_logs_explanation(names):
    channels = sorted({n["value"] for n in names if n["family"] == "standard" and n["field"] == "channel"})
    if channels:
        return "Standard Windows channels observed for your original time range include " + ", ".join(channels) + ". "
    providers = sorted({n["value"] for n in names if n["family"] == "standard" and n["field"] == "provider"})
    if providers:
        return "Standard Windows providers observed for your original time range include " + ", ".join(providers) + ". "
    return "The source check did not identify the individual standard channels for your original time range. "


def independent_question(text, names=()):
    """A full new ask in the reply box starts its own investigation."""
    if not isinstance(text, str) or provider_reply(text) or provider_filter_reply(text, names)[0]:
        return False
    words = " ".join(text.strip().lower().split())
    if len(words.split()) < 4:
        return False
    return bool(re.match(r"(?:what|which|how|when|where|were|did|is|was|find|list|rank|count|calculate|compare|"
                         r"show me|give me)\b", words) or
                re.match(r"(?:in|over|for|since|during|today|yesterday|on)\b[^?!;]*?\b"
                         r"(?:what|which|how many|rank|list|show me|find|did)\b", words))
