#!/usr/bin/env python3
"""Retrieve SPL snippets from Splunk Offline Docs compact RAG index."""

from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from question_intelligence import infer_question_dimensions
from retrieval_eligibility import inference_record_eligible

try:
    from windows_event_code_catalog import intents_for_question, rag_tokens_for_intent
except ImportError:  # pragma: no cover
    def intents_for_question(_question: str) -> list[str]:
        return []

    def rag_tokens_for_intent(_intent: str) -> set[str]:
        return set()

INDEX_PATH_DEFAULT = Path("artifacts/knowledge/spl_offline_docs_rag_index.json")

FORBIDDEN_SNIPPET_TERMS: tuple[str, ...] = (
    "| collect",
    "| sendalert",
    "| outputlookup",
    "| delete",
    "| script",
    "| rest",
)

SPL_COMMAND_TOKENS: tuple[str, ...] = (
    "stats",
    "rex",
    "eval",
    "where",
    "table",
    "tstats",
    "timechart",
    "join",
    "lookup",
    "transaction",
    "dedup",
    "sort",
    "head",
    "tail",
    "append",
    "multisearch",
    "bin",
    "chart",
    "fields",
    "rename",
    "fillnull",
    "coalesce",
    "spath",
    "regex",
    "subsearch",
)

INTENT_TOPIC_ANCHORS: dict[str, tuple[str, ...]] = {
    "top_indexes": ("index", "indexes"),
    "metadata_inventory": ("metadata", "metasearch", "sourcetype"),
    "index_sourcetype_volume": ("sourcetype", "index"),
    "host_activity_summary": ("host", "index"),
    "index_staleness": ("index", "event count"),
    "splunk_internal_health": ("_internal", "splunkd", "health report", "scheduler"),
    "internal_sourcetypes": ("_internal", "splunkd", "sourcetype"),
    "splunk_license_usage": ("license", "license_usage"),
    "forwarder_connectivity": ("forwarder", "deploymentclient", "splunkd"),
    "web_traffic_summary": ("http", "web", "apache", "access_combined", "uri"),
    "apache_access_top_ips": ("http", "web", "apache", "access_combined", "clientip"),
    "apache_suspicious_activity": ("http", "web", "apache", "access_combined", "uri", "user agent"),
    "apache_404_spike": ("http", "web", "apache", "404"),
    "failed_login_activity": ("failed login", "failed logon", "4625", "authentication failure"),
    "linux_auth_failures": ("failed password", "authentication failure", "auth.log"),
    "windows_auth_failures": ("failed logon", "4625", "xmlwineventlog"),
    "network_flow_summary": ("network flow", "src_ip", "dest_ip", "destination port"),
    "app_error_spike": ("application error", "error log", "exceptions"),
}

INTENT_TOPIC_NEGATIVE_TERMS: dict[str, tuple[str, ...]] = {
    "web_traffic_summary": ("splunk web", "web.conf", "browser", "https encryption"),
    "apache_access_top_ips": ("splunk web", "web.conf", "browser", "https encryption"),
    "apache_suspicious_activity": ("splunk web", "web.conf", "browser", "https encryption"),
    "apache_404_spike": ("splunk web", "web.conf", "browser", "https encryption"),
}

QUESTION_STOP_TOKENS: frozenset[str] = frozenset(
    {
        "activity", "the", "and", "from", "into", "only", "return", "each",
        "between", "then", "their", "for", "all", "present", "nonempty",
        "index", "sourcetype", "earliest", "latest", "time", "utc", "raw",
        "events", "event", "field", "fields", "output", "outputs",
        # Prose/SPL glue is not evidence of relevance. In particular, AS/BY
        # formerly selected unrelated latest(_raw) examples for count tasks.
        "as", "by", "in", "to", "of", "is", "are", "a", "an", "it",
        "or", "not", "if", "at", "on", "than", "that", "these", "this",
        "days",
        "hours",
        "investigate",
        "last",
        "most",
        "over",
        "show",
        "summary",
        "using",
        "which",
        "with",
    }
)


def _index_path() -> Path:
    override = str(os.getenv("SPL_OFFLINE_DOCS_RAG_INDEX", "")).strip()
    if override:
        return Path(override)
    return INDEX_PATH_DEFAULT


def _question_tokens(question: str, *, intent: str = "") -> set[str]:
    q = f"{question} {intent}".lower()
    tokens = {
        token
        for token in re.findall(r"[a-z0-9_]{3,}", q)
        if token not in QUESTION_STOP_TOKENS
    }
    dims = infer_question_dimensions(question)
    for key in ("platforms", "activities", "shapes"):
        for value in dims.get(key, []):
            token = str(value).strip().lower()
            if token:
                tokens.add(token)
    intent_name = str(intent or "").strip().lower()
    if intent_name == "botsv3_named_sourcetype_overview":
        tokens.update({"botsv3", "sourcetype", "overview", "stats", "head"})
    elif intent_name in {"stream_dns_activity", "windows_sysmon_dns_activity"}:
        tokens.update({"dns", "stream", "spath", "reply_code"})
    elif intent_name in {"windows_auth_failures", "failed_login_activity"}:
        tokens.update({"4625", "xmlwineventlog", "logon", "failed"})
    elif intent_name in {"windows_successful_logons"}:
        tokens.update({"4624", "xmlwineventlog", "logon", "successful"})
    elif intent_name in {"windows_process_activity"}:
        tokens.update({"eventid", "1", "sysmon", "image", "commandline", "parentimage"})
    elif intent_name in {"windows_process_audit_activity"}:
        tokens.update({"4688", "process", "command_line", "new_process_name"})
    elif intent_name in {"windows_sysmon_network_activity"}:
        tokens.update({"sysmon", "eventid", "3", "destinationip", "network"})
    elif intent_name in {"windows_sysmon_dns_activity"}:
        tokens.update({"sysmon", "eventid", "22", "queryname", "dns"})
    elif intent_name in {"windows_credential_access_activity"}:
        tokens.update({"5379", "credential", "targetname"})
    elif intent_name in {"windows_privilege_assigned_activity"}:
        tokens.update({"4672", "privilege", "privilegelist"})
    elif intent_name in {"top_indexes"}:
        tokens.update({"index", "indexes", "stats", "count", "retrieve", "events", "volume", "busiest"})
    elif intent_name in {"metadata_inventory"}:
        tokens.update({"metadata", "metasearch", "hosts", "sources", "sourcetypes", "inventory"})
    elif intent_name in {"index_sourcetype_volume"}:
        tokens.update({"sourcetype", "stats", "count", "index", "volume"})
    elif intent_name in {"splunk_internal_health", "internal_sourcetypes"}:
        tokens.update({"_internal", "scheduler", "search_telemetry", "splunkd", "internal"})
    elif intent_name in {"splunk_license_usage"}:
        tokens.update({"license", "quota", "_internal", "usage"})
    elif intent_name in {"forwarder_connectivity"}:
        tokens.update({"forwarder", "deploymentclient", "splunkd", "connectivity"})
    elif intent_name in {"host_activity_summary", "index_staleness"}:
        tokens.update({"host", "index", "stats", "count", "activity"})
    elif intent_name in {
        "web_traffic_summary",
        "apache_access_top_ips",
        "apache_suspicious_activity",
        "apache_404_spike",
        "apache_404_scanning",
        "apache_suspicious_user_agents",
        "apache_sensitive_path_probing",
    }:
        tokens.update({"web", "access", "access_combined", "clientip", "uri", "status", "stats"})
    elif intent_name in {"network_flow_summary", "aws_vpc_flow_activity"}:
        tokens.update({"network", "flow", "src", "dest", "port", "stats"})
    elif intent_name in {"app_error_spike"}:
        tokens.update({"error", "sourcetype", "host", "stats", "count"})
    for intent_guess in intents_for_question(question):
        tokens.update(rag_tokens_for_intent(intent_guess))
    return tokens


def _approved_document_text(row: dict[str, Any]) -> tuple[str, str]:
    """Read only indexed, shipped approved Markdown; the index is a locator.

    Compact indexes may collapse/truncate paragraphs. Do not mistake that
    preview for the complete source. No caller-controlled arbitrary path reads.
    """
    root = Path(__file__).resolve().parent.parent
    approved = (root / "docs/reference/rag_sources").resolve()
    path = (root / str(row.get("path", ""))).resolve()
    if path.is_relative_to(approved) and path.suffix.lower() in {".md", ".txt"}:
        try:
            with path.open("r", encoding="utf-8") as handle:
                text = handle.read(65536)
            return text, "approved_document"
        except (OSError, UnicodeError):
            pass
    return str(row.get("text", "")), "compact_index"


def _prose_excerpt(text: str, *, tokens: set[str], max_chars: int) -> str:
    """Choose complete source prose; code and inline literal units stay atomic."""
    prose = re.sub(r"```[\s\S]*?(?:```|$)", "", text)
    prose = "\n".join(line for line in prose.splitlines()
                      if not re.search(r"\*\*[^*]+\*\*\s*:", line))
    candidates = []
    for position, paragraph in enumerate(re.split(r"\n\s*\n", prose)):
        paragraph = paragraph.strip()
        if not paragraph or paragraph.startswith(("#", "**", "---", "|", "{", "[", "- ")):
            continue
        if re.match(r"(?i)(?:search\s+(?:index|source|sourcetype|host)\s*=|index\s*=|sourcetype\s*=)", paragraph):
            continue
        # Do not split a quoted/backticked literal to manufacture a sentence.
        numbered_list = bool(re.search(r"(?m)^\s*\d+[.)](?:\s|$)", paragraph))
        if numbered_list and re.search(r"(?:^|\n)\s*\d+[.)]\s*$", paragraph):
            continue  # An incomplete next-item marker is not a source sentence.
        sentences = ([paragraph] if numbered_list or any(char in paragraph for char in '`"')
                     else re.split(r"(?<=[.!?])\s+(?=[A-Z])", paragraph))
        for sentence in sentences:
            sentence = sentence.strip()
            # Incomplete trailing index previews are not complete evidence.
            if not sentence or sentence.endswith(('...', '…')) or not re.search(r"[.!?][\"'`)]?$", sentence):
                continue
            if len(sentence) > max_chars or any(term in sentence.lower() for term in FORBIDDEN_SNIPPET_TERMS):
                continue
            score = sum(token in sentence.casefold() for token in tokens)
            candidates.append((score, -position, sentence))
    if not candidates:
        return ""
    candidates.sort(key=lambda row:(row[0],row[1]),reverse=True)
    return candidates[0][2]


def _aggregate_fragment_relevant(question: str, query: str) -> bool:
    """A syntax-only aggregate example needs a requested aggregate operation.

    This is advisory selection, not equivalence or admission. Other examples
    retain their existing lexical/population checks; no candidate is rewritten.
    """
    from analyst_requirements import build_analyst_requirement_contract, compact_contract, _unquoted_text
    from query_templates import _split_pipeline
    try:
        stages = _split_pipeline(query)
    except ValueError:
        return False
    if not stages or stages[0].split(None, 1)[0].casefold() not in {'stats', 'chart', 'timechart'}:
        return True
    if any(stage.split(None, 1)[0].casefold() not in {'stats', 'chart', 'timechart', 'sort', 'head', 'fields', 'table'} for stage in stages):
        return True
    required = {m.get('function') for m in compact_contract(build_analyst_requirement_contract(question)).get('measures', [])
                if m.get('required', True)}
    if not required:
        return True
    # Count and distinct-count are relevant cardinality syntax references,
    # not equivalent measures. Exact meaning remains owned by admission.
    cardinality = {'count', 'dc', 'distinct_count'}
    if required & cardinality:
        required |= cardinality
    from spl_semantic_coverage import _AGGREGATIONS
    text = _unquoted_text(stages[0])
    operations = set(re.findall(r'\b(' + '|'.join(_AGGREGATIONS) + r')\s*(?=\()', text, re.I))
    if re.search(r'\bcount\b(?=\s*(?:AS\b|BY\b|,|$))', text, re.I):
        operations.add('count')
    return bool({op.casefold() for op in operations} & required)


def _extract_spl_examples(text: str, *, max_chars: int, tokens: set[str] | None = None, event_codes: set[str] | None = None, question: str = "") -> str:
    """Extract complete code units, never prose containing the word Search."""
    blocks = re.findall(r"```spl[ \t]*\n([\s\S]*?)```", text, flags=re.I)
    if not blocks:
        blocks = re.findall(r"(?m)^[ \t]*(search[ \t]+(?:index|sourcetype|source|host)[ \t]*=[^\n`]+(?:\n[ \t]*\|[^\n`]+)*)", text, flags=re.I)
    if tokens is not None:
        blocks = sorted(blocks, key=lambda block: -_unit_relevance(block, tokens))
    for block in blocks:
        if question:
            from document_example_scope import document_example_scope_compatible
            if (not document_example_scope_compatible(question, block)
                    or not _aggregate_fragment_relevant(question, block)):
                continue
        if event_codes and not _event_codes(block).issubset(event_codes):
            continue
        if tokens is not None and _unit_relevance(block, tokens) <= 0:
            continue
        value = block.strip()
        if value and len(value) <= max_chars and not any(term in value.lower() for term in FORBIDDEN_SNIPPET_TERMS):
            return value
    return ""


def _lexical_tokens(text: str) -> set[str]:
    tokens = set(re.findall(r"[a-z0-9_]+", str(text).casefold()))
    # Search vocabulary equivalence, never a query or an answer template.
    if "distinct" in tokens:
        tokens.add("unique")
    if "unique" in tokens:
        tokens.add("distinct")
    return tokens - QUESTION_STOP_TOKENS


def _unit_relevance(text: str, tokens: set[str]) -> int:
    return len(_lexical_tokens(text) & tokens)


def _syntax_reference_table(header: str) -> bool:
    """Distinguish reference columns from illustrative search-result columns.

    Example observations (hosts, threats, event counts) are not SPL guidance or
    verified environment evidence. Numeric example values remain useful inside
    a real pattern/command reference; classify by the table's schema, not data.
    """
    columns = {cell.strip().strip("`* ").casefold()
               for cell in re.split(r"(?<!\\)\|", header) if cell.strip()}
    syntax_columns = {"command", "syntax", "function", "pattern", "method",
                      "modifier", "parameter", "argument", "option"}
    return bool(columns & syntax_columns) or (
        bool(columns & {"field", "property"}) and "description" in columns)


def _guidance_excerpt(text: str, *, tokens: set[str], max_chars: int, event_codes: set[str] | None = None) -> str:
    """Rank complete prose and table rows with their original column headers."""
    prose = _prose_excerpt(text, tokens=tokens, max_chars=max_chars)
    candidates = [( _unit_relevance(prose, tokens), prose)] if prose else []
    lines = text.splitlines()
    header = separator = ""
    for position, line in enumerate(lines):
        if not line.lstrip().startswith("|"):
            header = separator = ""
            continue
        if not header:
            header = line
            continue
        if not separator:
            if re.fullmatch(r"[| :\-]+", line):
                separator = line
            else:
                header = line
            continue
        if not _syntax_reference_table(header):
            continue
        unit = "\n".join((header, separator, line))
        if len(unit) <= max_chars and not any(term in unit.lower() for term in FORBIDDEN_SNIPPET_TERMS):
            candidates.append((_unit_relevance(line, tokens), unit))
    if event_codes:
        candidates = [item for item in candidates if _event_codes(item[1]).issubset(event_codes)]
    candidates.sort(key=lambda item: -item[0])
    return candidates[0][1] if candidates and candidates[0][0] > 0 else ""


def _event_codes(text: str) -> set[str]:
    return set(re.findall(r"\bevent[ _-]*(?:code|id)[ _-]*(?:=\s*)?[\"']?(\d+)\b", str(text), re.I))


def _score_topic(row: dict[str, Any], tokens: set[str], *, intent: str = "") -> int:
    title = str(row.get("title", "")).lower()
    path = str(row.get("path", "")).lower()
    text = str(row.get("text", "")).lower()
    intent_name = str(intent or "").strip().lower()
    score = 0
    title_tokens, path_tokens, text_tokens = (_lexical_tokens(value) for value in (title, path, text))
    if not tokens.intersection(title_tokens | path_tokens | text_tokens):
        return 0
    for token in tokens:
        if token in title_tokens:
            score += 8
        if token in path_tokens:
            score += 4
        if token in text_tokens:
            score += 2
            if "_" in token:
                score += 98
    for cmd in SPL_COMMAND_TOKENS:
        if cmd in tokens and (cmd in title or cmd in path or f"| {cmd}" in text or f" {cmd} " in text):
            score += 10
    category = str(row.get("category", "")).strip().lower()
    anchors = INTENT_TOPIC_ANCHORS.get(intent_name, ())
    title_path = f"{title} {path}"
    score += sum(24 for anchor in anchors if anchor in title_path)
    score += sum(4 for anchor in anchors if anchor in text)
    score -= sum(
        80
        for negative_term in INTENT_TOPIC_NEGATIVE_TERMS.get(intent_name, ())
        if negative_term in title_path
    )
    if category == "inventory" and intent_name in {"top_indexes", "metadata_inventory", "index_sourcetype_volume", "host_activity_summary"}:
        score += 12
    if category == "platform_ops" and intent_name in {
        "splunk_internal_health",
        "splunk_license_usage",
        "forwarder_connectivity",
        "internal_sourcetypes",
    }:
        score += 12
    if "search-reference" in path or "search-manual" in path:
        score += 3
    if "optimizing-searches" in path:
        score += 2
    return score


def _topic_matches_intent(row: dict[str, Any], *, intent: str, tokens: set[str]) -> bool:
    anchors = INTENT_TOPIC_ANCHORS.get(str(intent or "").strip().lower(), ())
    if not anchors:
        return True
    title_path = f"{row.get('title', '')} {row.get('path', '')}".lower()
    text = str(row.get("text", "")).lower()
    if any("_" in token and token in f"{title_path} {text}" for token in tokens):
        return True
    if any(anchor in title_path for anchor in anchors):
        return True
    if (
        sum(1 for anchor in anchors if anchor in text) >= 2
        and bool(_extract_spl_examples(text, max_chars=120))
    ):
        return True
    is_search_reference = "search-reference" in title_path or "search-manual" in title_path
    return is_search_reference and any(
        command in tokens and command in title_path for command in SPL_COMMAND_TOKENS
    )


@lru_cache(maxsize=2)
def _load_index(path_str: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    path = Path(path_str)
    if not path.exists():
        return {}, []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}, []
    if not isinstance(payload, dict):
        return {}, []
    topics = payload.get("topics", [])
    if not isinstance(topics, list):
        topics = []
    cleaned = [row for row in topics if inference_record_eligible(row) and str(row.get("text", "")).strip()]
    return payload, cleaned


def offline_docs_index_available(*, index_path: Path | None = None) -> bool:
    path = index_path or _index_path()
    payload, topics = _load_index(str(path.resolve()))
    return bool(topics) and int(payload.get("topic_count", 0) or 0) > 0


def build_offline_docs_context(
    question: str,
    *,
    intent: str = "",
    max_topics: int = 3,
    max_chars: int = 1200,
    index_path: Path | None = None,
) -> str:
    path = index_path or _index_path()
    payload, topics = _load_index(str(path.resolve()))
    if not topics:
        return ""

    tokens = _lexical_tokens(question)
    if not tokens:
        return ""
    requested_codes = _event_codes(question)
    ranked: list[tuple[int, dict[str, Any]]] = []
    intent_aligned: list[tuple[int, dict[str, Any]]] = []
    for row in topics:
        if not inference_record_eligible(row):
            continue
        text, _origin = _approved_document_text(row)
        topic_codes = _event_codes(str(row.get("title", "")))
        if requested_codes and topic_codes and not requested_codes.intersection(topic_codes):
            continue
        # Safety is checked on complete delivered prose/code/table units below.
        # An unrelated unsafe example elsewhere must not hide useful read-only
        # guidance in an approved mixed command reference.
        score = _score_topic({**row, "text": text}, tokens, intent=intent)
        if score <= 0:
            continue
        ranked.append((score, row))
        if _topic_matches_intent(row, intent=intent, tokens=tokens):
            intent_aligned.append((score, row))

    if not ranked:
        return ""
    if str(intent or "").strip().lower() in INTENT_TOPIC_ANCHORS:
        if not intent_aligned:
            return ""
        ranked = intent_aligned

    lines: list[str] = ["[SPL_OFFLINE_DOCS]"]
    lines.append("Approved local SPL documentation; advisory syntax guidance.")

    budget = max(0, int(max_chars))
    used = len("\n".join(lines))
    per_topic = max(180, int((budget - used) / max(1, max_topics)))

    # Rank what can actually be delivered, not unrelated words elsewhere in a
    # long source document. Otherwise a rejected broad example still crowds
    # out a short, useful command reference via the document's original score.
    def delivered_relevance(item):
        text, _origin = _approved_document_text(item[1])
        example = _extract_spl_examples(text, max_chars=min(420, per_topic), tokens=tokens,
                                       event_codes=requested_codes, question=question)
        guidance = _guidance_excerpt(text, tokens=tokens, max_chars=per_topic,
                                     event_codes=requested_codes)
        return max(_unit_relevance(example, tokens), _unit_relevance(guidance, tokens))

    ranked.sort(key=lambda item: (-delivered_relevance(item), -item[0],
                                  str(item[1].get("path", "")), str(item[1].get("title", ""))))

    seen_titles: set[str] = set()
    delivered_topics = 0
    for _score, row in ranked:
        title = str(row.get("title", "")).strip()
        normalized_title = re.sub(r"\s+", " ", title.lower())
        if normalized_title in seen_titles:
            continue
        seen_titles.add(normalized_title)
        doc_path = str(row.get("path", "")).strip()
        text, content_source = _approved_document_text(row)
        example = _extract_spl_examples(text, max_chars=min(420, per_topic), tokens=tokens, event_codes=requested_codes, question=question)
        from spl_context_units import bounded_context_units
        snippet = _guidance_excerpt(text, tokens=tokens, max_chars=per_topic, event_codes=requested_codes)
        block_lines = [f"title={title}", f"path={doc_path}", f"content_source={content_source}"]
        if example:
            block_lines.append("example_spl:\n```spl\n" + example + "\n```")
        if snippet:
            block_lines.append(f"document_excerpt={snippet}")
        block = "\n".join(block_lines)
        if not snippet and not example:
            continue
        if used + len(block) + 2 > budget:
            remaining = budget - used - 2
            identity = [f"title={title}", f"path={doc_path}", f"content_source={content_source}"]
            content_allowance = remaining - len("\n".join(identity)) - len("\ndocument_excerpt=")
            snippet = _guidance_excerpt(text, tokens=tokens, max_chars=max(0, content_allowance), event_codes=requested_codes)
            if not snippet:
                continue
            block = "\n".join(identity + [f"document_excerpt={snippet}"])
        lines.append(block)
        delivered_topics += 1
        used += len(block) + 2
        if delivered_topics >= max(1, max_topics):
            break

    from spl_context_units import bounded_context_units
    if not delivered_topics:
        return ""
    return bounded_context_units("\n".join(lines), budget)


def clear_offline_docs_cache() -> None:
    _load_index.cache_clear()
