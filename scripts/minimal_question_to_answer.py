#!/usr/bin/env python3
"""Minimal question -> Splunk MCP -> Ollama answer pipeline (lab).

Scope (intentionally small):
- Accept one question string
- Map to one safe, bounded Splunk query template
- Execute via MCP tools/call (splunk_run_query)
- Summarize structured results with Ollama HTTP API

This is an educational baseline, not production routing logic.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from datetime import date, datetime, time as datetime_time, timezone
from typing import Any
from zoneinfo import ZoneInfo

from scripts.investigation_context import InvestigationCancelled, check_investigation_cancelled
from scripts.mcp_result_status import mcp_backend_failure, bounded_backend_metadata
from scripts.mcp_dispatch_ledger import begin_dispatch, received_dispatch, finish_dispatch
from scripts.investigation_search_budget import InvestigationSearchBudgetExceeded

import httpx
from scripts.bounded_http import bounded_http_client
from apache_intent import build_apache_query, classify_apache_intent
from botsv3_catalog import extract_explicit_botsv3_sourcetype
from question_intelligence import (
    infer_authentication_outcomes,
    infer_question_dimensions,
    infer_time_window,
    load_time_semantics_profile,
    question_has_index_token,
    question_requests_privilege_first_seen,
    score_template_for_question,
)
from query_templates import DEFAULT_TEMPLATE, TEMPLATES, QueryTemplate, apply_cardinality_transform, question_requests_cardinality
from runtime_config import (
    bound_investigation_timeout,
    get_mcp_request_timeout_sec,
    get_ollama_host,
    get_ollama_keep_alive,
    get_runtime_secret,
    get_splunk_mcp_url,
)

OLLAMA_HOST = get_ollama_host()
DEFAULT_OLLAMA_MODEL_PRIMARY = "gemma4:31b-it-q4_K_M"
DEFAULT_OLLAMA_MODEL_REASONING = "hf.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF:latest"
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL_PRIMARY", DEFAULT_OLLAMA_MODEL_PRIMARY)
OLLAMA_REASONING_MODEL = os.getenv("OLLAMA_MODEL_REASONING", DEFAULT_OLLAMA_MODEL_REASONING)

# LAB-ONLY / TEMPORARY / NOT PRODUCTION SAFE
LAB_BEARER_TOKEN_FALLBACK = "REPLACE_WITH_SPLUNK_MCP_BEARER_TOKEN"
MCP_TIMEOUT_EVENTS: list[dict[str, Any]] = []


class MCPRequestTimeout(TimeoutError):
    """The total MCP request budget expired across initialization/tool retries."""

    def __init__(self, *, tool_name: str, timeout_seconds: float, attempts: int, execution_may_have_started: bool = False) -> None:
        self.tool_name = tool_name
        self.timeout_seconds = timeout_seconds
        self.attempts = attempts
        self.terminal_metadata = {"tool_name": tool_name, "timeout_seconds": timeout_seconds,
                                  "attempts": attempts, "execution_may_have_started": execution_may_have_started}
        super().__init__(
            f"MCP request timed out for {tool_name} after "
            f"{timeout_seconds:.1f}s across {attempts} attempt(s)"
        )


class MCPTransportFailure(RuntimeError):
    """A dispatched tool lost its response; its execution outcome is unknown."""

    def __init__(self, *, tool_name: str, attempts: int, error_type: str) -> None:
        self.tool_name = tool_name
        self.terminal_metadata = {"tool_name": tool_name, "attempts": attempts,
                                  "execution_may_have_started": True,
                                  "transport_error_type": error_type, "outcome": "unknown"}
        super().__init__(f"MCP response lost after dispatch for {tool_name}; execution outcome unknown")


class MCPToolExecutionError(RuntimeError):
    """The backend reported terminal failure despite successful MCP transport."""

    def __init__(self, *, tool_name: str, failure: dict[str, Any], attempts: int) -> None:
        # Error content is retained internally and bounded; generic logs and the
        # user-facing exception string contain no backend payload or event data.
        self.terminal_metadata = bounded_backend_metadata(
            {**failure, "tool_name": tool_name, "attempts": attempts,
             "execution_may_have_started": True}
        )
        self.tool_name = tool_name
        self.status_code = failure.get("status_code")
        super().__init__(f"MCP tool reported execution failure for {tool_name} (status_code={self.status_code})")


def reset_mcp_timeout_events() -> None:
    MCP_TIMEOUT_EVENTS.clear()


def get_mcp_timeout_events() -> list[dict[str, Any]]:
    return [dict(item) for item in MCP_TIMEOUT_EVENTS]


def _apache_host_authentication_outcome(question: str) -> str:
    """Resolve host authentication on an Apache asset before HTTP-log routing."""
    text = str(question or "")
    if not re.search(
        r"\b(?:on|against|to)\s+(?:(?:my|our|the|an?)\s+)?"
        r"(?:apache|httpd)(?:\s+web)?\s+"
        r"(?:servers?|hosts?|machines?|boxes?)\b",
        text,
        flags=re.IGNORECASE,
    ):
        return ""
    if not re.search(
        r"\b(?:logins?|logons?|authentications?|sign[ -]?ins?|ssh)\b",
        text,
        flags=re.IGNORECASE,
    ):
        return ""
    outcomes = infer_authentication_outcomes(text)
    return outcomes[0] if len(outcomes) == 1 else ""


def map_question_to_template(question: str, *, profile_path: str | Path | None = None) -> QueryTemplate:
    """Map a question to one safe query template.

    Template list is intentionally small and explicit for baseline lab behavior.
    """
    normalized = question.lower()
    dims = infer_question_dimensions(question)
    platforms = set(dims.get("platforms", []))
    activities = set(dims.get("activities", []))
    first_seen_priv_esc = question_requests_privilege_first_seen(question)
    failed_priv_esc = any(
        tok in normalized
        for tok in (
            "failed sudo",
            "sudo failure",
            "failed privilege escalation",
            "failed su",
            "privilege escalation attempts",
        )
    )
    priv_esc_activity = any(
        tok in normalized
        for tok in (
            "sudo behavior",
            "sudo activity",
            "su behavior",
            "su activity",
            "root session",
            "sudo sessions",
            "preserve context sudo",
            "privilege escalation activity",
            "sudo and privilege escalation",
        )
    )
    explicit_botsv3_sourcetype = extract_explicit_botsv3_sourcetype(question)
    explicit_botsv3_overview = explicit_botsv3_sourcetype and (
        "overview of sourcetype" in normalized or "show an overview of sourcetype" in normalized
    )
    explicit_domain_intent = ""
    event_code_match = re.search(
        r"\bevent(?:\s+)?(?:code|id)[=:\s]+(\d{1,5})\b",
        normalized,
    ) or re.search(
        r"\bevent\s+(\d{1,5})\s+(?:network|dns|process)\b",
        normalized,
    )
    event_code = event_code_match.group(1) if event_code_match else ""
    apache_host_auth_outcome = _apache_host_authentication_outcome(question)
    if explicit_botsv3_overview:
        explicit_domain_intent = ""
    elif apache_host_auth_outcome == "failure":
        explicit_domain_intent = "failed_login_activity"
    elif apache_host_auth_outcome == "success":
        explicit_domain_intent = "successful_login_activity"
    elif (
        re.search(r"\bdata\s+sources?\b", normalized)
        and re.search(r"\b(?:show(?:ed)?\s+up|send(?:ing|s|t)?\s+data|have\s+data)\b", normalized)
    ):
        explicit_domain_intent = "index_sourcetype_volume"
    elif (
        re.search(r"\b[1-5]xx\s+responses?\b", normalized)
        or re.search(r"\bhttp\s+(?:errors?|failures?)\b", normalized)
    ):
        explicit_domain_intent = "apache_access_top_ips"
    elif re.search(
        r"\b(?:office\s*365|o365|ms:o365:management|sharepoint|onedrive)\b",
        normalized,
    ):
        explicit_domain_intent = "o365_management_activity"
    elif (
        re.search(r"\bsplunk\b", normalized)
        and re.search(r"\bsaved\s+search(?:es)?\b", normalized)
    ):
        explicit_domain_intent = "splunk_internal_health"
    elif (
        re.search(r"\bsplunk\b", normalized)
        and re.search(r"\b(?:fail(?:ed|ure)?|invalid|denied|bad)\b", normalized)
        and re.search(r"\b(?:auth(?:entication)?s?|logins?|logons?|sign[ -]?ins?)\b", normalized)
    ):
        explicit_domain_intent = "internal_auth_failures"
    elif re.search(r"\bsplunkd\b", normalized):
        explicit_domain_intent = "internal_splunkd_health"
    elif (
        re.search(r"\b(?:linux|ssh)\b", normalized)
        and "windows" not in normalized
        and re.search(r"\b(?:successful|accepted)\b", normalized)
        and re.search(r"\b(?:logins?|logons?|authentication)\b", normalized)
    ):
        explicit_domain_intent = "linux_successful_logins"
    elif (
        re.search(r"\b(?:linux|ssh)\b", normalized)
        and "windows" not in normalized
        and re.search(r"\b(?:failed?|failure|invalid)\b", normalized)
        and re.search(r"\b(?:logins?|logons?|authentication)\b", normalized)
    ):
        explicit_domain_intent = "linux_auth_failures"
    elif event_code == "4625" and (
        "windows" in normalized or "logon" in normalized or "login" in normalized
    ):
        explicit_domain_intent = "windows_auth_failures"
    elif event_code == "4624" and (
        "windows" in normalized or "logon" in normalized or "login" in normalized
    ):
        explicit_domain_intent = "windows_successful_logons"
    elif event_code == "3" and (
        "sysmon" in normalized
        or "windows" in normalized
        or "network" in normalized
    ):
        explicit_domain_intent = "windows_sysmon_network_activity"
    elif event_code == "22" and (
        "sysmon" in normalized or "windows" in normalized
    ):
        explicit_domain_intent = "windows_sysmon_dns_activity"
    elif event_code == "1" and (
        "sysmon" in normalized or "windows" in normalized
    ):
        explicit_domain_intent = "windows_process_activity"
    elif (
        re.search(r"\baws\b", normalized)
        and re.search(r"\b(?:api\s+)?calls?\b", normalized)
    ):
        explicit_domain_intent = "aws_cloudtrail_activity"
    elif (
        "sysmon" in normalized
        and re.search(r"\b(?:network\s+)?connections?|network\s+activity\b", normalized)
    ):
        explicit_domain_intent = "windows_sysmon_network_activity"
    elif (
        re.search(r"\bwindows\b", normalized)
        and re.search(r"\b(?:dns|domains?)\b", normalized)
        and re.search(r"\b(?:look(?:ed|s|ing)?\s+up|lookups?|quer(?:y|ies|ied))\b", normalized)
    ):
        explicit_domain_intent = "windows_sysmon_dns_activity"
    elif re.search(
        r"\b(?:aws\s+)?vpc\b.*\bflows?\b|\bvpcflow\b",
        normalized,
    ):
        explicit_domain_intent = "aws_vpc_flow_activity"
    elif re.search(
        r"\b(?:azure\s+ad|aad)\b.*\b"
        r"(?:sign[ -]?ins?|logins?|logons?|authenticat(?:e|ed|es|ion))\b",
        normalized,
    ):
        explicit_domain_intent = "aad_signin_activity"
    elif re.search(r"\b(?:cisco\s+)?asa\b", normalized):
        explicit_domain_intent = "cisco_asa_network_flows"
    elif (
        re.search(r"\bfirewalls?\b", normalized)
        and (
            re.search(
                r"\b(?:deny|denied|denies|block|blocked|blocks|reject|rejected|rejects|"
                r"allow|allowed|allows|permit|permitted|permits)\b",
                normalized,
            )
            or re.search(r"\b(?:ssh|rdp|connections?|flows?|traffic|hitting)\b", normalized)
        )
    ):
        explicit_domain_intent = "network_flow_summary"
    elif (
        re.search(r"\b(?:source\s+addresses?|rdp)\b", normalized)
        and re.search(r"\b(?:network|connections?|flows?|traffic|rdp)\b", normalized)
    ):
        explicit_domain_intent = "network_flow_summary"
    elif (
        re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", normalized)
        and (
            re.search(r"\b(?:talk(?:ed|s|ing)?|connections?|traffic)\b", normalized)
            or (
                re.search(r"\b(?:ssh|rdp|dns)\b", normalized)
                and not re.search(r"\b(?:http|web)\s+requests?\b", normalized)
            )
        )
    ):
        explicit_domain_intent = "network_flow_summary"
    elif (
        re.search(r"\b(?:source|src|destination|dest|dst)\s+ports?\b", normalized)
        and re.search(
            r"\b(?:deny|denied|denies|block|blocked|blocks|reject|rejected|rejects|"
            r"allow|allowed|allows|permit|permitted|permits)\b",
            normalized,
        )
    ):
        explicit_domain_intent = "network_flow_summary"
    elif re.search(
        r"\b(?:connections?|flows?|traffic)\b[^.!?]*"
        r"\bfrom\s+\d{1,3}(?:\.\d{1,3}){3}\s+to\s+"
        r"\d{1,3}(?:\.\d{1,3}){3}\b",
        normalized,
    ):
        explicit_domain_intent = "network_flow_summary"
    elif "stream:http" in normalized or "stream http" in normalized:
        explicit_domain_intent = "stream_http_activity"
    elif "stream:dns" in normalized or "stream dns" in normalized:
        explicit_domain_intent = "stream_dns_activity"
    elif (
        re.search(r"\b(?:source|src|destination|dest|dst)\s+ports?\b", normalized)
        and re.search(r"\b(?:connections?|flows?|network|traffic)\b", normalized)
    ):
        explicit_domain_intent = "network_flow_summary"
    if explicit_domain_intent:
        for template in TEMPLATES:
            if template.intent == explicit_domain_intent:
                return template
    apache_intent = classify_apache_intent(question)
    if apache_intent:
        for template in TEMPLATES:
            if template.intent == apache_intent:
                return template
    if any(marker in normalized for marker in ("osquery", "process monitoring", "added processes")):
        for template in TEMPLATES:
            if template.intent == "osquery_process_activity":
                return template
    if first_seen_priv_esc:
        for template in TEMPLATES:
            if template.intent == "linux_privilege_escalation_first_seen":
                return template
    if failed_priv_esc:
        for template in TEMPLATES:
            if template.intent == "linux_privilege_escalation":
                return template
    if priv_esc_activity:
        for template in TEMPLATES:
            if template.intent == "linux_privilege_escalation_activity":
                return template
    if "auth_success" in activities and platforms == {"linux"}:
        for template in TEMPLATES:
            if template.intent == "linux_successful_logins":
                return template
    if "auth_success" in activities and platforms == {"windows"}:
        for template in TEMPLATES:
            if template.intent == "windows_successful_logons":
                return template
    if platforms == {"windows", "linux"} and "auth_success" in activities:
        for template in TEMPLATES:
            if template.intent == "successful_login_activity":
                return template
    if platforms == {"cross_domain"} and "auth_success" in activities:
        from environment_profile import profile_auth_routing_intent

        routed_intent = profile_auth_routing_intent(
            question,
            **({"profile_path": profile_path} if profile_path is not None else {}),
        )
        if routed_intent:
            for template in TEMPLATES:
                if template.intent == routed_intent:
                    return template
        for template in TEMPLATES:
            if template.intent == "successful_login_activity":
                return template
    if platforms == {"windows", "linux"} and "auth_failure" in activities:
        for template in TEMPLATES:
            if template.intent == "failed_login_activity":
                return template
    if platforms == {"cross_domain"} and "auth_failure" in activities:
        from environment_profile import profile_auth_routing_intent

        routed_intent = profile_auth_routing_intent(
            question,
            **({"profile_path": profile_path} if profile_path is not None else {}),
        )
        if routed_intent:
            for template in TEMPLATES:
                if template.intent == routed_intent:
                    return template
        for template in TEMPLATES:
            if template.intent == "failed_login_activity":
                return template
    if "windows" in platforms and "dns_activity" in activities and "sysmon" in normalized:
        for template in TEMPLATES:
            if template.intent == "windows_sysmon_dns_activity":
                return template
    if "windows" in platforms and "network_activity" in activities and "sysmon" in normalized:
        for template in TEMPLATES:
            if template.intent == "windows_sysmon_network_activity":
                return template
    if "windows" in platforms and "process_activity" in activities and any(
        tok in normalized
        for tok in ("4688", "security audit", "process audit", "process creation audit", "audit process")
    ):
        for template in TEMPLATES:
            if template.intent == "windows_process_audit_activity":
                return template
    if "windows" in platforms and "process_activity" in activities:
        for template in TEMPLATES:
            if template.intent == "windows_process_activity":
                return template
    if explicit_botsv3_overview:
        for template in TEMPLATES:
            if template.intent == "botsv3_named_sourcetype_overview":
                return template
    if (
        ("splunk internal" in normalized or "_internal" in normalized)
        and any(term in normalized for term in ("sourcetype", "sourcetypes"))
        and any(term in normalized for term in ("top", "most", "most active"))
    ):
        for template in TEMPLATES:
            if template.intent == "internal_sourcetypes":
                return template
    if (
        ("linux index" in normalized or "index=linux" in normalized or re.search(r"\blinux\b.*\bsourcetype", normalized))
        and any(term in normalized for term in ("sourcetype", "sourcetypes"))
    ):
        for template in TEMPLATES:
            if template.intent == "linux_sourcetypes":
                return template
    if "linux" in normalized and any(term in normalized for term in ("host", "hosts")) and any(
        term in normalized
        for term in (
            "have data",
            "has data",
            "with data",
            "events in",
            "had events",
            "active",
            "most activity",
            "busiest",
            "sending events",
            "sent data",
            "events to",
            "sending to",
        )
    ):
        for template in TEMPLATES:
            if template.intent == "linux_host_activity":
                return template
    if (
        "linux" in normalized
        and any(term in normalized for term in ("machine", "machines"))
        and any(term in normalized for term in ("active", "activity", "sent data", "sending data"))
    ):
        for template in TEMPLATES:
            if template.intent == "linux_host_activity":
                return template
    if ("scheduler" in normalized or "scheduler activity" in normalized) and (
        "_internal" in normalized or "splunk internal" in normalized
    ):
        for template in TEMPLATES:
            if template.intent == "splunk_internal_health":
                return template
    if "splunkd" in normalized and (
        "_internal" in normalized or "splunk internal" in normalized or "internal index" in normalized
    ):
        for template in TEMPLATES:
            if template.intent == "internal_splunkd_health":
                return template
    if any(term in normalized for term in ("host", "hosts")) and any(
        term in normalized
        for term in (
            "have data",
            "has data",
            "with data",
            "events in",
            "had events",
            "active",
            "most activity",
            "busiest",
            "sending events",
            "events to",
            "sending to",
        )
    ) and "login" not in normalized and "auth" not in normalized:
        for template in TEMPLATES:
            if template.intent == "host_activity_summary":
                return template
    if (
        "splunk internal" in normalized
        or "internal health" in normalized
        or "platform health" in normalized
    ) and any(term in normalized for term in ("health", "volume", "platform")):
        for template in TEMPLATES:
            if template.intent == "splunk_internal_health":
                return template
    _sourcetype_data_terms = (
        "have data",
        "has data",
        "with data",
        "contain data",
        "events in",
        "had events",
        "had data",
        "active",
        "most events",
        "most data",
        "generating the most",
        "top sourcetype",
        "top sourcetypes",
        "sourcetype volume",
        "sourcetypes by index",
    )
    if any(term in normalized for term in ("sourcetype", "sourcetypes")) and any(
        term in normalized for term in _sourcetype_data_terms
    ):
        if "splunk internal" in normalized or "_internal" in normalized or "internal index" in normalized:
            for template in TEMPLATES:
                if template.intent == "internal_sourcetypes":
                    return template
        for template in TEMPLATES:
            if template.intent == "index_sourcetype_volume":
                return template
    if any(term in normalized for term in ("web traffic", "top uris", "http traffic summary")):
        for template in TEMPLATES:
            if template.intent == "web_traffic_summary":
                return template
    if any(term in normalized for term in ("forwarder", "deployment client", "uf status")) and any(
        term in normalized for term in ("connectivity", "heartbeat", "forwarder", "deployment")
    ):
        for template in TEMPLATES:
            if template.intent == "forwarder_connectivity":
                return template
    if any(term in normalized for term in ("host activity", "active hosts", "top hosts", "hosts with events")) or (
        "hosts" in normalized and "activity" in normalized and "index" not in normalized and "login" not in normalized
    ):
        for template in TEMPLATES:
            if template.intent == "host_activity_summary":
                return template
    if re.search(r"\bhow\s+many\s+hosts?\b", normalized):
        for template in TEMPLATES:
            if template.intent == "metadata_inventory":
                return template
    if (
        re.search(r"\bsources?\s+(?:feeding|in|from)\b", normalized)
        and re.search(r"\b(?:linux|windows|main|network|web|botsv3)\s+index\b", normalized)
    ):
        for template in TEMPLATES:
            if template.intent == "metadata_inventory":
                return template
    if any(term in normalized for term in ("stale index", "no recent data", "indexes without data", "quiet indexes")):
        for template in TEMPLATES:
            if template.intent == "index_staleness":
                return template
    if any(term in normalized for term in ("license usage", "license quota", "splunk license")):
        for template in TEMPLATES:
            if template.intent == "splunk_license_usage":
                return template
    if any(term in normalized for term in ("network flow", "top connections", "flow summary")):
        for template in TEMPLATES:
            if template.intent == "network_flow_summary":
                return template
    if any(term in normalized for term in ("error spike", "application errors", "error log volume")):
        for template in TEMPLATES:
            if template.intent == "app_error_spike":
                return template
    best_template: QueryTemplate | None = None
    best_score: tuple[int, int, int] = (-999, 0, 0)
    for template in TEMPLATES:
        matched = [kw for kw in template.keywords if kw in normalized]
        family_score, _reasons = score_template_for_question(template, question)
        if family_score <= -20 and not matched:
            continue
        # Prefer question-family score first, then more keyword hits, then longer phrase.
        score = (
            family_score,
            len(matched),
            max((len(kw) for kw in matched), default=0),
        )
        if score > best_score:
            best_template = template
            best_score = score
    if best_template is not None:
        if "windows" in dims.get("platforms", []) and "linux" not in dims.get("platforms", []) and best_template.intent == "successful_login_activity":
            for template in TEMPLATES:
                if template.intent == "windows_successful_logons":
                    return template
        if "linux" in dims.get("platforms", []) and "windows" not in dims.get("platforms", []) and best_template.intent == "successful_login_activity":
            for template in TEMPLATES:
                if template.intent == "linux_successful_logins":
                    return template
        if "windows" in dims.get("platforms", []) and "linux" not in dims.get("platforms", []) and best_template.intent == "failed_login_activity":
            for template in TEMPLATES:
                if template.intent == "windows_auth_failures":
                    return template
        if "linux" in dims.get("platforms", []) and "windows" not in dims.get("platforms", []) and best_template.intent == "failed_login_activity":
            for template in TEMPLATES:
                if template.intent == "linux_auth_failures":
                    return template
    if best_template is not None:
        return best_template
    return DEFAULT_TEMPLATE


def _dynamic_query_for_question(template: QueryTemplate, question: str) -> str:
    dims = infer_question_dimensions(question)
    platforms = set(dims.get("platforms", []))
    activities = set(dims.get("activities", []))
    q = (question or "").lower()
    explicit_botsv3_sourcetype = extract_explicit_botsv3_sourcetype(question)
    apache_host_auth_outcome = _apache_host_authentication_outcome(question)

    if apache_host_auth_outcome:
        event_id = "4625" if apache_host_auth_outcome == "failure" else "4624"
        linux_markers = (
            '("Failed password" OR "authentication failure" OR "Invalid user" '
            'OR "Connection closed by invalid user" OR "FAILED SU")'
            if apache_host_auth_outcome == "failure"
            else '("Accepted password" OR "Accepted publickey" '
            'OR "Accepted keyboard-interactive/pam" OR "session opened for user")'
        )
        windows_marker = (
            '"An account failed to log on"'
            if apache_host_auth_outcome == "failure"
            else '"An account was successfully logged on"'
        )
        user_rex = (
            '| rex field=_raw "(?i)Failed password for (?:invalid user )?(?<auth_user>[^ ]+)" '
            '| rex field=_raw "(?i)user=(?<pam_user>[^\\s;]+)" '
            if apache_host_auth_outcome == "failure"
            else '| rex field=_raw "(?i)Accepted (?:password|publickey|keyboard-interactive/pam) for (?<auth_user>[^ ]+)" '
        )
        return (
            'search index=linux (source="/var/log/auth.log" OR source="/var/log/secure") '
            f"{linux_markers} "
            '| eval platform="linux", is_auth_event=1 '
            "| append [ search (index=windows OR index=windows_sysmon) "
            f"sourcetype=XmlWinEventLog (EventCode={event_id} OR EventID={event_id} OR {windows_marker}) "
            '| eval platform="windows", is_auth_event=1 ] '
            "| append [ | tstats count where index=* NOT index=_* "
            "(sourcetype=access_combined OR sourcetype=apache:access) by host "
            "| eval is_apache_event=1 | fields host is_apache_event ] "
            "| eventstats max(is_apache_event) as apache_host by host "
            "| where is_auth_event=1 AND apache_host=1 "
            f"{user_rex}"
            '| rex field=_raw "(?i)from (?<auth_src_ip>\\d{1,3}(?:\\.\\d{1,3}){3}) port (?<auth_port>\\d+)" '
            "| eval user_name=coalesce(TargetUserName,SubjectUserName,Account_Name,user,username,account,auth_user,pam_user) "
            '| eval src_ip=coalesce(Source_Network_Address,IpAddress,src,src_ip,clientip,rhost,auth_src_ip,ip,"local") '
            "| eval port=coalesce(DestinationPort,dest_port,port,auth_port) "
            "| stats count by platform host user_name src_ip port | sort - count"
        )
    if template.intent.startswith("apache_"):
        return build_apache_query(template.intent, question)
    if "auth_success" in activities and platforms == {"windows", "linux"}:
        return (
            "search ("
            "(index=linux (source=\"/var/log/auth.log\" OR source=\"/var/log/secure\") "
            "(\"Accepted password\" OR \"Accepted publickey\" OR \"Accepted keyboard-interactive/pam\" OR \"session opened for user\")) "
            "OR "
            "((index=windows OR index=windows_sysmon) sourcetype=XmlWinEventLog "
            "(EventCode=4624 OR EventID=4624 OR \"An account was successfully logged on\"))"
            ") "
            "| rex field=_raw \"(?i)Accepted (?:password|publickey|keyboard-interactive/pam) for (?<success_user>[^ ]+)\" "
            "| rex field=_raw \"(?i)from (?<success_src_ip>\\d{1,3}(?:\\.\\d{1,3}){3}) port (?<success_port>\\d+)\" "
            "| rex field=_raw \"(?i)session opened for user (?<session_user>[A-Za-z0-9_.-]+)\" "
            "| eval src_ip=coalesce(Source_Network_Address,IpAddress,src,src_ip,clientip,success_src_ip,ip) "
            "| eval src_ip=coalesce(src_ip,rhost,\"local\") "
            "| eval user_name=coalesce(TargetUserName,SubjectUserName,Account_Name,user,username,account,success_user,session_user) "
            "| eval port=coalesce(port,success_port,DestinationPort,dest_port) "
            "| stats count by index host source sourcetype user_name src_ip port | sort - count"
        )
    if "auth_failure" in activities and platforms == {"windows", "linux"}:
        return (
            "search ("
            "(index=linux (source=\"/var/log/auth.log\" OR source=\"/var/log/secure\") "
            "(\"Failed password\" OR \"authentication failure\" OR \"Invalid user\" OR \"Connection closed by invalid user\" OR \"FAILED SU\")) "
            "OR "
            "((index=windows OR index=windows_sysmon) sourcetype=XmlWinEventLog "
            "(EventCode=4625 OR EventID=4625 OR \"An account failed to log on\"))"
            ") "
            "| eval platform=case(match(index,\"(?i)linux\"),\"linux\",true(),\"windows\") "
            "| rex field=_raw \"(?i)Failed password for (?:invalid user )?(?<failed_user>[^ ]+)\" "
            "| rex field=_raw \"(?i)user=(?<pam_user>[^\\s;]+)\" "
            "| rex field=_raw \"(?i)from (?<failed_src_ip>\\d{1,3}(?:\\.\\d{1,3}){3}) port (?<failed_port>\\d+)\" "
            "| rex field=_raw \"(?i)rhost=(?<failed_rhost>[^\\s;]+)\" "
            "| eval src_ip=coalesce(Source_Network_Address,IpAddress,src,src_ip,clientip,rhost,ip) "
            "| eval src_ip=coalesce(src_ip,failed_src_ip,failed_rhost,\"local\") "
            "| eval user_name=coalesce(TargetUserName,SubjectUserName,Account_Name,user,username,account,failed_user,pam_user) "
            "| eval port=coalesce(port,failed_port) "
            "| stats count by platform index host source sourcetype user_name src_ip port | sort - count"
        )
    if template.intent == "linux_privilege_escalation":
        query = template.query
        if re.search(r"\bfailed sudo\b", q):
            query = query.replace(
                "((\"pam_unix(sudo:auth): authentication failure\" OR \"pam_unix(su:auth): authentication failure\" OR \"conversation failed\") OR ((\"sudo:\" OR \"su:\") (\"authentication failure\" OR \"incorrect password\" OR \"incorrect password attempts\" OR \"failed\")))",
                "((\"pam_unix(sudo:auth): authentication failure\" OR \"conversation failed\") OR (\"sudo:\" (\"authentication failure\" OR \"incorrect password\" OR \"incorrect password attempts\" OR \"failed\")))",
            )
        elif re.search(r"\bfailed su\b", q):
            query = query.replace(
                "((\"pam_unix(sudo:auth): authentication failure\" OR \"pam_unix(su:auth): authentication failure\" OR \"conversation failed\") OR ((\"sudo:\" OR \"su:\") (\"authentication failure\" OR \"incorrect password\" OR \"incorrect password attempts\" OR \"failed\")))",
                "(\"pam_unix(su:auth): authentication failure\" OR (\"su:\" (\"authentication failure\" OR \"incorrect password\" OR \"incorrect password attempts\" OR \"failed\")))",
            )
        return query
    if template.intent == "botsv3_named_sourcetype_overview" and explicit_botsv3_sourcetype:
        return template.query.replace("PLACEHOLDER_SOURCETYPE", explicit_botsv3_sourcetype)
    if template.intent == "index_sourcetype_volume":
        index_scope = (
            "index=_internal"
            if "_internal" in q or "splunk internal" in q or "internal index" in q
            else "index=* NOT index=_*"
        )
        if (
            any(term in q for term in ("sourcetype", "sourcetypes"))
            and not question_has_index_token(q)
            and "by index" not in q
        ):
            return f"search {index_scope} | stats count by sourcetype | sort - count"
        return template.query.replace("index=* NOT index=_*", index_scope)
    if template.intent == "metadata_inventory":
        index_scope = "index=_internal" if "_internal" in q else "index=* NOT index=_*"
        if "sourcetype" in q or "sourcetypes" in q:
            if any(
                term in q
                for term in (
                    "have data",
                    "has data",
                    "with data",
                    "events in",
                    "last hour",
                    "last day",
                    "last 24",
                    "last week",
                    "today",
                    "yesterday",
                )
            ):
                return f"search {index_scope} | stats count by sourcetype | sort - count"
            return f"search {index_scope} | metadata type=sourcetypes | sort + sourcetype"
        if re.search(r"\bsources?\b", q):
            if any(
                term in q
                for term in (
                    "last ",
                    "past ",
                    "this week",
                    "this month",
                    "today",
                    "yesterday",
                )
            ):
                return f"search {index_scope} | stats count by source | sort - count"
            return f"search {index_scope} | metadata type=sources | sort + source"
    if template.intent == "host_activity_summary" and (
        "_internal" in q or "splunk internal" in q or "internal index" in q
    ):
        return "search index=_internal | stats count by host sourcetype | sort - count"
    if template.intent == "internal_splunkd_health":
        return (
            "search index=_internal sourcetype=splunkd "
            "| stats count by host component log_level | sort - count"
        )
    if template.intent == "splunk_internal_health":
        if "scheduler" in q or "saved search" in q:
            return (
                "search index=_internal sourcetype=scheduler "
                "| eval scheduler_job=coalesce(savedsearch_name,search_name) "
                "| stats count by scheduler_job host status | sort - count"
            )
        if any(term in q for term in ("host", "hosts")) and "sourcetype" not in q and "sourcetypes" not in q:
            return "search index=_internal | stats count by host sourcetype | sort - count"
    if template.intent == "top_indexes" and any(
        term in q
        for term in (
            "have data",
            "has data",
            "with data",
            "contain data",
            "events in",
            "last hour",
            "last day",
            "last week",
            "last 24",
            "last 7",
            "today",
            "yesterday",
        )
    ):
        return "| tstats count where index=* NOT index=_* by index | sort - count"
    return template.query


def _ensure_search_prefix(query: str) -> str:
    cleaned = str(query or "").strip()
    if not cleaned:
        return cleaned
    if cleaned.lower().startswith("search "):
        return cleaned
    if cleaned.lower().startswith("| tstats "):
        return cleaned
    if cleaned.startswith("|"):
        return f"search index=* NOT index=_* {cleaned}"
    return f"search {cleaned}"


def _apply_dataset_scope(query: str, question: str) -> str:
    q = (question or "").lower()
    if "botsv3" not in q:
        return query

    scoped = query
    replacements = (
        ("index=linux", "index=botsv3"),
        ("index=main", "index=botsv3"),
        ("index=* NOT index=_*", "index=botsv3"),
        ("(index=windows OR index=windows_sysmon)", "index=botsv3"),
    )
    for old, new in replacements:
        scoped = scoped.replace(old, new)
    return scoped


def _apply_contract_dataset_locks(
    query: str,
    contract: dict[str, Any],
) -> str:
    locks = (
        contract.get("dataset_locks", {})
        if isinstance(contract.get("dataset_locks"), dict)
        else {}
    )
    indexes = [
        str(item).strip()
        for item in locks.get("indexes", [])
        if str(item).strip()
    ]
    sourcetypes = [
        str(item).strip()
        for item in locks.get("sourcetypes", [])
        if str(item).strip()
    ]
    if len(indexes) > 1 or len(sourcetypes) > 1 or not (indexes or sourcetypes):
        return query
    scoped = query
    value = r"(?:\"[^\"]+\"|'[^']+'|[^\s()|]+)"
    for field, wanted in (("index", indexes), ("sourcetype", sourcetypes)):
        if not wanted:
            continue
        dataset_value = wanted[0]
        rendered_value = (
            dataset_value
            if re.fullmatch(r"[A-Za-z0-9_:*.-]+", dataset_value)
            else _spl_literal(dataset_value)
        )
        replacement = f"{field}={rendered_value}"
        if field == "index":
            scoped = re.sub(
                rf"\bindex\s*=\s*\*\s+NOT\s+index\s*=\s*{value}",
                replacement,
                scoped,
                flags=re.IGNORECASE,
            )
        pure_group = (
            rf"\(\s*{field}\s*=\s*{value}"
            rf"(?:\s+OR\s+{field}\s*=\s*{value})+\s*\)"
        )
        scoped = re.sub(
            pure_group,
            replacement,
            scoped,
            flags=re.IGNORECASE,
        )
        scoped, replacement_count = re.subn(
            rf"\b{field}\s*=\s*{value}",
            replacement,
            scoped,
            flags=re.IGNORECASE,
        )
        if replacement_count == 0:
            scoped = re.sub(
                r"\bsearch\b",
                f"search {replacement}",
                scoped,
                count=1,
                flags=re.IGNORECASE,
            )
    return re.sub(r"\s{2,}", " ", scoped).strip()


def _extract_explicit_hosts(question: str) -> list[str]:
    """Return obvious host tokens explicitly named in the analyst question."""
    q = (question or "").strip()
    if not q:
        return []
    patterns = (
        r"\bpidx\d+\b",
        r"\brpi\d+\b",
        r"\bsplunk[-_][a-z0-9_-]+\b",
        r"\bip-\d+(?:-\d+){3}\b",
        r"\bhost(?:name)?\s*(?:=|:)\s*([A-Za-z0-9_.-]+)\b",
        r"\bon host\s+([A-Za-z0-9_.-]+)\b",
        r"\bfor host\s+([A-Za-z0-9_.-]+)\b",
        r'"([A-Za-z0-9_.-]{2,})"',
        r"'([A-Za-z0-9_.-]{2,})'",
    )
    found: list[str] = []
    seen: set[str] = set()
    skip = {
        "a",
        "all",
        "an",
        "any",
        "being",
        "day",
        "days",
        "for",
        "had",
        "has",
        "have",
        "host",
        "hour",
        "hours",
        "index",
        "indexes",
        "is",
        "last",
        "most",
        "on",
        "scheduler",
        "splunkd",
        "deploymentclient",
        "license_usage",
        "audittrail",
        "metrics",
        "metric",
        "internal",
        "that",
        "the",
        "user",
        "was",
        "week",
        "were",
        "which",
        "with",
    }
    for pattern in patterns:
        for matched in re.finditer(pattern, q, flags=re.IGNORECASE):
            if pattern.startswith(('"', "'")) and not re.search(
                r"\b(?:host|hostname|server|machine)\b[^\n.,;]{0,40}$",
                q[:matched.start()], re.IGNORECASE,
            ):
                continue
            host = str(matched.group(1) if matched.lastindex else matched.group(0)).strip()
            host_l = host.lower()
            if not host or host_l in skip:
                continue
            if host_l not in seen:
                seen.add(host_l)
                found.append(host)
    return found


def _extract_explicit_ips(question: str) -> list[str]:
    q = (question or "").strip()
    if not q:
        return []
    patterns = (
        r"\b(?:source|src|client|origin)(?:\s+ip)?[=:\s]+(\d{1,3}(?:\.\d{1,3}){3})\b",
        r"\b(?:destination|dest|dst)(?:\s+ip)?[=:\s]+(\d{1,3}(?:\.\d{1,3}){3})\b",
        r"\b(\d{1,3}(?:\.\d{1,3}){3})\b",
    )
    found: list[str] = []
    seen: set[str] = set()
    for pattern in patterns:
        for match in re.findall(pattern, q, flags=re.IGNORECASE):
            ip = match.strip()
            if ip and ip not in seen:
                seen.add(ip)
                found.append(ip)
    return found


def _extract_event_codes(question: str) -> list[str]:
    q = (question or "").strip()
    if not q:
        return []
    codes: list[str] = []
    seen: set[str] = set()
    for pattern in (
        r"\bevent(?:\s+)?(?:code|id)[=:\s]+(\d{3,5})\b",
        r"\b(?:eventcode|event_id)[=:\s]+(\d{3,5})\b",
    ):
        for match in re.findall(pattern, q, flags=re.IGNORECASE):
            code = match.strip()
            if code and code not in seen:
                seen.add(code)
                codes.append(code)
    return codes


def _apply_ip_scope(query: str, question: str) -> str:
    ips = _extract_explicit_ips(question)
    if not ips:
        return query
    ip_clause = "src_ip IN (" + ",".join(ips) + ") "
    if "|" in query:
        head, tail = query.split("|", 1)
        return head.replace("search ", f"search {ip_clause}", 1).rstrip() + " |" + tail
    return query.replace("search ", f"search {ip_clause}", 1)


def _apply_event_code_scope(query: str, question: str) -> str:
    codes = _extract_event_codes(question)
    if not codes:
        return query
    code = codes[0]
    clause = f"(EventCode={code} OR event_id={code}) "
    if "|" in query:
        head, tail = query.split("|", 1)
        return head.replace("search ", f"search {clause}", 1).rstrip() + " |" + tail
    return query.replace("search ", f"search {clause}", 1)


def _apply_host_scope(query: str, question: str) -> str:
    hosts = _extract_explicit_hosts(question)
    if not hosts:
        return query
    host_clause = "host IN (" + ",".join(hosts) + ") "
    if "|" in query:
        head, tail = query.split("|", 1)
        return head.replace("search ", f"search {host_clause}", 1).rstrip() + " |" + tail
    return query.replace("search ", f"search {host_clause}", 1)


def _extract_explicit_user(question: str) -> str:
    q = (question or "").strip()
    if not q:
        return ""
    patterns = (
        r"\buser\s+([A-Za-z0-9_.-]+)\b",
        r"\busername\s+([A-Za-z0-9_.-]+)\b",
        r"\baccount\s+([A-Za-z0-9_.-]+)\b",
    )
    for pattern in patterns:
        match = re.search(pattern, q, flags=re.IGNORECASE)
        if match:
            candidate = match.group(1).strip()
            if candidate and candidate.lower() not in {"any", "all", "unknown"}:
                return candidate
    return ""


def _apply_user_scope(query: str, question: str) -> str:
    user_name = _extract_explicit_user(question)
    if not user_name:
        return query
    if '| search user_name="' in query.lower() or '| search user="' in query.lower():
        return query
    if "user_name" in query:
        return query.replace("| stats", f'| search user_name="{user_name}" | stats', 1)
    if " count by host user " in query or " by host user " in query:
        return query.replace("| stats", f'| search user="{user_name}" | stats', 1)
    if " count by host process_name actor " in query or " actor " in query:
        return query.replace("| stats", f'| search actor="{user_name}" | stats', 1)
    return query


def _semantic_field_for_intent(
    intent: str,
    semantic_role: str,
    query: str,
) -> str:
    intent_l = str(intent).casefold()
    role = str(semantic_role).casefold()
    if intent_l.startswith("apache_"):
        return {
            "http_method": "method",
            "http_status": "status",
            "src_ip": "clientip",
            "resource": "uri_path",
            "uri": "uri_path",
        }.get(role, "")
    if intent_l == "stream_http_activity":
        return {
            "http_method": "http_method",
            "http_status": "status",
            "src_ip": "src_ip",
        }.get(role, "")
    if intent_l == "aad_signin_activity":
        return {
            "authentication_outcome": "status_error_code",
            "user": "userPrincipalName",
            "src_ip": "ipAddress",
            "host": "host",
        }.get(role, "")
    if intent_l in {
        "failed_login_activity",
        "successful_login_activity",
        "windows_auth_failures",
        "windows_successful_logons",
    }:
        return {
            "user": "user_name",
            "src_ip": "src_ip",
            "dest_port": "port",
            "host": "host",
        }.get(role, "")
    if intent_l in {"linux_auth_failures", "linux_successful_logins"}:
        return {
            "user": "user",
            "src_ip": "src_ip",
            "dest_port": "port",
        }.get(role, "")
    if intent_l == "aws_vpc_flow_activity":
        return {
            "src_ip": "src_ip",
            "dest_ip": "dest_ip",
            "dest_port": "dest_port",
            "action": "action",
        }.get(role, "")
    if intent_l == "windows_sysmon_network_activity":
        return {
            "src_ip": "SourceIp",
            "dest_ip": "DestinationIp",
            "dest_port": "DestinationPort",
            "process_path": "Image",
        }.get(role, "")
    if intent_l == "windows_sysmon_dns_activity":
        return {
            "query_name": "QueryName",
            "process_path": "Image",
            "host": "Computer",
        }.get(role, "")
    if intent_l == "osquery_process_activity":
        return {
            "process_name": "process_name",
            "process_path": "process_path",
            "user": "user_name",
            "host": "host",
        }.get(role, "")
    if intent_l == "aws_cloudtrail_activity":
        return {
            "cloud_api_outcome": "errorCode",
            "cloud_error_code": "errorCode",
            "src_ip": "sourceIPAddress",
            "operation": "eventName",
            "user": "principal",
        }.get(role, "")
    if intent_l == "internal_auth_failures":
        return {
            "user": "user_name",
            "src_ip": "src_ip",
        }.get(role, "")
    if intent_l in {
        "linux_privilege_escalation",
        "linux_privilege_escalation_activity",
        "linux_privilege_escalation_first_seen",
        "linux_session_activity",
    }:
        return {
            "user": "actor",
            "src_ip": "src_ip",
        }.get(role, "")
    if intent_l == "windows_privilege_assigned_activity":
        return {"user": "user_name"}.get(role, "")
    if intent_l == "o365_management_activity":
        return {
            "user": "user_name",
            "operation": "operation",
            "src_ip": "src_ip",
        }.get(role, "")
    if intent_l == "internal_splunkd_health":
        return {
            "log_severity": "log_level",
            "component": "component",
            "host": "host",
        }.get(role, "")
    if intent_l == "windows_process_activity":
        return {
            "process_name": "Image",
            "process_path": "Image",
            "user": "User",
            "host": "Computer",
        }.get(role, "")
    if intent_l == "windows_process_audit_activity":
        return {
            "process_name": "process_name",
            "process_path": "process_name",
            "user": "user_name",
            "host": "host",
        }.get(role, "")
    aliases = {
        "src_ip": ("src_ip", "src"),
        "dest_ip": ("dest_ip", "dest"),
        "src_port": ("src_port",),
        "dest_port": ("dest_port",),
        "host": ("host",),
        "user": ("user", "user_name"),
        "process_name": ("process_name",),
        "process_path": ("process_path", "path"),
        "network_action_outcome": ("action_outcome",),
    }.get(role, ())
    for candidate in aliases:
        if re.search(rf"\b{re.escape(candidate)}\b", query, flags=re.IGNORECASE):
            return candidate
    return ""


def _spl_literal(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _insert_search_predicate(query: str, expression: str) -> str:
    if not expression or expression.casefold() in query.casefold():
        return query
    output_stage = re.search(
        r"\|\s*(?:stats|timechart|table|head)\b",
        query,
        flags=re.IGNORECASE,
    )
    if output_stage is None:
        return query.rstrip() + f" | search {expression}"
    return (
        query[:output_stage.start()].rstrip()
        + f" | search {expression} "
        + query[output_stage.start():].lstrip()
    )


def _apply_contract_predicate_scope(
    query: str,
    *,
    intent: str,
    contract: dict[str, Any],
) -> str:
    scoped = query
    predicates = contract.get("predicates", [])
    if not isinstance(predicates, list):
        return scoped
    for predicate in predicates:
        if not isinstance(predicate, dict) or not bool(predicate.get("required", True)):
            continue
        role = str(predicate.get("semantic_role", "")).casefold()
        operator = str(predicate.get("operator", "")).casefold()
        value = predicate.get("value")
        field = _semantic_field_for_intent(intent, role, scoped)
        if not field:
            continue
        if role == "authentication_outcome" and intent == "aad_signin_activity":
            if operator != "eq" or str(value).casefold() not in {"failure", "success"}:
                continue
            expression = (
                "status_error_code!=0"
                if str(value).casefold() == "failure"
                else "status_error_code=0"
            )
        elif role == "cloud_api_outcome" and intent == "aws_cloudtrail_activity":
            if operator != "eq" or str(value).casefold() not in {
                "failure",
                "success",
            }:
                continue
            expression = (
                "errorCode=*"
                if str(value).casefold() == "failure"
                else "NOT errorCode=*"
            )
        elif role == "log_severity" and intent == "internal_splunkd_health":
            if operator != "eq" or str(value).casefold() != "error":
                continue
            expression = 'log_level="ERROR"'
        elif operator in {"eq", "neq", "gt", "gte", "lt", "lte"}:
            symbol = {
                "eq": "=",
                "neq": "!=",
                "gt": ">",
                "gte": ">=",
                "lt": "<",
                "lte": "<=",
            }[operator]
            expression = f"{field}{symbol}{_spl_literal(value)}"
        elif operator in {"in", "not_in"} and isinstance(value, list) and value:
            members = ",".join(_spl_literal(item) for item in value)
            expression = f"{field} IN ({members})"
            if operator == "not_in":
                expression = f"NOT ({expression})"
        else:
            continue
        scoped = _insert_search_predicate(scoped, expression)
    return scoped


def _apply_contract_measure_shape(
    query: str,
    *,
    intent: str,
    contract: dict[str, Any],
) -> str:
    measures = contract.get("measures", [])
    if not isinstance(measures, list):
        return query
    count_measure = next(
        (
            item
            for item in measures
            if isinstance(item, dict)
            and bool(item.get("required", True))
            and str(item.get("function", "")).casefold() == "count"
            and not isinstance(item.get("condition"), dict)
        ),
        None,
    )
    if count_measure is None:
        return query
    alias = re.sub(
        r"[^A-Za-z0-9_]",
        "_",
        str(count_measure.get("name", "events")).strip(),
    ).strip("_") or "events"
    if re.search(
        r"(?:\|\s*(?:stats|timechart)\b[^|]*\bcount\b|\|\s*tstats\s+count\b)",
        query,
        flags=re.IGNORECASE,
    ):
        # Splunk's native name for an unaliased event count is ``count``.  The
        # contract's default ``events`` name is semantic metadata rather than
        # an analyst-requested projection, so preserve established templates
        # and their downstream sort/threshold references.
        if alias.casefold() == "events":
            return query
        if re.search(
            rf"\|\s*(?:stats|timechart)\b[^|]*\bcount\s+as\s+{re.escape(alias)}\b",
            query,
            flags=re.IGNORECASE,
        ):
            return re.sub(
                r"(\|\s*sort\s+(?:0\s+)?-)\s*count\b",
                rf"\1 {alias}",
                query,
                flags=re.IGNORECASE,
            )
        stats = list(re.finditer(r"\|\s*stats\s+[^|]+", query, re.IGNORECASE))
        if not stats:
            return query
        stage = stats[-1]
        rewritten = re.sub(
            r"\bcount\b(?!\s*\(|\s+as\b)",
            f"count as {alias}",
            stage.group(0),
            count=1,
            flags=re.IGNORECASE,
        )
        return query[:stage.start()] + rewritten + query[stage.end():]
    dimensions = contract.get("dimensions", [])
    grouped_fields: list[str] = []
    if isinstance(dimensions, list):
        for dimension in dimensions:
            field = _semantic_field_for_intent(intent, str(dimension), query)
            if field and field.casefold() not in {
                item.casefold() for item in grouped_fields
            }:
                grouped_fields.append(field)
    shaped = re.sub(
        r"\|\s*(?:table|head)\b.*$",
        "",
        query,
        flags=re.IGNORECASE,
    ).rstrip()
    by_clause = f" by {' '.join(grouped_fields)}" if grouped_fields else ""
    return f"{shaped} | stats count as {alias}{by_clause}"


def _apply_contract_grouping_shape(
    query: str,
    *,
    intent: str,
    contract: dict[str, Any],
) -> str:
    """Make a deterministic template's final stats grouping match the contract."""
    if contract.get("dimensions_exact") is not True:
        return query
    dimensions = contract.get("dimensions", [])
    if not isinstance(dimensions, list):
        return query
    grouped_fields: list[str] = []
    for dimension in dimensions:
        field = _semantic_field_for_intent(intent, str(dimension), query)
        if not field:
            return query
        if field.casefold() not in {item.casefold() for item in grouped_fields}:
            grouped_fields.append(field)
    if (
        re.search(r"\|\s*append\s*\[", query, flags=re.IGNORECASE)
        and re.search(r"\beval\s+platform\s*=", query, flags=re.IGNORECASE)
    ):
        # Cross-platform unions need provenance keys so equal user/host values
        # from different populations are not silently merged.
        structural = [
            field
            for field in ("platform", "index", "host")
            if re.search(rf"\b{field}\b", query, flags=re.IGNORECASE)
        ]
        structural_names = {item.casefold() for item in structural}
        grouped_fields = structural + [
            field
            for field in grouped_fields
            if field.casefold() not in structural_names
        ]
    stages = list(re.finditer(r"\|\s*stats\s+[^|]+", query, re.IGNORECASE))
    if not stages:
        return query
    stage = stages[-1]
    body = re.sub(r"^\|\s*stats\s+", "", stage.group(0), flags=re.IGNORECASE).strip()
    aggregate = re.split(r"\s+by\s+", body, maxsplit=1, flags=re.IGNORECASE)[0].strip()
    if not aggregate:
        return query
    grouping = f" by {' '.join(grouped_fields)}" if grouped_fields else ""
    replacement = f"| stats {aggregate}{grouping}"
    tail = query[stage.end():]
    separator = " " if tail.startswith("|") else ""
    return query[:stage.start()] + replacement + separator + tail


def _apply_contract_time_bin(
    query: str,
    contract: dict[str, Any],
) -> str:
    time_contract = (
        contract.get("time", {})
        if isinstance(contract.get("time"), dict)
        else {}
    )
    span = str(time_contract.get("time_bin", "")).strip()
    if not span or re.search(
        r"\|\s*(?:bin\b[^|]*\bspan\s*=|timechart\b[^|]*\bspan\s*=)",
        query,
        flags=re.IGNORECASE,
    ):
        return query
    match = re.search(
        r"\|\s*stats\s+count"
        r"(?P<alias>\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?"
        r"(?:\s+by\s+(?P<groups>[^|]+?))?"
        r"(?=\s*\||\s*$)",
        query,
        flags=re.IGNORECASE,
    )
    if match is None:
        return query
    alias = match.group("alias") or ""
    groups = str(match.group("groups") or "").strip()
    grouped = "bucket" + (f" {groups}" if groups else "")
    replacement = (
        f"| bin _time span={span} | eval bucket=_time "
        f"| stats count{alias} by {grouped}"
    )
    return query[:match.start()] + replacement + query[match.end():]


def _apply_contract_thresholds(
    query: str,
    contract: dict[str, Any],
) -> str:
    thresholds = contract.get("thresholds", [])
    measures = contract.get("measures", [])
    if not isinstance(thresholds, list) or not isinstance(measures, list):
        return query
    threshold = next(
        (
            item
            for item in thresholds
            if isinstance(item, dict)
            and bool(item.get("post_aggregation"))
            and str(item.get("measure_function", "")).casefold() == "count"
            and str(item.get("operator", "")).casefold()
            in {"gt", "gte", "lt", "lte"}
        ),
        None,
    )
    if threshold is None:
        return query
    measure = next(
        (
            item
            for item in measures
            if isinstance(item, dict)
            and str(item.get("function", "")).casefold() == "count"
            and not isinstance(item.get("condition"), dict)
        ),
        {},
    )
    alias = re.sub(
        r"[^A-Za-z0-9_]",
        "_",
        str(measure.get("name", "events")).strip(),
    ).strip("_") or "events"
    shaped = re.sub(
        r"\|\s*stats\s+count(\s+by\s+)",
        rf"| stats count as {alias}\1",
        query,
        count=1,
        flags=re.IGNORECASE,
    )
    if shaped != query:
        shaped = re.sub(
            r"(\|\s*sort\s+[+-]\s*)count\b",
            rf"\1{alias}",
            shaped,
            flags=re.IGNORECASE,
        )
    if shaped == query and not re.search(
        rf"\|\s*stats\b[^|]*\bcount\s+as\s+{re.escape(alias)}\b",
        query,
        flags=re.IGNORECASE,
    ):
        return query
    shaped = re.sub(
        r"(\|\s*sort\s+(?:0\s+)?[+-]\s*)count\b",
        rf"\1{alias}",
        shaped,
        flags=re.IGNORECASE,
    )
    symbol = {
        "gt": ">",
        "gte": ">=",
        "lt": "<",
        "lte": "<=",
    }[str(threshold["operator"]).casefold()]
    value = threshold.get("value")
    expression = f"{alias}{symbol}{_spl_literal(value)}"
    if re.search(
        rf"\|\s*where\s+{re.escape(alias)}\s*{re.escape(symbol)}\s*{re.escape(str(value))}\b",
        shaped,
        flags=re.IGNORECASE,
    ):
        return shaped
    stats_command = re.search(
        r"\|\s*stats\b[^|]*",
        shaped,
        flags=re.IGNORECASE,
    )
    if stats_command is None:
        return shaped
    return (
        shaped[:stats_command.end()].rstrip()
        + f" | where {expression} "
        + shaped[stats_command.end():].lstrip()
    ).rstrip()


def _apply_contract_ranking(query: str, contract: dict[str, Any]) -> str:
    """Preserve analyst-owned top-N semantics across deterministic templates."""
    ranking = contract.get("ranking")
    if not isinstance(ranking, dict) or not ranking:
        return query
    try:
        limit = int(ranking.get("limit"))
    except (TypeError, ValueError):
        return query
    if limit < 1:
        return query
    rendered = re.sub(r"\|\s*head\s+\d+\b", "", query, flags=re.IGNORECASE).rstrip()
    return f"{rendered} | head {limit}"


def template_to_query_args(
    template: QueryTemplate,
    question: str = "",
    *,
    apply_environment: bool = True,
    profile_path: str | Path | None = None,
    analyst_requirement_contract: dict[str, Any] | None = None,
) -> dict[str, Any]:
    query = template.query
    if question:
        contract = (
            analyst_requirement_contract
            if isinstance(analyst_requirement_contract, dict)
            else {}
        )
        if not contract:
            from analyst_requirements import build_analyst_requirement_contract

            contract = build_analyst_requirement_contract(question).to_dict()
        query = _dynamic_query_for_question(template, question)
        if query and apply_environment:
            from environment_profile import PROFILE_PATH_DEFAULT, apply_environment_query_constraints

            env_path = profile_path if profile_path is not None else PROFILE_PATH_DEFAULT
            query = apply_environment_query_constraints(question, template.intent, query, profile_path=env_path)
        query = _apply_dataset_scope(query, question)
        query = _apply_contract_dataset_locks(query, contract)
        query = _apply_host_scope(query, question)
        query = _apply_event_code_scope(query, question)
        query = _apply_contract_predicate_scope(
            query,
            intent=template.intent,
            contract=contract,
        )
        query = _apply_contract_measure_shape(
            query,
            intent=template.intent,
            contract=contract,
        )
        query = _apply_contract_grouping_shape(
            query,
            intent=template.intent,
            contract=contract,
        )
        query = _apply_contract_time_bin(query, contract)
        query = _apply_contract_thresholds(query, contract)
        query = _apply_contract_ranking(query, contract)
        if question_requests_cardinality(question):
            query = apply_cardinality_transform(query, question=question)
        time_contract = (
            contract.get("time", {})
            if isinstance(contract.get("time"), dict)
            else {}
        )
        earliest_time = str(time_contract.get("earliest", "")).strip()
        latest_time = str(time_contract.get("latest", "")).strip()
        if not earliest_time or not latest_time:
            earliest_time, latest_time = infer_time_window(
                question,
                default_earliest=template.earliest_time,
                default_latest=template.latest_time,
            )
    else:
        earliest_time, latest_time = template.earliest_time, template.latest_time
    query = _ensure_search_prefix(query)
    return {
        "query": query,
        "earliest_time": earliest_time,
        "latest_time": latest_time,
        "row_limit": template.row_limit,
    }


def mcp_call(client: httpx.Client, headers: dict[str, str], payload: dict[str, Any]) -> tuple[int, Any]:
    resp = client.post(get_splunk_mcp_url(), headers=headers, json=payload)
    from scripts.investigation_context import EVIDENCE_RESPONSE_BUDGET
    allowance=EVIDENCE_RESPONSE_BUDGET.get()
    if allowance is not None and payload.get('method')=='tools/call' and payload.get('params',{}).get('name')=='splunk_run_query':
        allowance.accept(len(resp.content))
    try:
        return resp.status_code, resp.json()
    except Exception:
        return resp.status_code, (resp.text or "").strip()


def _mcp_headers() -> dict[str, str]:
    token = get_runtime_secret("SPLUNK_LAB_BEARER_TOKEN", LAB_BEARER_TOKEN_FALLBACK)
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/plain, */*",
    }


def _mcp_initialize_payload() -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "agtsmith-lab", "version": "0.1.0"},
        },
    }


def normalize_splunk_execution_time_args(
    arguments: dict[str, Any],
) -> dict[str, Any]:
    """Convert date-only analyst bounds to Splunk-compatible UTC instants."""
    normalized = dict(arguments)
    profile = load_time_semantics_profile()
    zone = ZoneInfo(profile.timezone_name)
    for key in ("earliest_time", "latest_time"):
        raw = str(normalized.get(key, "")).strip()
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
            continue
        local_midnight = datetime.combine(
            date.fromisoformat(raw),
            datetime_time.min,
            tzinfo=zone,
        )
        normalized[key] = local_midnight.astimezone(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    from scripts.investigation_checkpoint import pin_rolling_time
    return pin_rolling_time(normalized)


def _run_mcp_tool(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    max_attempts: int = 3,
    retry_backoff_seconds: float = 1.25,
    timeout_seconds: float | None = None,
    purpose: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    from scripts.investigation_checkpoint import durable_tool_call
    return durable_tool_call(tool_name, arguments, purpose, lambda: _dispatch_mcp_tool(
        tool_name, arguments, max_attempts=max_attempts,
        retry_backoff_seconds=retry_backoff_seconds, timeout_seconds=timeout_seconds, purpose=purpose))


def _dispatch_mcp_tool(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    max_attempts: int = 3,
    retry_backoff_seconds: float = 1.25,
    timeout_seconds: float | None = None,
    purpose: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    if tool_name == "splunk_run_query":
        from query_policy import assert_no_unresolved_regex_slots
        assert_no_unresolved_regex_slots(str(arguments.get("query", "")))
    headers = _mcp_headers()
    execution_arguments = (
        normalize_splunk_execution_time_args(arguments)
        if tool_name == "splunk_run_query"
        else arguments
    )

    init_payload = {
        **_mcp_initialize_payload(),
        "id": 1,
    }

    tool_payload = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": execution_arguments,
        },
    }
    bounded_timeout = max(
        0.1,
        min(
            300.0,
            get_mcp_request_timeout_sec()
            if timeout_seconds is None
            else float(timeout_seconds),
        ),
    )
    bounded_timeout = bound_investigation_timeout(bounded_timeout)
    request_deadline = time.monotonic() + bounded_timeout
    last_error = ""
    timed_out = False
    attempts_made = 0
    for attempt in range(1, max_attempts + 1):
        check_investigation_cancelled()
        tool_dispatched = False
        dispatch_receipt = None
        attempts_made = attempt
        try:
            attempt_started = time.monotonic()
            remaining = request_deadline - attempt_started
            if remaining <= 0:
                timed_out = True
                break
            with bounded_http_client(
                timeout=remaining, deadline=request_deadline,
                verify=_scoped_splunk_tls(), follow_redirects=False,
            ) as client:
                init_status, init_body = mcp_call(client, headers, init_payload)
                if init_status != 200 or (isinstance(init_body, dict) and "error" in init_body):
                    raise RuntimeError(f"MCP initialize failed with HTTP {init_status}")
                remaining = request_deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(
                        f"MCP request exceeded {bounded_timeout:.1f}s total timeout"
                    )
                client.timeout = httpx.Timeout(max(0.1, remaining))
                check_investigation_cancelled()
                dispatch_receipt = begin_dispatch(tool_name, execution_arguments, purpose)
                tool_dispatched = True
                tool_status, tool_body = mcp_call(client, headers, tool_payload)
                received_dispatch(dispatch_receipt, tool_status)

            check_investigation_cancelled()
            if init_status != 200:
                raise RuntimeError(f"MCP initialize failed with HTTP {init_status}: {init_body}")
            if tool_status != 200:
                raise RuntimeError(f"MCP tool call failed with HTTP {tool_status}: {tool_body}")
            if not isinstance(tool_body, dict):
                raise RuntimeError(f"MCP tool call returned non-JSON response: {tool_body}")
            if "error" in tool_body:
                raise RuntimeError(f"MCP JSON-RPC error: {tool_body['error']}")

            result = tool_body.get("result", {}) if isinstance(tool_body, dict) else {}
            if not isinstance(result, dict) or not result:
                raise RuntimeError("MCP tool result missing or malformed")
            failure = mcp_backend_failure(result)
            if failure is not None:
                raise MCPToolExecutionError(tool_name=tool_name, failure=failure, attempts=attempts_made)
            structured = result.get("structuredContent", {}) if isinstance(result, dict) else {}
            finish_dispatch(dispatch_receipt, "completed")
            return result, structured
        except InvestigationSearchBudgetExceeded:
            raise
        except (InvestigationCancelled, MCPToolExecutionError) as exc:
            finish_dispatch(dispatch_receipt, "cancelled" if isinstance(exc, InvestigationCancelled) else "backend_error", type(exc).__name__,
                            failure_metadata=getattr(exc, "terminal_metadata", None))
            raise
        except (httpx.TimeoutException, TimeoutError) as exc:
            finish_dispatch(dispatch_receipt, "outcome_unknown", type(exc).__name__)
            timed_out = True
            last_error = f"{type(exc).__name__}: MCP request budget expired"
            remaining = request_deadline - time.monotonic()
            # After dispatch, a lost response does not prove the search failed
            # to run. Never resubmit an ambiguous execution automatically.
            if tool_dispatched or attempt >= max_attempts or remaining <= 0:
                break
            time.sleep(min(retry_backoff_seconds * attempt, max(0.0, remaining)))
            continue
        except Exception as exc:
            ambiguous_transport = tool_dispatched and isinstance(exc, httpx.TransportError)
            finish_dispatch(dispatch_receipt, "outcome_unknown" if ambiguous_transport else "error", type(exc).__name__)
            if ambiguous_transport:
                raise MCPTransportFailure(tool_name=tool_name, attempts=attempts_made,
                                          error_type=type(exc).__name__) from exc
            last_error = f"{type(exc).__name__}: {exc}"
            if tool_dispatched:
                break
            if attempt < max_attempts:
                remaining = request_deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                time.sleep(min(retry_backoff_seconds * attempt, remaining))
                continue
            break

    if timed_out:
        MCP_TIMEOUT_EVENTS.append(
            {
                "tool_name": tool_name,
                "timeout_seconds": round(bounded_timeout, 3),
                "attempts": attempts_made,
                "execution_may_have_started": tool_dispatched,
            }
        )
        raise MCPRequestTimeout(
            tool_name=tool_name,
            timeout_seconds=bounded_timeout,
            attempts=attempts_made,
            execution_may_have_started=tool_dispatched,
        )
    raise RuntimeError(
        f"MCP tool call failed after {attempts_made} attempts for {tool_name}: "
        f"{last_error or 'unknown_error'}"
    )


def run_splunk_query_args(
    query_args: dict[str, Any],
    *,
    intent: str = "custom_query",
    summary_hint: str = "Summarize key findings and suggest a next investigative check.",
    timeout_seconds: float | None = None,
    max_attempts: int = 3,
) -> dict[str, Any]:
    from query_policy import assert_no_unresolved_regex_slots
    assert_no_unresolved_regex_slots(str(query_args.get("query", "")))
    result, structured = _run_mcp_tool(
        "splunk_run_query",
        query_args,
        timeout_seconds=timeout_seconds,
        max_attempts=max(1, min(3, int(max_attempts))),
        purpose=intent,
    )
    return {
        "intent": intent,
        "summary_hint": summary_hint,
        "mapped_query": query_args,
        "raw_result": result,
        "structured": structured,
    }


def try_profile_inventory_answer(
    question: str,
    template: QueryTemplate,
    *,
    max_age_minutes: int = 60,
) -> dict[str, Any] | None:
    if template.intent != "top_indexes":
        return None
    from environment_profile import profile_can_answer_inventory, profile_inventory_structured_results

    can_answer, _reason = profile_can_answer_inventory(question, max_age_minutes=max_age_minutes)
    if not can_answer:
        return None
    structured = profile_inventory_structured_results(question)
    if not structured:
        return None
    earliest = str(structured.get("earliest_time", "-7d"))
    latest = str(structured.get("latest_time", "now"))
    return {
        "intent": template.intent,
        "summary_hint": template.summary_hint,
        "mapped_query": {
            "query": "profile:index_activity",
            "earliest_time": earliest,
            "latest_time": latest,
            "row_limit": template.row_limit,
            "source": "environment_profile_index_activity",
        },
        "raw_result": {"source": "environment_profile_index_activity"},
        "structured": structured,
    }


def run_splunk_query(question: str, *, prefer_profile_inventory: bool = True) -> dict[str, Any]:
    template = map_question_to_template(question)
    if prefer_profile_inventory:
        profile_answer = try_profile_inventory_answer(question, template)
        if profile_answer is not None:
            return profile_answer
    query_args = template_to_query_args(template, question)
    from analyst_execution_gate import require_analyst_query_authorized

    require_analyst_query_authorized(question, query_args)
    return run_splunk_query_args(
        query_args,
        intent=template.intent,
        summary_hint=template.summary_hint,
    )


def run_splunk_get_indexes() -> dict[str, Any]:
    result, structured = _run_mcp_tool("splunk_get_indexes", {})
    return {
        "tool": "splunk_get_indexes",
        "mapped_query": {},
        "raw_result": result,
        "structured": structured,
    }


def run_splunk_get_info() -> dict[str, Any]:
    result, structured = _run_mcp_tool("splunk_get_info", {})
    return {
        "tool": "splunk_get_info",
        "mapped_query": {},
        "raw_result": result,
        "structured": structured,
    }


def run_splunk_get_metadata(metadata_args: dict[str, Any]) -> dict[str, Any]:
    result, structured = _run_mcp_tool("splunk_get_metadata", metadata_args)
    return {
        "tool": "splunk_get_metadata",
        "mapped_query": metadata_args,
        "raw_result": result,
        "structured": structured,
    }


def summarize_with_ollama(question: str, splunk_data: dict[str, Any]) -> str:
    rows = splunk_data.get("structured", {}).get("results", [])
    total_rows = splunk_data.get("structured", {}).get("total_rows")

    context = {
        "question": question,
        "intent": splunk_data.get("intent"),
        "summary_hint": splunk_data.get("summary_hint"),
        "query_used": splunk_data.get("mapped_query", {}),
        "total_rows": total_rows,
        "rows": rows,
    }

    prompt = (
        "You are a SOC analyst assistant in a lab. "
        "Summarize the query result in plain English in 4-6 bullet points. "
        "Include: what was queried, top findings, and one suggested next check.\n\n"
        f"DATA:\n{json.dumps(context, indent=2)}"
    )

    from scripts.model_provider_transport import call_model_text
    return call_model_text(model=OLLAMA_MODEL, prompt=prompt, call_role="final_summary", timeout=120.0)


def summarize_with_ollama_model(
    question: str,
    splunk_data: dict[str, Any],
    *,
    model: str | None = None,
    think: bool | None = None,
) -> str:
    rows = splunk_data.get("structured", {}).get("results", [])
    total_rows = splunk_data.get("structured", {}).get("total_rows")

    context = {
        "question": question,
        "intent": splunk_data.get("intent"),
        "summary_hint": splunk_data.get("summary_hint"),
        "query_used": splunk_data.get("mapped_query", {}),
        "total_rows": total_rows,
        "rows": rows,
    }
    prompt = (
        "You are a SOC analyst assistant in a lab. "
        "Summarize the query result in plain English in 4-6 bullet points. "
        "Include: what was queried, top findings, and one suggested next check.\n\n"
        f"DATA:\n{json.dumps(context, indent=2)}"
    )
    from scripts.model_provider_transport import call_model_text
    text = call_model_text(model=model or OLLAMA_MODEL, prompt=prompt,
                           call_role="final_summary", timeout=120.0, think=think)
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.IGNORECASE | re.DOTALL)
    text = text.replace("<think>", "").replace("</think>", "").strip()
    markers = (
        "Here's a concise summary",
        "Here is a concise summary",
        "Based on the query result",
        "Summary of the query results",
    )
    lower = text.lower()
    for marker in markers:
        idx = lower.find(marker.lower())
        if idx > 0:
            text = text[idx:].strip()
            break
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description="Minimal question -> Splunk -> Ollama flow")
    parser.add_argument(
        "question",
        nargs="?",
        default="What sourcetypes generated the most _internal events in the last 24 hours?",
        help="Natural-language SOC question",
    )
    args = parser.parse_args()

    question = args.question

    print("=== Question ===")
    print(question)

    splunk_data = run_splunk_query(question)
    rows = splunk_data.get("structured", {}).get("results", [])
    total_rows = splunk_data.get("structured", {}).get("total_rows")

    print("\n=== Query Mapping ===")
    print(json.dumps(splunk_data.get("mapped_query", {}), indent=2))

    print("\n=== Retrieval Summary ===")
    print(f"rows_returned={len(rows) if isinstance(rows, list) else 'n/a'}")
    print(f"total_rows={total_rows}")

    summary = summarize_with_ollama(question, splunk_data)
    print("\n=== Ollama SOC Summary ===")
    print(summary)

    return 0



def _scoped_splunk_tls():
    from scripts.investigation_context import SPLUNK_TRANSPORT
    context = SPLUNK_TRANSPORT.get()
    return context if context is not None else False  # Existing non-companion transport contract.


if __name__ == "__main__":
    sys.exit(main())
