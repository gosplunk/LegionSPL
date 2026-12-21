#!/usr/bin/env python3
"""Deterministic question-family parsing for query routing and SPL grounding."""

from __future__ import annotations

import calendar
import os
import re
from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from apache_intent import APACHE_INTENTS, apache_intent_profile
from time_window_catalog import match_named_time_window, supported_time_catalog_text


# One canonical bounded window is used whenever a question does not state a
# time range. Explicit question ranges always take precedence over this
# contract, including partial earliest/latest literals.
DEFAULT_UNBOUNDED_EARLIEST = "-7d"
DEFAULT_UNBOUNDED_LATEST = "now"
TIME_SEMANTICS_VERSION = "2.0"

# Investigative/security-flavored activity tags. A template carrying one of these
# tags should only win a scoring tie because of it when the question actually
# contains a matching activity signal or keyword -- never purely from the generic
# cross_domain/summary defaults every question gets. Without this guard, a fully
# generic or typo'd question (e.g. a misspelled inventory question) can default
# to an auth-failure/security template simply because it happens to be first in
# template declaration order.
_SENSITIVE_ACTIVITY_TAGS = frozenset(
    {
        "auth_failure",
        "auth_success",
        "privilege_escalation",
        "credential_access",
        "process_activity",
        "network_activity",
        "dns_activity",
        "session_activity",
        "audit_activity",
        "web_404",
        "cloud_api",
        "network_flow",
        "signin_activity",
        "saas_activity",
        "user_agent",
    }
)


_AUTH_OUTCOME_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "failure",
        re.compile(
            r"\b(?:failed|unsuccessful)\s+"
            r"(?:(?:ssh|interactive|windows|linux|splunk|internal|"
            r"azure\s+ad|aad)\s+)?"
            r"(?:logins?|logons?|authentication|sign[ -]?ins?)(?:\s+attempts?)?\b|"
            r"\bfailure\s+authentications?\b|"
            r"\b(?:login|logon|authentication|sign[ -]?in)\s+failures?\b|"
            r"\b(?:login|logon|authentication|sign[ -]?in)\s+attempts?\s+(?:that\s+)?failed\b|"
            r"\bauthentication\s+failed\b|"
            r"\b(?:guessing|guessed)\s+passwords?\b|"
            r"\bpassword\s+guessing\b|"
            r"\bspraying\s+passwords?\b|"
            r"\b(?:unable|not\s+able)\s+to\s+"
            r"(?:log\s+(?:in|on)|sign\s+in|authenticate)\b|"
            r"\bbad\s+(?:(?:windows|linux|splunk|azure\s+ad|aad)\s+)?"
            r"(?:logins?|logons?|authentications?|sign[ -]?ins?)\b|"
            r"\b(?:could|can|did)(?:\s+not|n't)\s+"
            r"(?:log\s+(?:in|on)|sign\s+in|authenticate)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "success",
        re.compile(
            r"\b(?:successful)\s+"
            r"(?:(?:linux|windows|ssh|interactive|splunk|internal|"
            r"azure\s+ad|aad)\s+)?"
            r"(?:logins?|logons?|authentication|sign[ -]?ins?)(?:\s+attempts?)?\b|"
            r"\baccepted\s+(?:ssh\s+)?(?:logins?|logons?)\b|"
            r"\baccepted\s+(?:ssh\s+)?sessions?\b|"
            r"\bsuccess\s+authentications?\b|"
            r"\b(?:login|logon|authentication|sign[ -]?in)\s+success(?:es)?\b|"
            r"\b(?:login|logon|authentication|sign[ -]?in)\s+attempts?\s+(?:that\s+)?succeeded\b|"
            r"\bauthenticated\s+successfully\b|"
            r"\b(?:logged\s+(?:in|on)|signed\s+in)\s+successfully\b|"
            r"\bsuccessfully\s+(?:authenticated|logged\s+(?:in|on)|signed\s+in)\b",
            re.IGNORECASE,
        ),
    ),
)
_QUOTED_LITERAL_PATTERN = re.compile(
    r'"[^"\n]*"|(?<!\w)\'[^\'\n]*\'(?!\w)'
)


def infer_authentication_outcomes(question: str) -> tuple[str, ...]:
    """Return only explicit, context-bound canonical authentication outcomes.

    Generic success/failure vocabulary is intentionally insufficient.  This
    helper is shared by routing and the immutable requirement contract so the
    two layers cannot drift toward different authentication grammars.
    """
    matches: list[tuple[int, str]] = []
    text = _QUOTED_LITERAL_PATTERN.sub(
        lambda match: " " * len(match.group(0)), str(question or "")
    )
    for outcome, pattern in _AUTH_OUTCOME_PATTERNS:
        matches.extend((match.start(), outcome) for match in pattern.finditer(text))
    return tuple(dict.fromkeys(outcome for _position, outcome in sorted(matches)))


def _levenshtein(a: str, b: str) -> int:
    """Small, dependency-free edit distance (used only for short-word typo tolerance)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    prev = list(range(lb + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i] + [0] * lb
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    return prev[lb]


_INDEX_WORD_TARGETS = ("index", "indexes", "indices")


def _is_index_like_word(word: str) -> bool:
    """Return True for "index"/"indexes" and common typos (e.g. "idexes", "indexs")."""
    w = word.strip().lower()
    if len(w) < 4:
        return False
    if w in ("index", "indexes", "indices", "indexed", "indexing"):
        return True
    for target in _INDEX_WORD_TARGETS:
        if abs(len(w) - len(target)) <= 2 and _levenshtein(w, target) <= 2:
            return True
    return False


def question_has_index_token(question: str) -> bool:
    """Detect an "index"/"indexes" reference even through common typos."""
    words = re.findall(r"[a-z]+", (question or "").lower())
    return any(_is_index_like_word(w) for w in words)


def infer_question_dimensions(question: str) -> dict[str, Any]:
    q = (question or "").strip().lower()
    tokens = {t for t in re.findall(r"[a-z0-9_]+", q)}

    platforms: list[str] = []
    if any(tok in q for tok in ("windows", "wineventlog", "xmlwineventlog", "eventcode", "event id", "sysmon")):
        platforms.append("windows")
    if any(tok in q for tok in ("linux", "ubuntu", "rpi5", "auth.log", "auth-4", "linux_secure", "/var/log/auth.log", "sudo", "su ", " ssh", "ssh ")):
        platforms.append("linux")
    if any(tok in q for tok in ("apache", "access_combined", "http", "web", "404", "user agent", "useragent")):
        platforms.append("web")
    if any(tok in q for tok in ("stream:http", "stream http", "http methods", "destination sites")) and "web" not in platforms:
        platforms.append("web")
    if any(tok in q for tok in ("cloudtrail", "aws cloudtrail", "aws api", "eventname", "eventsource")):
        platforms.append("aws")
    if any(tok in q for tok in ("vpc flow", "vpc flows", "cloudwatchlogs:vpcflow")) and "aws" not in platforms:
        platforms.append("aws")
    if any(tok in q for tok in ("cisco asa", "asa firewall", "blocked flows", "firewall flows")):
        platforms.append("network")
    if any(tok in q for tok in ("stream:dns", "stream dns", "dns activity", "dns query")) and "network" not in platforms:
        platforms.append("network")
    if any(tok in q for tok in ("azure ad", "aad sign-in", "aad signin", "ms:aad:signin")):
        platforms.append("identity")
    if any(tok in q for tok in ("splunk internal", "_audit", "_internal", "splunk platform", "scheduler", "audittrail")):
        platforms.append("splunk_internal")
    if "internal auth" in q and "splunk_internal" not in platforms:
        platforms.append("splunk_internal")
    if "splunk" in q and any(tok in q for tok in (" login", "logins", "auth", "authentication")) and "splunk_internal" not in platforms:
        platforms.append("splunk_internal")
    if not platforms:
        platforms.append("cross_domain")

    activities: list[str] = []
    explicit_auth_outcomes = infer_authentication_outcomes(question)
    if "failure" in explicit_auth_outcomes or any(
        tok in q
        for tok in (
            "auth failure",
            "failed password",
            "password spray",
            "password guessing",
            "guessing password",
            "brute force",
            "brute-force",
            "bruteforce",
        )
    ):
        activities.append("auth_failure")
    if "success" in explicit_auth_outcomes or any(
        tok in q
        for tok in (
            "accepted password",
            "accepted publickey",
            "4624",
            "successful ssh",
        )
    ):
        activities.append("auth_success")
    if any(tok in q for tok in ("sudo", " su ", "privilege escalation", "root session", "session opened for user root by")):
        activities.append("privilege_escalation")
    if any(tok in q for tok in ("process creation", "process activity", "sysmon process", "new processes")):
        activities.append("process_activity")
    if any(tok in q for tok in ("sysmon network", "network connections", "event id 3", "sysmon event 3")):
        activities.append("network_activity")
    if any(tok in q for tok in ("sysmon dns", "dns queries", "event id 22", "sysmon event 22")):
        activities.append("dns_activity")
    if any(tok in q for tok in ("credential access", "credential manager", "stored credentials", "event 5379")):
        activities.append("credential_access")
    if any(tok in q for tok in ("session opened", "session closed", "cron session", "pam_unix session")):
        activities.append("session_activity")
    if any(tok in q for tok in ("linux audit", "auditd", "linux_audit", "audit operations")):
        activities.append("audit_activity")
    if any(tok in q for tok in ("client ip", "top ips", "source ip", "web access", "access log", "hits", "hit count", "page views", "requests")):
        activities.append("web_access")
    if "404" in q:
        activities.append("web_404")
    if any(tok in q for tok in ("user agent", "useragent", "bot", "scanner")):
        activities.append("user_agent")
    if any(tok in q for tok in ("cloudtrail", "aws api", "eventname", "eventsource", "iam activity")):
        activities.append("cloud_api")
    if any(tok in q for tok in ("vpc flow", "vpc flows", "accepted and rejected flows", "cloudwatchlogs:vpcflow")):
        activities.append("network_flow")
    if any(tok in q for tok in ("cisco asa", "blocked flows", "firewall flows", "blocked traffic")):
        activities.append("network_flow")
    if any(tok in q for tok in ("osquery", "process monitoring", "added processes")):
        activities.append("process_activity")
    if any(tok in q for tok in ("azure ad sign-in", "azure ad signin", "aad sign-in", "aad signin", "login status")):
        activities.append("signin_activity")
    if any(tok in q for tok in ("stream:dns", "stream dns", "dns activity", "reply code", "dns query")):
        activities.append("dns_activity")
    if any(tok in q for tok in ("office 365 management", "o365 management", "sharepoint activity", "onedrive activity", "ms:o365:management")):
        activities.append("saas_activity")
    if any(tok in q for tok in ("index", "indexes")) or question_has_index_token(q):
        activities.append("inventory")
    if any(tok in q for tok in ("sourcetype", "sourcetypes", "metadata", "hosts metadata", "sources metadata")):
        activities.append("metadata")

    shapes: list[str] = []
    if any(
        phrase in q
        for phrase in (
            "how many",
            "how much",
            "total number",
            "total count",
            "count of",
            "number of",
        )
    ):
        shapes.append("cardinality")
    if any(tok in q for tok in ("first time", "first seen", "newly observed", "first observed", "new ")):
        shapes.append("first_seen")
    if "cardinality" not in shapes and any(tok in q for tok in ("top", "most", "highest")):
        shapes.append("top_n")
    if any(tok in q for tok in ("timeline", "spike", "trend", "over time")):
        shapes.append("time_series")
    if any(tok in q for tok in ("investigate", "drill down", "what happened")):
        shapes.append("investigate")
    if not shapes:
        shapes.append("summary")

    entities: list[str] = []
    if any(tok in tokens for tok in ("host", "hosts")):
        entities.append("host")
    if any(tok in tokens for tok in ("user", "users", "username")):
        entities.append("user")
    if any(tok in tokens for tok in ("src", "ip", "clientip", "source")):
        entities.append("src_ip")

    apache_profile = apache_intent_profile(question)
    return {
        "platforms": platforms,
        "activities": activities,
        "shapes": shapes,
        "entities": entities,
        "tokens": sorted(tokens),
        "apache_intent": apache_profile.get("intent", ""),
        "requested_roles": apache_profile.get("roles", []),
        "suspicious_required": bool(apache_profile.get("suspicious_required")),
    }


def question_requests_privilege_first_seen(question: str) -> bool:
    """Return whether a Linux privilege question requires first-seen aggregation."""
    dims = infer_question_dimensions(question)
    activities = set(dims.get("activities", []))
    shapes = set(dims.get("shapes", []))
    return "privilege_escalation" in activities and "first_seen" in shapes


def score_template_for_question(template: Any, question: str) -> tuple[int, list[str]]:
    dims = infer_question_dimensions(question)
    q = (question or "").lower()
    tokens = {t for t in re.findall(r"[a-z0-9_]+", q)}
    score = 0
    reasons: list[str] = []

    matched_keywords = [kw for kw in getattr(template, "keywords", ()) if kw in q]
    if matched_keywords:
        score += 10 * len(matched_keywords)
        reasons.append(f"keyword_hits={len(matched_keywords)}")

    tags = {str(t).strip().lower() for t in getattr(template, "tags", ()) if str(t).strip()}
    platforms = set(dims.get("platforms", []))
    activities = set(dims.get("activities", []))
    shapes = set(dims.get("shapes", []))

    if tags & platforms:
        score += 18
        reasons.append(f"platform_match={','.join(sorted(tags & platforms))}")
    if tags & activities:
        score += 18
        reasons.append(f"activity_match={','.join(sorted(tags & activities))}")
    if tags & shapes:
        score += 10
        reasons.append(f"shape_match={','.join(sorted(tags & shapes))}")

    sensitive_tags = tags & _SENSITIVE_ACTIVITY_TAGS
    if sensitive_tags and not matched_keywords and not (tags & activities):
        # This template only scored via the generic cross_domain/summary defaults
        # every question gets -- there is no real evidence the question is actually
        # about this sensitive activity. Never let it win a low-signal tie.
        score -= 40
        reasons.append(f"sensitive_tag_without_signal_penalty={','.join(sorted(sensitive_tags))}")

    intent = str(getattr(template, "intent", "")).lower()
    if "windows" in platforms and intent.startswith("linux_"):
        score -= 25
        reasons.append("platform_penalty:linux_for_windows_question")
    if "linux" in platforms and intent.startswith("windows_"):
        score -= 25
        reasons.append("platform_penalty:windows_for_linux_question")
    # A template scoped to Splunk's own internal/platform-ops data (e.g. sourcetype
    # counts under index=_internal) should not win just because a generic keyword like
    # "sourcetype" appears as a substring of the question's wording (e.g. "sourcetypes").
    # Only apply when the question clearly targets a *different* concrete platform
    # (windows/linux/web/aws/network/identity) -- ambiguous questions with no specific
    # platform signal ("cross_domain" only) are left unpenalized so the internal
    # templates can still win on their own explicit keyword matches.
    other_platforms = platforms - {"splunk_internal", "cross_domain"}
    if "splunk_internal" in tags and "splunk_internal" not in platforms and other_platforms:
        score -= 25
        reasons.append("platform_penalty:splunk_internal_tag_for_non_internal_question")
    if "web" in platforms and "access_combined" not in str(getattr(template, "query", "")).lower() and intent.startswith("apache_"):
        score -= 10
        reasons.append("web_template_missing_access_combined")
    if "first_seen" in shapes and "first_seen" not in intent:
        score -= 15
        reasons.append("shape_penalty:first_seen_mismatch")
    if "first_seen" in shapes and intent == "linux_privilege_escalation_first_seen":
        score += 18
        reasons.append("first_seen_priv_esc_bonus")
    if "first_seen" not in shapes and "first_seen" in intent:
        score -= 12
        reasons.append("shape_penalty:avoid_first_seen_without_explicit_signal")
    if "auth_failure" in activities and "auth" not in intent and "failed_login" not in intent:
        score -= 8
        reasons.append("activity_penalty:auth_failure_mismatch")
    if "auth_success" in activities and "success" not in intent and "session" not in intent:
        score -= 8
        reasons.append("activity_penalty:auth_success_mismatch")
    if "auth_success" in activities and "failed_login" in intent:
        score -= 28
        reasons.append("success_penalty:avoid_failed_login_templates")
    if "auth_success" in activities and intent in {"successful_login_activity", "linux_successful_logins", "windows_successful_logons"}:
        score += 22
        reasons.append("auth_success_bonus")
    if "ssh" in q and "auth_failure" in activities and intent == "linux_auth_failures":
        score += 15
        reasons.append("ssh_auth_bonus")
    if "web" in platforms and "auth_failure" in activities and intent.startswith("apache_"):
        score -= 12
        reasons.append("web_auth_penalty:prefer_auth_templates_over_apache_access")
    if "splunk_internal" in platforms and intent == "failed_login_activity":
        score -= 15
        reasons.append("internal_penalty:prefer_splunk_internal_specific_templates")
    if "crawler" in q and intent == "apache_suspicious_user_agents":
        score += 10
        reasons.append("crawler_bonus")
    if "apache" in q and any(tok in q for tok in ("weird", "suspicious", "odd", "strange", "anomal")):
        if intent == "apache_suspicious_user_agents":
            score += 16
            reasons.append("apache_weirdness_bonus")
        if intent == "apache_access_top_ips":
            score -= 6
            reasons.append("apache_weirdness_penalty:prefer_suspicious_user_agents")
    if "crawler" in q and intent == "apache_access_top_ips":
        score -= 8
        reasons.append("crawler_penalty:prefer_user_agent_intent")
    if "failed privilege escalation" in q and intent == "linux_privilege_escalation":
        score += 15
        reasons.append("failed_priv_esc_bonus")
    if any(tok in q for tok in ("sudo behavior", "sudo activity", "su behavior", "su activity", "root session", "sudo sessions")):
        if intent == "linux_privilege_escalation_activity":
            score += 18
            reasons.append("priv_esc_activity_bonus")
        if intent == "linux_privilege_escalation":
            score -= 10
            reasons.append("priv_esc_activity_penalty:avoid_failed_only_template")
        if "first_seen" in shapes and intent == "linux_privilege_escalation_activity":
            score -= 14
            reasons.append("priv_esc_activity_penalty:prefer_first_seen_when_requested")
    if {"bot", "bots"} & tokens and intent == "apache_suspicious_user_agents":
        score += 12
        reasons.append("bot_bonus")
    if {"bot", "bots"} & tokens and intent == "apache_access_top_ips":
        score -= 8
        reasons.append("bot_penalty:prefer_user_agent_intent")
    if any(tok in q for tok in ("stream:http", "stream http", "http methods", "destination sites")):
        if intent == "stream_http_activity":
            score += 18
            reasons.append("stream_http_bonus")
        if intent == "apache_access_top_ips":
            score -= 10
            reasons.append("stream_http_penalty:prefer_stream_http")
    if any(tok in q for tok in ("osquery", "process monitoring", "added processes")):
        if intent == "osquery_process_activity":
            score += 18
            reasons.append("osquery_process_bonus")
    if any(tok in q for tok in ("vpc flow", "vpc flows", "accepted and rejected flows", "cloudwatchlogs:vpcflow")):
        if intent == "aws_vpc_flow_activity":
            score += 18
            reasons.append("vpc_flow_bonus")
        if intent == "aws_cloudtrail_activity":
            score -= 15
            reasons.append("vpc_flow_penalty:avoid_cloudtrail")
    if any(tok in q for tok in ("azure ad", "aad sign-in", "aad signin", "login status")):
        if intent == "aad_signin_activity":
            score += 18
            reasons.append("aad_signin_bonus")
    if any(tok in q for tok in ("4688", "security audit process", "process creation audit", "audit process creation")):
        if intent == "windows_process_audit_activity":
            score += 22
            reasons.append("windows_process_audit_bonus")
        if intent == "windows_process_activity":
            score -= 15
            reasons.append("windows_process_audit_penalty:prefer_4688_audit")
    if any(tok in q for tok in ("4672", "special privileges assigned", "privileges assigned to new logon")):
        if intent == "windows_privilege_assigned_activity":
            score += 22
            reasons.append("windows_privilege_assigned_bonus")
    if any(tok in q for tok in ("process creation", "process activity", "sysmon process", "new processes")):
        if intent == "windows_process_activity":
            score += 18
            reasons.append("windows_process_bonus")
    if any(tok in q for tok in ("sysmon network", "network connections", "event id 3", "sysmon event 3")):
        if intent == "windows_sysmon_network_activity":
            score += 18
            reasons.append("windows_sysmon_network_bonus")
    if any(tok in q for tok in ("sysmon dns", "dns queries", "event id 22", "sysmon event 22")):
        if intent == "windows_sysmon_dns_activity":
            score += 18
            reasons.append("windows_sysmon_dns_bonus")
    if any(tok in q for tok in ("credential access", "credential manager", "stored credentials", "event 5379")):
        if intent == "windows_credential_access_activity":
            score += 18
            reasons.append("windows_credential_bonus")
    if any(tok in q for tok in ("session opened", "session closed", "cron session", "pam_unix session")):
        if intent == "linux_session_activity":
            score += 18
            reasons.append("linux_session_bonus")
    if any(tok in q for tok in ("linux audit", "auditd", "linux_audit", "audit operations")):
        if intent == "linux_audit_activity":
            score += 18
            reasons.append("linux_audit_bonus")
    if any(tok in q for tok in ("stream:dns", "stream dns", "dns activity", "reply code", "dns query")):
        if intent == "stream_dns_activity":
            score += 18
            reasons.append("stream_dns_bonus")
    if any(tok in q for tok in ("office 365 management", "o365 management", "sharepoint activity", "onedrive activity", "ms:o365:management")):
        if intent == "o365_management_activity":
            score += 18
            reasons.append("o365_management_bonus")
        if intent == "aad_signin_activity":
            score -= 12
            reasons.append("o365_management_penalty:avoid_aad_signin")
    if "cloudtrail" in q and any(tok in q for tok in ("event name", "service", "eventname", "eventsource")):
        if intent == "aws_cloudtrail_activity":
            score += 20
            reasons.append("cloudtrail_event_service_bonus")
        if intent in {"inventory", "metadata_inventory", "top_indexes"}:
            score -= 15
            reasons.append("cloudtrail_event_service_penalty:avoid_metadata_inventory")
    if "cardinality" in shapes:
        if "top_n" in tags and "top_n" in shapes:
            score -= 18
            reasons.append("cardinality_penalty:avoid_top_n_templates")
        if "first_seen" in intent:
            score -= 16
            reasons.append("cardinality_penalty:avoid_first_seen_templates")
        if "summary" in tags or intent.endswith("_activity"):
            score += 8
            reasons.append("cardinality_bonus:summary_shape")
        if "apache" in q and "web_access" in activities:
            if intent == "apache_access_top_ips":
                score += 22
                reasons.append("cardinality_apache_hits_bonus")
            if intent == "stream_http_activity":
                score -= 18
                reasons.append("cardinality_apache_penalty:prefer_access_top_ips")

    _data_presence_terms = (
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
    )
    if any(term in q for term in ("sourcetype", "sourcetypes")):
        if intent == "index_sourcetype_volume":
            score += 32
            reasons.append("sourcetype_inventory_bonus")
        if intent == "internal_sourcetypes" and ("_internal" in q or "splunk internal" in q):
            score += 36
            reasons.append("internal_sourcetype_bonus")
        if intent == "linux_sourcetypes" and (
            "linux index" in q or "index=linux" in q or re.search(r"\blinux\b.*\bsourcetype", q)
        ):
            score += 36
            reasons.append("linux_sourcetype_bonus")
        if intent == "linux_host_activity" and "linux" in q and any(term in q for term in ("host", "hosts")):
            score += 34
            reasons.append("linux_host_activity_bonus")
        if intent == "internal_splunkd_health" and "splunkd" in q:
            score += 38
            reasons.append("internal_splunkd_bonus")
        if intent == "splunk_license_usage" and any(
            term in q for term in ("license usage", "license quota", "splunk license", "license consumption")
        ):
            score += 36
            reasons.append("internal_license_bonus")
        if intent == "metadata_inventory" and any(
            phrase in q for phrase in ("list sourcetype", "what sourcetype", "which sourcetype")
        ):
            score += 24
            reasons.append("metadata_sourcetype_list_bonus")
        if not matched_keywords and intent in {
            "osquery_process_activity",
            "o365_management_activity",
            "botsv3_named_sourcetype_overview",
        }:
            score -= 45
            reasons.append("unrelated_cross_domain_penalty:sourcetype_question")
    if "inventory" in activities and question_has_index_token(q) and intent == "top_indexes":
        score += 28
        reasons.append("index_inventory_bonus")
    if any(term in q for term in ("host", "hosts")) and any(term in q for term in _data_presence_terms):
        if intent == "host_activity_summary":
            score += 32
            reasons.append("host_activity_bonus")
        if not matched_keywords and intent == "osquery_process_activity":
            score -= 45
            reasons.append("unrelated_cross_domain_penalty:host_question")

    return score, reasons


def build_question_profile_text(question: str) -> str:
    dims = infer_question_dimensions(question)
    lines = ["[QUESTION_PROFILE]"]
    lines.append(f"- platforms={', '.join(dims.get('platforms', [])) or 'none'}")
    lines.append(f"- activities={', '.join(dims.get('activities', [])) or 'none'}")
    lines.append(f"- shapes={', '.join(dims.get('shapes', [])) or 'none'}")
    if "cardinality" in dims.get("shapes", []):
        lines.append("- cardinality_hint=return scalar total via '| stats count' (avoid table or count-by breakdowns)")
    if dims.get("entities"):
        lines.append(f"- entities={', '.join(dims.get('entities', []))}")
    if dims.get("apache_intent"):
        lines.append(f"- apache_intent={dims.get('apache_intent')}")
    if dims.get("requested_roles"):
        lines.append(f"- required_output_roles={', '.join(dims.get('requested_roles', []))}")
    if dims.get("suspicious_required"):
        lines.append("- suspicious_criteria_required=true (a plain traffic summary is incomplete)")
    if question_requests_all_time(question):
        lines.append("- time_window_hint=earliest_time=0 latest_time=now (question requests all available history)")
    elif question_has_explicit_relative_window(question):
        earliest, latest = infer_time_window(question)
        lines.append(f"- time_window_hint=earliest_time={earliest} latest_time={latest}")
    else:
        lines.append(
            "- time_window_hint="
            f"earliest_time={DEFAULT_UNBOUNDED_EARLIEST} latest_time={DEFAULT_UNBOUNDED_LATEST} "
            "(default when no range is stated); "
            f"{describe_supported_time_windows()}"
        )
    return "\n".join(lines)


def _normalize_time_question(question: str) -> str:
    q = (question or "").strip().lower()
    q = q.replace("'", "'").replace("'", "'")
    q = re.sub(r"\s+", " ", q)
    return q


_SPLUNK_TIME_UNIT: dict[str, str] = {
    "second": "s",
    "seconds": "s",
    "sec": "s",
    "secs": "s",
    "minute": "m",
    "minutes": "m",
    "min": "m",
    "mins": "m",
    "hour": "h",
    "hours": "h",
    "hr": "h",
    "hrs": "h",
    "day": "d",
    "days": "d",
    "week": "w",
    "weeks": "w",
    "wk": "w",
    "wks": "w",
    "month": "mon",
    "months": "mon",
    "mon": "mon",
    "quarter": "q",
    "quarters": "q",
    "qtr": "q",
    "qtrs": "q",
    "year": "y",
    "years": "y",
    "yr": "y",
    "yrs": "y",
}

_RELATIVE_COUNT_RE = re.compile(
    r"\b(?:in\s+the\s+|within\s+the\s+|over\s+the\s+|during\s+the\s+|for\s+the\s+)?"
    r"(?:last|past|previous|recent|preceding)\s+(\d+)\s+"
    r"(second|seconds|sec|secs|minute|minutes|min|mins|hour|hours|hr|hrs|"
    r"day|days|week|weeks|wk|wks|month|months|mon|quarter|quarters|qtr|qtrs|year|years|yr|yrs)\b"
)

_AGO_COUNT_RE = re.compile(
    r"\b(\d+)\s+"
    r"(second|seconds|sec|secs|minute|minutes|min|mins|hour|hours|hr|hrs|"
    r"day|days|week|weeks|wk|wks|month|months|mon|quarter|quarters|qtr|qtrs|year|years|yr|yrs)\s+ago\b"
)

_SINCE_AGO_RE = re.compile(
    r"\bsince\s+(\d+)\s+"
    r"(second|seconds|sec|secs|minute|minutes|min|mins|hour|hours|hr|hrs|"
    r"day|days|week|weeks|wk|wks|month|months|mon|quarter|quarters|qtr|qtrs|year|years|yr|yrs)\s+ago\b"
)

_SINCE_WEEKDAY_RE = re.compile(
    r"\bsince\s+(last\s+)?(monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b"
)

_SPLUNK_LITERAL_RE = re.compile(
    r"\b(?:earliest(?:_time)?|latest(?:_time)?)\s*[=:]\s*([^\s,;|]+)",
    flags=re.IGNORECASE,
)

_ISO_DATE_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_US_DATE_RE = re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b")
_ABSOLUTE_DATE_TOKEN = r"(?:\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{4})"
# Do not let the date prefix of an ISO datetime take the date-only path.  UTC
# datetime boundaries have their own strict parser below.
_ABSOLUTE_DATE_RE = re.compile(
    rf"(?<![0-9])({_ABSOLUTE_DATE_TOKEN})(?![0-9Tt])"
)
_ABSOLUTE_RANGE_RE = re.compile(
    rf"\b(?:between\s+({_ABSOLUTE_DATE_TOKEN})\s+and\s+({_ABSOLUTE_DATE_TOKEN})|"
    rf"from\s+({_ABSOLUTE_DATE_TOKEN})\s+(?:to|through|until)\s+({_ABSOLUTE_DATE_TOKEN}))\b"
)
_ABSOLUTE_START_RE = re.compile(
    rf"\b(since|after)\s+({_ABSOLUTE_DATE_TOKEN})\b"
)
_ABSOLUTE_END_RE = re.compile(
    rf"\b(before|until)\s+({_ABSOLUTE_DATE_TOKEN})\b"
)
# Single-day intent is deliberately ISO-only.  The wider absolute-date parser
# continues to support its established range/start/end grammar, but a lone
# date must be introduced by ``on`` so date-shaped identifiers are not stolen
# as search-time boundaries.
_ABSOLUTE_SINGLE_DAY_RE = re.compile(r"\bon\s+(\d{4}-\d{2}-\d{2})\b")
_ABSOLUTE_AROUND_RE = re.compile(
    r"\b(?:on\s+or\s+around|around)\s+\d{4}-\d{2}-\d{2}\b"
)
_UNSUPPORTED_NAMED_DATE_RE = re.compile(
    r"\b(?:january|february|march|april|may|june|july|august|september|"
    r"october|november|december)\s+\d{1,2}(?:\s*,\s*\d{4})?\b",
    re.IGNORECASE,
)
_UNSUPPORTED_RELATIVE_WEEKDAY_RE = re.compile(
    r"\b(?:last|next)\s+(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b",
    re.IGNORECASE,
)

# RFC3339 timestamps are normalized to UTC. Local wall times use the configured
# IANA timezone and are rejected when a DST transition makes them ambiguous or
# nonexistent.
_UTC_DATETIME_TOKEN = (
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})?"
)
_UTC_DATETIME_RE = re.compile(rf"{_UTC_DATETIME_TOKEN}\Z", re.IGNORECASE)
_DATETIME_LIKE_TOKEN = r"\d{4}-\d{2}-\d{2}[Tt][^\s,;!?)]+"
_DATETIME_RANGE_INTENT_RE = re.compile(
    rf"\b(?:between\s+(?P<between_start>{_DATETIME_LIKE_TOKEN})"
    rf"(?:\s+(?P<between_start_kind>inclusive|exclusive))?\s+and\s+"
    rf"(?P<between_end>{_DATETIME_LIKE_TOKEN})(?:\s+(?P<between_end_kind>inclusive|exclusive))?|"
    rf"from\s+(?P<from_start>{_DATETIME_LIKE_TOKEN})"
    rf"(?:\s+(?P<from_start_kind>inclusive|exclusive))?\s+(?:to|until|through)\s+"
    rf"(?P<from_end>{_DATETIME_LIKE_TOKEN})(?:\s+(?P<from_end_kind>inclusive|exclusive))?)\b"
)
_DATETIME_ONE_SIDED_INTENT_RE = re.compile(
    rf"\b(since|after|before|until)\s+({_DATETIME_LIKE_TOKEN})(?:\s+(inclusive|exclusive))?\b"
)
_DATETIME_EXPLICIT_INTENT_RE = re.compile(
    rf"\b(?:between|from|on|since|after|before|until)\s+{_DATETIME_LIKE_TOKEN}\b"
)

# Rolling duration expressions are anchored to now. Completed calendar periods
# are owned by ``time_window_catalog`` and use snapped Splunk boundaries.
_RELATIVE_DURATION_UNIT = (
    r"(?:seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?|wks?|"
    r"months?|mon|quarters?|qtrs?|years?|yrs?)"
)
_HALF_DURATION = r"(?:a\s+)?half(?:\s+an?)?(?:\s+|-)"
# Exact elapsed intervals the dispatch boundary can pin to the request clock.
_HALF_UNITS = {"m": (30, "s"), "h": (30, "m"), "d": (12, "h"), "w": (84, "h")}
_RELATIVE_DURATION_RE = re.compile(
    rf"\b(?:(?:in|within|over|during|for)\s+the\s+)?"
    rf"(last|past|recent|previous|prior|preceding)\s+"
    rf"(\d+\s+|{_HALF_DURATION})?({_RELATIVE_DURATION_UNIT})\b"
)
_RELATIVE_DURATION_INVALID_RE = re.compile(
    rf"\b(?:last|past|recent|previous|prior|preceding)\s+"
    rf"(?:0|-\d+|\d+\.\d+|(?!(?:calendar|half)\b)[A-Za-z]+)\s+"
    rf"{_RELATIVE_DURATION_UNIT}\b"
)
_BARE_CALENDAR_UNIT_RE = re.compile(
    r"\b(?:in|during|over|within|for|across)\s+the\s+"
    rf"({_RELATIVE_DURATION_UNIT})\b(?!\s+of\b)"
)
_RELATIVE_DURATION_AGO_RE = re.compile(
    rf"\b((?:since|from)\s+)?(\d+)\s+({_RELATIVE_DURATION_UNIT})\s+ago\b"
)
_RELATIVE_DURATION_FUTURE_RE = re.compile(
    rf"\b(?:next|upcoming)\s+(?:\d+\s+)?{_RELATIVE_DURATION_UNIT}\b|"
    rf"\bin\s+\d+\s+{_RELATIVE_DURATION_UNIT}\b"
)
_RELATIVE_DURATION_BEFORE_AFTER_RE = re.compile(
    rf"\b(?:before|after)\s+(?:the\s+)?(?:(?:last|past)\s+)?"
    rf"(?:\d+\s+)?{_RELATIVE_DURATION_UNIT}\b"
)
_UNSUPPORTED_CALENDAR_TIME_RE = re.compile(r"\btomorrow\b")
_CALENDAR_RELATIVE_BOUNDARY_RE = re.compile(
    r"\b(?:since|after|before|until|through)\s+"
    r"(?:today|yesterday|this\s+(?:week|month|quarter|year)|"
    r"current\s+(?:week|month|quarter|year))\b"
)
_CALENDAR_SUBDAY_RE = re.compile(
    r"\b(?:today|yesterday)(?:['’]s)?\s+"
    r"(?:morning|afternoon|evening|night)\b|"
    r"\b(?:morning|afternoon|evening|night)\s+(?:today|yesterday)\b"
)
_TIME_OF_DAY_RE = re.compile(
    r"\b(?:(?:at\s+)?\d{1,2}\s*(?:am|pm)|\d{1,2}:\d{2}(?:\s*(?:am|pm))?|noon|"
    r"(?:morning|afternoon|evening|night)\s+(?:of|on)\s+\d{4}-\d{2}-\d{2})\b"
)
_TIMEZONE_RE = re.compile(
    r"\b(?:utc|gmt|est|edt|cst|cdt|mst|mdt|pst|pdt|eastern|central|"
    r"mountain|pacific)\b|\b[A-Za-z]+/[A-Za-z_]+\b",
    re.IGNORECASE,
)


_WEEKDAY_NUMBER = {
    "sunday": 0,
    "monday": 1,
    "tuesday": 2,
    "wednesday": 3,
    "thursday": 4,
    "friday": 5,
    "saturday": 6,
}


@dataclass(frozen=True)
class TimeSemanticsProfile:
    """Validated non-secret enterprise calendar policy."""

    timezone_name: str = "UTC"
    timezone_source: str = "default"
    week_start: int = 0
    date_order: str = "MDY"
    fiscal_year_start_month: int = 1
    fiscal_year_label: str = "end"

    @property
    def week_start_name(self) -> str:
        return next(
            name for name, value in _WEEKDAY_NUMBER.items()
            if value == self.week_start
        )

    @property
    def week_snap(self) -> str:
        return f"@w{self.week_start}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "timezone": self.timezone_name,
            "timezone_source": self.timezone_source,
            "week_start": self.week_start_name,
            "date_order": self.date_order,
            "fiscal_year_start_month": self.fiscal_year_start_month,
            "fiscal_year_label": self.fiscal_year_label,
        }


def load_time_semantics_profile(
    values: dict[str, str] | None = None,
) -> TimeSemanticsProfile:
    """Load bounded calendar policy from environment or an injected mapping."""
    runtime_loaded = False
    if isinstance(values, dict):
        source = values
    else:
        try:
            from runtime_config import get_time_semantics_settings

            settings = get_time_semantics_settings()
            source = {
                "AGTSMITH_TIMEZONE": str(settings["timezone"]),
                "AGTSMITH_WEEK_START": str(settings["week_start"]),
                "AGTSMITH_DATE_ORDER": str(settings["date_order"]),
                "AGTSMITH_FISCAL_YEAR_START_MONTH": str(
                    settings["fiscal_year_start_month"]
                ),
                "AGTSMITH_FISCAL_YEAR_LABEL": str(
                    settings["fiscal_year_label"]
                ),
            }
            runtime_loaded = True
        except (ImportError, KeyError, ValueError):
            source = os.environ
    timezone_name = str(source.get("AGTSMITH_TIMEZONE", "UTC")).strip() or "UTC"
    timezone_source = (
        "runtime_config" if runtime_loaded else "environment"
        if str(source.get("AGTSMITH_TIMEZONE", "")).strip()
        else "default"
    )
    try:
        ZoneInfo(timezone_name)
    except (ZoneInfoNotFoundError, ValueError):
        timezone_name = "UTC"
        timezone_source = "invalid_fallback"

    raw_week = str(source.get("AGTSMITH_WEEK_START", "sunday")).strip().casefold()
    if raw_week.isdigit() and int(raw_week) in range(7):
        week_start = int(raw_week)
    else:
        week_start = _WEEKDAY_NUMBER.get(raw_week, 0)

    date_order = str(source.get("AGTSMITH_DATE_ORDER", "MDY")).strip().upper()
    if date_order not in {"MDY", "DMY"}:
        date_order = "MDY"

    try:
        fiscal_month = int(
            str(source.get("AGTSMITH_FISCAL_YEAR_START_MONTH", "1")).strip()
        )
    except ValueError:
        fiscal_month = 1
    fiscal_month = fiscal_month if 1 <= fiscal_month <= 12 else 1
    fiscal_label = str(
        source.get("AGTSMITH_FISCAL_YEAR_LABEL", "end")
    ).strip().casefold()
    if fiscal_label not in {"start", "end"}:
        fiscal_label = "end"
    return TimeSemanticsProfile(
        timezone_name=timezone_name,
        timezone_source=timezone_source,
        week_start=week_start,
        date_order=date_order,
        fiscal_year_start_month=fiscal_month,
        fiscal_year_label=fiscal_label,
    )


@dataclass(frozen=True)
class TimeWindowInference:
    """One deterministic time-window decision owned by analyst text."""

    earliest: str
    latest: str
    explicit: bool
    supported: bool = True
    reason: str = ""
    semantic_kind: str = "default"
    original_phrase: str = ""
    normalized_phrase: str = ""
    source_span: tuple[int, int] = ()
    explanation: str = ""
    timezone_name: str = ""
    week_start: str = ""
    fiscal_year_start_month: int = 1
    normalizations: tuple[str, ...] = ()

    windows: tuple[tuple[str, str], ...] = ()
    source_spans: tuple[tuple[int, int], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            **({"windows": [{"earliest": a, "latest": b} for a, b in self.windows]} if self.windows else {}),
            **({"source_spans": [list(span) for span in self.source_spans]} if self.source_spans else {}),
            "version": TIME_SEMANTICS_VERSION,
            "earliest": self.earliest,
            "latest": self.latest,
            "explicit": self.explicit,
            "supported": self.supported,
            "reason": self.reason,
            "semantic_kind": self.semantic_kind,
            "original_phrase": self.original_phrase,
            "normalized_phrase": self.normalized_phrase,
            "source_span": list(self.source_span),
            "explanation": self.explanation,
            "timezone": self.timezone_name,
            "week_start": self.week_start,
            "fiscal_year_start_month": self.fiscal_year_start_month,
            "normalizations": list(self.normalizations),
            "interval": "[earliest, latest)",
        }


_CARDINAL_SMALL = {
    "zero": 0,
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
    "eleven": 11,
    "twelve": 12,
    "thirteen": 13,
    "fourteen": 14,
    "fifteen": 15,
    "sixteen": 16,
    "seventeen": 17,
    "eighteen": 18,
    "nineteen": 19,
}
_CARDINAL_TENS = {
    "twenty": 20,
    "thirty": 30,
    "forty": 40,
    "fifty": 50,
    "sixty": 60,
    "seventy": 70,
    "eighty": 80,
    "ninety": 90,
}
_ORDINAL_DAYS = {
    "first": 1,
    "second": 2,
    "third": 3,
    "fourth": 4,
    "fifth": 5,
    "sixth": 6,
    "seventh": 7,
    "eighth": 8,
    "ninth": 9,
    "tenth": 10,
    "eleventh": 11,
    "twelfth": 12,
    "thirteenth": 13,
    "fourteenth": 14,
    "fifteenth": 15,
    "sixteenth": 16,
    "seventeenth": 17,
    "eighteenth": 18,
    "nineteenth": 19,
    "twentieth": 20,
    "twenty-first": 21,
    "twenty-second": 22,
    "twenty-third": 23,
    "twenty-fourth": 24,
    "twenty-fifth": 25,
    "twenty-sixth": 26,
    "twenty-seventh": 27,
    "twenty-eighth": 28,
    "twenty-ninth": 29,
    "thirtieth": 30,
    "thirty-first": 31,
}
_NUMBER_WORDS = tuple(
    sorted(
        set(_CARDINAL_SMALL)
        | set(_CARDINAL_TENS)
        | {"and", "hundred", "thousand"},
        key=len,
        reverse=True,
    )
)
_WORD_DURATION_RE = re.compile(
    rf"\b(?P<number>(?:(?:{'|'.join(_NUMBER_WORDS)})(?:[\s-]+|$)){{1,8}})"
    rf"(?P<unit>{_RELATIVE_DURATION_UNIT})\b",
    re.IGNORECASE,
)

_MONTH_NAMES = (
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
)
_MONTH_ALIASES = {
    alias: number
    for number, aliases in enumerate(
        (
            ("january", "jan"),
            ("february", "feb"),
            ("march", "mar"),
            ("april", "apr"),
            ("may",),
            ("june", "jun"),
            ("july", "jul"),
            ("august", "aug"),
            ("september", "sep", "sept"),
            ("october", "oct"),
            ("november", "nov"),
            ("december", "dec"),
        ),
        start=1,
    )
    for alias in aliases
}
_MONTH_TOKEN = r"[A-Za-z]{3,12}"
_YEAR_QUALIFIER = (
    r"(?:\d{4}|(?:last|previous|prior|this|current)\s+year)"
)
_NAMED_MONTH_YEAR_RE = re.compile(
    rf"\b(?:in|during|for|throughout)?\s*(?:the\s+month\s+of\s+)?"
    rf"(?P<month>{_MONTH_TOKEN})(?:\s+of)?\s+(?P<year>{_YEAR_QUALIFIER})\b",
    re.IGNORECASE,
)
_RELATIVE_NAMED_MONTH_RE = re.compile(
    rf"\b(?P<relative>last|previous|prior|this|current)\s+"
    rf"(?P<month>{_MONTH_TOKEN})\b",
    re.IGNORECASE,
)
_BARE_NAMED_MONTH_RE = re.compile(
    rf"\b(?:in|during|for|throughout)\s+(?:the\s+month\s+of\s+)?"
    rf"(?P<month>{_MONTH_TOKEN})\b",
    re.IGNORECASE,
)
_DAY_TOKEN = (
    r"(?:\d{1,2}(?:st|nd|rd|th)?|"
    + "|".join(re.escape(item) for item in sorted(_ORDINAL_DAYS, key=len, reverse=True))
    + r")"
)
_NAMED_DATE_RANGE_RE = re.compile(
    rf"\bfrom\s+(?P<start_month>{_MONTH_TOKEN})\s+"
    rf"(?P<start_day>{_DAY_TOKEN})(?:\s*,?\s*(?P<start_year>{_YEAR_QUALIFIER}))?\s+"
    rf"(?P<operator>to|through|until)\s+"
    rf"(?:(?P<end_month>{_MONTH_TOKEN})\s+)?(?P<end_day>{_DAY_TOKEN})"
    rf"(?:\s*,?\s*(?P<end_year>{_YEAR_QUALIFIER}))?\b",
    re.IGNORECASE,
)
_NAMED_SINGLE_DAY_RE = re.compile(
    rf"\bon\s+(?P<month>{_MONTH_TOKEN})\s+(?P<day>{_DAY_TOKEN})"
    rf"(?:\s*,?\s*(?P<year>{_YEAR_QUALIFIER}))\b",
    re.IGNORECASE,
)
# A civil day and its clock range form one expression. Consume them together
# before the independent date, duration and unsupported-clock matchers.
_CIVIL_CLOCK = r"(?:noon|midnight|\d{1,2}(?::[0-5]\d)?(?:\s*[ap]m)?)"
_CIVIL_DAY = (
    rf"(?:(?P<on>on\s+)?(?P<month>{'|'.join(_MONTH_ALIASES)})\s+"
    r"(?P<day>\d{1,2})(?:st|nd|rd|th)?(?:,?\s+(?P<year>\d{4}))?|(?P<relative>yesterday|today|last night|(?:the )?previous calendar day|this week so far))\b"
)
_CIVIL_CLOCK_RANGE = (
    rf"(?:(?P<start_fold>first|second)\s+)?(?P<start>{_CIVIL_CLOCK})"
    r"(?P<to>\s+(?:to|till|until|and)\s+|\s*[-–—]\s*)"
    rf"(?:(?P<end_fold>first|second)\s+)?(?P<end>{_CIVIL_CLOCK})\b(?!:\d)"
)
_CIVIL_INTERVAL = rf"(?P<link>from|between)\s+{_CIVIL_CLOCK_RANGE}"
_CIVIL_ZONE = (
    r"(?:\s+(?P<zone>eastern|central|mountain|pacific|[ecmp][sd]t|[ecmp]t|"
    r"(?:utc|gmt)(?:[+-]\d{1,2}(?::\d{2})?)?|[a-z_]+(?:/[a-z_+\d-]+)+|"
    r"ist|bst|cet|cest|jst|aest|aedt|[a-z]+(?=\s+time\b))(?:\s+time)?\b)?"
)
_CIVIL_DAY_RE = re.compile(rf"\b{_CIVIL_DAY}(?:\s+{_CIVIL_INTERVAL})?{_CIVIL_ZONE}", re.I)
_SINCE_MORNING_RE = re.compile(
    rf"\bsince\s+(?P<clock>{_CIVIL_CLOCK})\s+this\s+morning\b{_CIVIL_ZONE}", re.I)
_CLOCK_ONLY_RE = re.compile(rf"\b{_CIVIL_INTERVAL}{_CIVIL_ZONE}", re.I)
# Both intervals use one calendar day and timezone. Keep separate capture
# groups so neither a trailing timezone nor the second interval can be lost.
_CIVIL_PAIR_RE = re.compile(
    rf"\b(?:(?P<date>{_CIVIL_DAY})\s+(?:compare(?:d)?\s+)?)?{_CIVIL_INTERVAL}"
    + _CIVIL_ZONE.replace("(?P<zone>", "(?P<first_zone>")
    + rf"\s+(?:versus|vs\.?|compared\s+(?:with|to)|against|and)\s+(?:(?:from|between)\s+)?"
    + _CIVIL_CLOCK_RANGE.replace("(?P<", "(?P<other_") + _CIVIL_ZONE, re.I,
)
_REGION_ZONES = {
    "eastern": "America/New_York", "central": "America/Chicago",
    "mountain": "America/Denver", "pacific": "America/Los_Angeles",
    "et": "America/New_York", "ct": "America/Chicago",
    "mt": "America/Denver", "pt": "America/Los_Angeles", "gmt": "UTC", "utc": "UTC",
    "est": "Etc/GMT+5", "edt": "Etc/GMT+4", "cst": "Etc/GMT+6", "cdt": "Etc/GMT+5",
    "mst": "Etc/GMT+7", "mdt": "Etc/GMT+6", "pst": "Etc/GMT+8", "pdt": "Etc/GMT+7",
}


def civil_time_clause(text: str) -> bool:
    """Recognize only a complete civil date, optional clock range and timezone."""
    return _CIVIL_DAY_RE.fullmatch(text) is not None


def _civil_day_match(text: str):
    for match in _CIVIL_DAY_RE.finditer(text):
        if re.match(r"\s+(?:of\s+)?(?:last|this|previous|current|prior) year\b", text[match.end():]):
            continue  # The existing named-calendar grammar owns year qualifiers.
        if match["relative"] in {"last night", "previous calendar day", "the previous calendar day", "this week so far"}:
            return match
        if match["start"] or (match["on"] and (match["zone"] or not match["year"])):
            return match
    return None


def _clock_without_day(text: str):
    for match in _CLOCK_ONLY_RE.finditer(text):
        if match["zone"] or any(re.search(r"[a-z:]", match[name]) for name in ("start", "end")):
            return match
    return None


def _trailing_zone_abbreviation(question: str, phrase: str):
    """Detect an unrecognized uppercase timezone immediately after a clock."""
    matched = re.search(re.escape(phrase).replace(r"\ ", r"\s+"), question, re.I)
    if matched:
        return re.compile(r"\s+(?!AND\b|OR\b|BY\b|FOR\b|WHERE\b)([A-Z]{2,6})\b").match(question, matched.end())
    return None


def _clock_candidates(token: str) -> list[int]:
    """Minutes since midnight. A bare 12-hour clock has two candidates."""
    if token in {"noon", "midnight"}:
        return [720 if token == "noon" else 0]
    match = re.fullmatch(r"(\d{1,2})(?::(\d{2}))?\s*([ap]m)?", token)
    hour, minute, period = int(match[1]), int(match[2] or 0), match[3]
    if period:
        return [(hour % 12 + (12 if period == "pm" else 0)) * 60 + minute] if 1 <= hour <= 12 else []
    if hour > 23:
        return []
    if match[2] and token.startswith("0"):
        return [hour * 60 + minute]
    if 1 <= hour <= 12:
        base = (hour % 12) * 60 + minute
        return [base, base + 720]
    return [hour * 60 + minute]


def _civil_window(match, now, profile, *, since_morning=False, elapsed_only=False):
    """Return exact instants and a civil-time explanation for one local day."""
    zone_token = match["zone"]
    zone_name = profile.timezone_name
    if zone_token:
        zone_name = _REGION_ZONES.get(zone_token)
        if zone_name is None:
            from zoneinfo import available_timezones
            zone_name = next((z for z in available_timezones() if z.casefold() == zone_token), "")
        if not zone_name:
            return None, "unknown_timezone", "Which timezone did you mean?", profile
    profile = replace(profile, timezone_name=zone_name)
    today = now.astimezone(ZoneInfo(zone_name)).date()
    if match["relative"]:
        relative = match["relative"]
        if relative == "this week so far":
            day = today - timedelta(days=(today.weekday() + 1 - profile.week_start) % 7)
        else:
            day = today if relative == "today" else today - timedelta(days=1)
    else:
        month, number = _MONTH_ALIASES[match["month"]], int(match["day"])
        year = int(match["year"] or (today.year - ((month, number) > (today.month, today.day))))
        if not match["year"] and (month, number) == (2, 29):
            while not calendar.isleap(year):
                year -= 1
        try:
            day = date(year, month, number)
        except ValueError:
            return None, "absolute_date_invalid", "Which calendar date did you mean?", profile
    start, end = 0, 1440
    if since_morning:
        starts = [minute for minute in _clock_candidates(match["start"]) if minute < 720]
        if len(starts) != 1:
            return None, "clock_period_ambiguous", "Which morning time did you mean?", profile
        start = starts[0]
    elif match["start"]:
        starts, ends = _clock_candidates(match["start"]), _clock_candidates(match["end"])
        if all(re.fullmatch(r"\d{2}:\d{2}", match[key]) for key in ("start", "end")):
            starts, ends = ([int(match[key][:2]) * 60 + int(match[key][3:])] if values else []
                            for key, values in (("start", starts), ("end", ends)))
        pairs = [(a, b) for a in starts for b in ends if b > a]
        # An evening clock followed by a morning clock can cross midnight.
        # Require an explicit evening start to disambiguate a reversed daytime range.
        if len(starts) == 1 or match["relative"] == "last night":
            pairs += [(a, b + 1440) for a in starts for b in ends if a >= 720 and b < 720]

        if not pairs:
            return None, "absolute_time_range_invalid", "What start and end times did you mean?", profile
        if len(starts) == len(ends) == 2:
            return None, "clock_period_ambiguous", "Did you mean AM or PM?", profile
        start, end = min(pairs, key=lambda pair: pair[1] - pair[0])
    elif match["relative"] == "last night":
        return None, "local_clock_incomplete", "Which start and end times did you mean last night?", profile
    if match["relative"] == "last night" and start < 720:
        day += timedelta(days=1)
    midnight = datetime.combine(day, datetime.min.time())
    endpoints = []
    for field, minutes in (("start", start), ("end", end)):
        if field == "end" and (since_morning or match["relative"] == "this week so far"):
            endpoints.append(now.astimezone(timezone.utc).replace(microsecond=0))
            continue
        wall = midnight + timedelta(minutes=minutes)
        instant, reason = _parse_utc_datetime(wall.isoformat(), profile)
        if reason == "local_datetime_ambiguous" and match[field + "_fold"]:
            instant = wall.replace(tzinfo=ZoneInfo(zone_name), fold=int(match[field + "_fold"] == "second")).astimezone(timezone.utc)
            reason = ""
        if reason:
            clock = wall.strftime("%I:%M %p").lstrip("0")
            prompt = (f"Did you mean the first or second {clock}?"
                      if reason == "local_datetime_ambiguous" else
                      f"{clock} is skipped by the clock change. What local time did you mean?")
            return None, reason, prompt, profile
        endpoints.append(instant)
    cutoff = now.astimezone(timezone.utc).replace(microsecond=0)
    if elapsed_only and endpoints[0] < cutoff < endpoints[1]:
        endpoints[1] = cutoff
    if since_morning and endpoints[0] > endpoints[1]:
        return None, "future_time_window_unsupported", "The requested start is after the request time.", profile
    if endpoints[0] >= endpoints[1]:
        return None, "absolute_time_range_invalid", "What start and end times did you mean?", profile
    if day > today or (match["start"] and endpoints[1] > now):
        return None, "future_time_window_unsupported", "What past interval did you mean?", profile
    zone = ZoneInfo(zone_name)
    labels = [stamp.astimezone(zone).strftime("%Y-%m-%d %H:%M %Z") for stamp in endpoints]
    explanation = f"{labels[0]} to {labels[1]} ({zone_name}, end exclusive)."
    return tuple(stamp.isoformat().replace("+00:00", "Z") for stamp in endpoints), "", explanation, profile


_PAIR_DAY_RE = re.compile(rf"\b{_CIVIL_DAY}", re.I)


def _pair_days(pair):
    # A shared day may introduce the question or follow the clock ranges.
    # Ignore quoted/literal calendar words using the same masking as intake.
    return list(_PAIR_DAY_RE.finditer(_mask_calendar_relative_literals(pair.string.lower())))


def _pair_interval(pair, prefix, day):
    fields = {**pair.groupdict(), **day.groupdict()}
    fields["zone"] = pair["zone"] or pair["first_zone"]
    for key in ("start", "end", "start_fold", "end_fold"):
        fields[key] = pair[prefix + key]
    return fields


def _comparison_windows(pair, day, now, profile):
    zones = {_REGION_ZONES.get(token, token).casefold() for token in (pair["first_zone"], pair["zone"]) if token}
    if len(zones) > 1:
        return (), "conflicting_timezones", "Which timezone should apply to both intervals?", profile
    bounds = []
    descriptions = []
    for prefix in ("", "other_"):
        fields = _pair_interval(pair, prefix, day)
        window, reason, detail, profile = _civil_window(fields, now, profile)
        if reason:
            return (), reason, f"For {fields['start']} to {fields['end']}, {detail[0].lower()}{detail[1:]}", profile
        bounds.append(window)
        descriptions.append(detail)
    if max(a for a, b in bounds) < min(b for a, b in bounds):
        return (), "overlapping_time_windows", "Which two disjoint intervals should I compare?", profile
    return tuple(bounds), "", " ".join(descriptions), profile


def _clarify_comparison(question, reply, pair, before, now, profile):
    """Update the unresolved calendar detail while preserving both clock ranges."""
    if before.reason in {"time_of_day_unsupported", "absolute_date_invalid", "conflicting_calendar_days"} and re.fullmatch(_CIVIL_DAY, reply):
        days = _pair_days(pair)
        changed = question
        # Only remove calendar tokens the resolver identified. In "Monday
        # or Tuesday" style alternatives the intervening connector belongs
        # to that choice too. Keep every source, measure and output clause.
        for previous, day in reversed(list(zip(days, days[1:]))):
            gap = question[previous.end():day.start()]
            start = previous.end() if re.fullmatch(r"\s*(?:,|or|and|versus|vs\.?)\s*", gap, re.I) else day.start()
            changed = changed[:start] + changed[day.end():]
        if days:
            start, end = days[0].span()
            changed = changed[:start] + reply + changed[end:]
        else:
            changed = changed[:pair.start()] + reply + " " + changed[pair.start():]
    elif before.reason in {"unknown_timezone", "conflicting_timezones"} and reply and re.fullmatch(_CIVIL_ZONE, " " + reply):
        changed = question
        unknown = _trailing_zone_abbreviation(question, pair.group()) if not pair["zone"] else None
        if unknown:
            changed = changed[:pair.end()] + " " + reply + changed[unknown.end():]
        for key in ("zone", "first_zone"):
            if pair[key]:
                changed = changed[:pair.start(key)] + reply + changed[pair.end(key):]
    elif before.reason in {"clock_period_ambiguous", "local_datetime_ambiguous", "local_datetime_nonexistent"}:
        for prefix in ("", "other_"):
            interval = _pair_interval(pair, prefix, _pair_days(pair)[0])
            _, reason, detail, _ = _civil_window(interval, now, profile)
            if reason:
                break
        if reason == "clock_period_ambiguous" and reply in {"am", "pm"}:
            pos = pair.end(prefix + "end")
            changed = question[:pos] + " " + reply + question[pos:]
        elif (reason == "local_datetime_ambiguous" and reply in {"first", "second", "the first", "the second"}
              or reason == "local_datetime_nonexistent" and re.fullmatch(_CIVIL_CLOCK, reply)):
            clock = re.search(r"(\d+:\d+ [AP]M)", detail)[1].lower()
            field = "start" if _clock_candidates(clock)[0] in _clock_candidates(interval["start"]) else "end"
            lo, hi = pair.span(prefix + field)
            replacement = reply.split()[-1] + " " + question[lo:hi] if reason == "local_datetime_ambiguous" else reply
            changed = question[:lo] + replacement + question[hi:]
        else:
            return None
    else:
        return None
    result = infer_time_window_details(changed, now=now, profile=profile)
    if result.supported and result.windows:
        anchored = freeze_civil_date(changed, result.earliest, result.timezone_name)
        return anchored, result
    # A second clock (or its zone) may still need a separate answer. Only
    # advance the pending turn when the analyst resolved the previous detail.
    if changed != question and (before.reason, before.explanation) != (result.reason, result.explanation):
        return changed, result
    return None


def freeze_civil_date(question, earliest, timezone_name):
    """Keep a server-resolved local day stable when a later reply is replayed."""
    pair = _CIVIL_PAIR_RE.search(question)
    if pair:
        days = _pair_days(pair)
        day_match = days[0] if len(days) == 1 else None
    else:
        civil = _civil_day_match(question.lower())
        day_match = _PAIR_DAY_RE.match(question, civil.start()) if civil else None
    if not day_match:
        return question
    day = datetime.fromisoformat(earliest.replace("Z", "+00:00")).astimezone(ZoneInfo(timezone_name))
    fixed = f"on {calendar.month_name[day.month]} {day.day}, {day.year}"
    if day_match.start() == 0:
        fixed = fixed[:1].upper() + fixed[1:]
    return question[:day_match.start()] + fixed + question[day_match.end():]


def clarify_civil_window(question: str, response: str, *, now: datetime, timezone_name: str):
    """Apply a short clock clarification to its original, anchored date."""
    civil = _civil_day_match(question.lower()) or _clock_without_day(question.lower())
    pair = _CIVIL_PAIR_RE.search(question.lower())
    if not (civil or pair):
        return None
    profile = TimeSemanticsProfile(timezone_name=timezone_name)
    before = infer_time_window_details(question, now=now, profile=profile)
    if before.supported or before.semantic_kind != "local_calendar":
        return None
    reply = response.strip().lower().rstrip(".!?")
    if pair:
        return _clarify_comparison(question, reply, pair, before, now, profile)
    phrase = civil.group()
    start = civil["start"]
    if before.reason == "time_of_day_unsupported" and re.fullmatch(_CIVIL_DAY, reply):
        phrase = reply + " " + phrase
    elif before.reason == "unknown_timezone":
        unknown = None if civil["zone"] else _trailing_zone_abbreviation(question, civil.group())
        if not civil["zone"] and not unknown:
            return None
        zone_start = civil.start("zone") - civil.start() if civil["zone"] else len(phrase) + 1
        if not re.fullmatch(_CIVIL_ZONE, " " + reply) or not reply:
            return None
        phrase = phrase[:zone_start].rstrip() + " " + reply
        if unknown:
            question = question[:civil.end()] + question[unknown.end():]
    elif before.reason == "clock_period_ambiguous" and reply in {"am", "pm"}:
        # The period fixes the end, with the nearest preceding possible start.
        phrase = phrase[:civil.end("end")-civil.start()] + " " + reply + phrase[civil.end("end")-civil.start():]
    elif ((before.reason == "local_datetime_ambiguous" and reply in {"first", "second", "the first", "the second"})
          or (before.reason == "local_datetime_nonexistent" and re.fullmatch(_CIVIL_CLOCK, reply))):
        clock = re.search(r"(\d+:\d+ [AP]M)", before.explanation)[1].lower()
        minutes = _clock_candidates(clock)[0]
        field = "start" if minutes in _clock_candidates(start) else "end"
        offset = civil.start(field) - civil.start()
        if before.reason == "local_datetime_ambiguous":
            phrase = phrase[:offset] + reply.split()[-1] + " " + phrase[offset:]
        else:
            phrase = phrase[:offset] + reply + phrase[offset + len(civil[field]):]
    else:
        interval = re.fullmatch(rf"(?:from |between )?({_CIVIL_CLOCK})\s+(?:to|and|till|until)\s+({_CIVIL_CLOCK})", reply)
        if not interval:
            return None
        replacement = f"from {interval[1]} to {interval[2]}"
        if civil["link"]:
            phrase = (phrase[:civil.start("link")-civil.start()] + replacement
                      + phrase[civil.end("end")-civil.start():])
        else:
            day_end = _PAIR_DAY_RE.match(phrase).end()
            phrase = phrase[:day_end] + " " + replacement + phrase[day_end:]
    rewritten = question[:civil.start()] + phrase + question[civil.end():]
    result = infer_time_window_details(rewritten, now=now, profile=profile)
    if not result.supported:
        return None
    # Freeze the day of the original request even if the reply arrives after
    # midnight or after a year boundary.
    stamp = datetime.fromisoformat(result.earliest.replace("Z", "+00:00"))
    day = stamp.astimezone(ZoneInfo(result.timezone_name))
    fixed = f"on {calendar.month_name[day.month]} {day.day}, {day.year} "
    resolved = _civil_day_match(phrase)
    if resolved is None:
        return None
    suffix = phrase[resolved.start("link"):] if resolved["link"] else phrase[resolved.start("zone"):]
    return (question[:civil.start()] + fixed + suffix
            + question[civil.end():], result)


_APPROXIMATE_TIME_RE = re.compile(
    r"\b(?:about|approximately|approx\.?|around|roughly|circa)\s+"
    r"(?:\d+|[a-z-]+)\s+(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?)\b",
    re.IGNORECASE,
)
_BUSINESS_DAY_RE = re.compile(
    r"\b(?:business|working|trading)\s+days?\b|\bholidays?\b",
    re.IGNORECASE,
)
_FISCAL_TIME_RE = re.compile(
    r"\b(?:fy\s*\d{4}|fiscal\s+(?:year|quarter|q[1-4]))\b",
    re.IGNORECASE,
)
_FISCAL_YEAR_RE = re.compile(r"\bfy\s*(\d{4})\b", re.IGNORECASE)
_FISCAL_QUARTER_RE = re.compile(
    r"\b(?:fiscal\s+)?q([1-4])(?:\s+(?:of\s+)?fy\s*(\d{4}))?\b",
    re.IGNORECASE,
)


def _parse_cardinal_words(value: str) -> int | None:
    tokens = [
        item
        for item in re.split(r"[\s-]+", str(value).strip().casefold())
        if item and item != "and"
    ]
    if not tokens:
        return None
    total = 0
    current = 0
    for token in tokens:
        if token in _CARDINAL_SMALL:
            current += _CARDINAL_SMALL[token]
        elif token in _CARDINAL_TENS:
            current += _CARDINAL_TENS[token]
        elif token == "hundred" and 1 <= current <= 9:
            current *= 100
        elif token == "thousand" and 1 <= current <= 1000:
            total += current * 1000
            current = 0
        else:
            return None
    result = total + current
    return result if 0 <= result <= 1000 else None


def _normalize_enterprise_time_language(
    q: str,
) -> tuple[str, tuple[str, ...]]:
    """Normalize bounded word-number durations without touching ordinary text."""
    notes: list[str] = []

    def replace_duration(match: re.Match[str]) -> str:
        prefix = q[max(0, match.start() - 40) : match.start()]
        suffix = q[match.end() : match.end() + 12]
        if not (
            re.search(
                r"(?:last|past|previous|prior|recent|preceding|since|from)\s+$",
                prefix,
            )
            or re.match(r"\s+ago\b", suffix)
        ):
            return match.group(0)
        amount = _parse_cardinal_words(match.group("number"))
        if amount is None:
            return match.group(0)
        original = match.group("number").strip()
        notes.append(f"word_number:{original}->{amount}")
        return f"{amount} {match.group('unit')}"

    return _WORD_DURATION_RE.sub(replace_duration, q), tuple(notes)


def _edit_distance(left: str, right: str, *, limit: int = 1) -> int:
    """Return a bounded Levenshtein distance for conservative month correction."""
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    previous = list(range(len(right) + 1))
    for row, lchar in enumerate(left, start=1):
        current = [row]
        for column, rchar in enumerate(right, start=1):
            current.append(
                min(
                    current[-1] + 1,
                    previous[column] + 1,
                    previous[column - 1] + (lchar != rchar),
                )
            )
        if min(current) > limit:
            return limit + 1
        previous = current
    return previous[-1]


def _month_number(token: str) -> tuple[int | None, str]:
    raw = str(token).strip().casefold()
    if raw in _MONTH_ALIASES:
        number = _MONTH_ALIASES[raw]
        return number, "" if raw == _MONTH_NAMES[number - 1] else (
            f"month_alias:{raw}->{_MONTH_NAMES[number - 1]}"
        )
    if len(raw) < 5:
        return None, ""
    candidates = [
        (index + 1, name)
        for index, name in enumerate(_MONTH_NAMES)
        if _edit_distance(raw, name, limit=1) <= 1
    ]
    if len(candidates) != 1:
        return None, ""
    number, name = candidates[0]
    return number, f"month_typo:{raw}->{name}"


def _parse_day_token(token: str) -> int | None:
    raw = str(token).strip().casefold()
    if raw in _ORDINAL_DAYS:
        return _ORDINAL_DAYS[raw]
    match = re.fullmatch(r"(\d{1,2})(?:st|nd|rd|th)?", raw)
    if not match:
        return None
    value = int(match.group(1))
    return value if 1 <= value <= 31 else None


def _profile_now(
    profile: TimeSemanticsProfile,
    now: datetime | None,
) -> datetime:
    zone = ZoneInfo(profile.timezone_name)
    if now is None:
        from investigation_checkpoint import current_run
        run = current_run()
        anchor = getattr(run, "execution_anchor", None)
        if anchor is not None:
            now = datetime.fromtimestamp(anchor, timezone.utc)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=zone)
    return current.astimezone(zone)


def _window_extends_into_future(
    window: tuple[str, str],
    *,
    now: datetime,
) -> bool:
    earliest, latest = window
    current_utc = now.astimezone(timezone.utc)
    for value, is_latest in ((earliest, False), (latest, True)):
        if value in {"0", "now"} or value.startswith(("-", "@")):
            continue
        try:
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                boundary = date.fromisoformat(value)
                allowed = now.date() + (timedelta(days=1) if is_latest else timedelta())
                if boundary > allowed:
                    return True
            elif value.endswith("Z"):
                boundary_time = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if boundary_time > current_utc:
                    return True
            elif re.fullmatch(r"\d+(?:\.\d+)?", value):
                if float(value) > current_utc.timestamp():
                    return True
        except ValueError:
            continue
    return False


def _year_from_qualifier(value: str, current_year: int) -> int | None:
    raw = str(value).strip().casefold()
    if re.fullmatch(r"\d{4}", raw):
        year = int(raw)
        return year if 1970 <= year <= 9998 else None
    if raw in {"last year", "previous year", "prior year"}:
        return current_year - 1
    if raw in {"this year", "current year"}:
        return current_year
    return None


def _month_bounds(year: int, month: int) -> tuple[date, date]:
    start = date(year, month, 1)
    end = date(year + 1, 1, 1) if month == 12 else date(year, month + 1, 1)
    return start, end


def _add_months(value: date, months: int) -> date:
    absolute = value.year * 12 + value.month - 1 + months
    year, month_index = divmod(absolute, 12)
    month = month_index + 1
    return date(year, month, min(value.day, calendar.monthrange(year, month)[1]))


def _relative_duration_unit_to_splunk(unit_word: str) -> str:
    normalized = str(unit_word).casefold()
    return _SPLUNK_TIME_UNIT.get(normalized, "d")


def _mask_calendar_relative_literals(q: str) -> str:
    """Hide quoted/assigned today-yesterday values from time-intent parsing."""
    masked = str(q)
    for pattern in (
        re.compile(r'"[^"\n]*"'),
        re.compile(r"(?<!\w)'[^'\n]*'(?!\w)"),
        re.compile(
            r"\b[A-Za-z_][A-Za-z0-9_.-]*\s*(?:=|:(?!\s+(?:today|yesterday)\s*,?\s+(?:did|do|does|was|were|what|how|which|find|show)\b))\s*"
            r"(?:today|yesterday|(?:this|current|previous|prior)\s+"
            r"(?:hour|day|week|month|quarter|year)|"
            r"(?:hour|day|week|month|quarter|year)\s+to\s+date|"
            r"(?:htd|dtd|wtd|mtd|qtd|ytd))\b"
        ),
        re.compile(
            r"\b(?:keyword|filename|field|identifier|id|version)\s+"
            r"(?:today|yesterday|(?:this|current|previous|prior)\s+"
            r"(?:hour|day|week|month|quarter|year)|"
            r"(?:hour|day|week|month|quarter|year)\s+to\s+date|"
            r"(?:htd|dtd|wtd|mtd|qtd|ytd))\b"
        ),
    ):
        masked = pattern.sub(lambda match: " " * len(match.group(0)), masked)
    return masked


_CALENDAR_ANCHOR_WINDOWS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\b(?:since|from)\s+(?:the\s+)?(?:start|beginning)\s+of\s+(?:the\s+)?hour\b"), "@h", "now"),
    (re.compile(r"\b(?:since|from)\s+(?:the\s+)?(?:start|beginning)\s+of\s+(?:the\s+)?day\b"), "@d", "now"),
    (re.compile(r"\b(?:since|from)\s+(?:the\s+)?(?:start|beginning)\s+of\s+(?:the\s+)?week\b"), "@w0", "now"),
    (re.compile(r"\b(?:since|from)\s+(?:the\s+)?(?:start|beginning)\s+of\s+(?:the\s+)?month\b"), "@mon", "now"),
    (re.compile(r"\b(?:since|from)\s+(?:the\s+)?(?:start|beginning)\s+of\s+(?:the\s+)?quarter\b"), "@q", "now"),
    (re.compile(r"\b(?:since|from)\s+(?:the\s+)?(?:start|beginning)\s+of\s+(?:the\s+)?year\b"), "@y", "now"),
    (re.compile(r"\b(?:since|from)\s+(?:today|this\s+day|current\s+day)\b"), "@d", "now"),
    (re.compile(r"\b(?:since|from)\s+yesterday\b"), "-1d@d", "now"),
    (re.compile(r"\bafter\s+yesterday\b"), "@d", "now"),
    (re.compile(r"\b(?:since|from)\s+(?:this|current)\s+week\b"), "@w0", "now"),
    (re.compile(r"\b(?:since|from)\s+(?:this|current)\s+month\b"), "@mon", "now"),
    (re.compile(r"\b(?:since|from)\s+(?:this|current)\s+quarter\b"), "@q", "now"),
    (re.compile(r"\b(?:since|from)\s+(?:this|current)\s+year\b"), "@y", "now"),
    (re.compile(r"\b(?:before|until)\s+today\b"), "0", "@d"),
    (re.compile(r"(?<!day )\bbefore\s+yesterday\b"), "0", "-1d@d"),
    (re.compile(r"\b(?:until|through)\s+yesterday\b"), "0", "@d"),
    (re.compile(r"\b(?:until|through)\s+today\b"), "0", "now"),
)


def _match_calendar_anchor_window(
    q: str,
) -> tuple[tuple[str, str] | None, str]:
    matches = [
        (earliest, latest)
        for pattern, earliest, latest in _CALENDAR_ANCHOR_WINDOWS
        if pattern.search(q)
    ]
    if not matches:
        return None, ""
    if len(set(matches)) > 1:
        return None, "conflicting_time_expressions"
    return matches[0], ""


def _match_calendar_relative_v1(
    q: str,
    profile: TimeSemanticsProfile | None = None,
) -> tuple[tuple[str, str] | None, str]:
    """Capture supported native Splunk calendar boundaries."""
    resolved_profile = profile or load_time_semantics_profile()
    masked = _mask_calendar_relative_literals(q)
    window, reason, matched_keys = match_named_time_window(masked)
    if reason:
        return None, reason
    anchored, anchor_reason = _match_calendar_anchor_window(masked)
    if anchor_reason:
        return None, anchor_reason
    if anchored is not None:
        return (
            anchored[0].replace("@w0", resolved_profile.week_snap),
            anchored[1].replace("@w0", resolved_profile.week_snap),
        ), ""
    if window is None:
        return None, ""
    if "day_before_yesterday" in matched_keys:
        return window, ""
    if _CALENDAR_RELATIVE_BOUNDARY_RE.search(masked):
        return None, "calendar_relative_time_unsupported"
    return (
        window[0].replace("@w0", resolved_profile.week_snap),
        window[1].replace("@w0", resolved_profile.week_snap),
    ), ""


def _match_named_calendar_window(
    q: str,
    *,
    profile: TimeSemanticsProfile,
    now: datetime,
) -> tuple[
    tuple[str, str] | None,
    str,
    str,
    str,
    tuple[str, ...],
    str,
]:
    """Resolve named months and named-month date ranges to concrete dates."""
    notes: list[str] = []
    range_match = _NAMED_DATE_RANGE_RE.search(q)
    if range_match:
        start_month, start_note = _month_number(range_match.group("start_month"))
        end_month_token = range_match.group("end_month") or range_match.group(
            "start_month"
        )
        end_month, end_note = _month_number(end_month_token)
        if start_month is None or end_month is None:
            return (
                None,
                "named_month_invalid",
                "absolute_date_range",
                range_match.group(0),
                (),
                "A named-month date range was recognized, but a month name was invalid.",
            )
        notes.extend(item for item in (start_note, end_note) if item)
        start_day = _parse_day_token(range_match.group("start_day"))
        end_day = _parse_day_token(range_match.group("end_day"))
        if start_day is None or end_day is None:
            return (
                None,
                "absolute_date_invalid",
                "absolute_date_range",
                range_match.group(0),
                tuple(dict.fromkeys(notes)),
                "A named-month date range contained an invalid day.",
            )
        start_year_text = range_match.group("start_year") or ""
        end_year_text = range_match.group("end_year") or ""
        shared_year = end_year_text or start_year_text
        start_year = _year_from_qualifier(
            start_year_text or shared_year, now.year
        )
        end_year = _year_from_qualifier(end_year_text or shared_year, now.year)
        if start_year is None and end_year is None:
            start_year = end_year = now.year
        elif start_year is None:
            start_year = end_year
        elif end_year is None:
            end_year = start_year
        assert start_year is not None and end_year is not None
        if end_month < start_month and not end_year_text:
            end_year += 1
        try:
            start = date(start_year, start_month, start_day)
            end = date(end_year, end_month, end_day)
        except ValueError:
            return (
                None,
                "absolute_date_invalid",
                "absolute_date_range",
                range_match.group(0),
                tuple(dict.fromkeys(notes)),
                "A named-month date range contained a day outside that month.",
            )
        if range_match.group("operator").casefold() in {"through", "until"}:
            end += timedelta(days=1)
            notes.append("inclusive_end:advanced_one_day")
        if start >= end:
            return (
                None,
                "absolute_time_range_invalid",
                "absolute_date_range",
                range_match.group(0),
                tuple(dict.fromkeys(notes)),
                "The requested start must be earlier than the exclusive end.",
            )
        if end > now.date() + timedelta(days=1):
            return (
                None,
                "future_time_window_unsupported",
                "absolute_date_range",
                range_match.group(0),
                tuple(dict.fromkeys(notes)),
                "The requested date range extends into the future.",
            )
        return (
            (start.isoformat(), end.isoformat()),
            "",
            "absolute_date_range",
            range_match.group(0),
            tuple(dict.fromkeys(notes)),
            "The natural-language end is exclusive; 'through' and 'until' advance it by one day.",
        )

    single_match = _NAMED_SINGLE_DAY_RE.search(q)
    if single_match:
        month, month_note = _month_number(single_match.group("month"))
        day = _parse_day_token(single_match.group("day"))
        year = _year_from_qualifier(single_match.group("year"), now.year)
        if month is None or day is None or year is None:
            return (
                None,
                "absolute_date_invalid",
                "absolute_day",
                single_match.group(0),
                tuple(item for item in (month_note,) if item),
                "The named calendar day could not be validated.",
            )
        try:
            start = date(year, month, day)
        except ValueError:
            return (
                None,
                "absolute_date_invalid",
                "absolute_day",
                single_match.group(0),
                tuple(item for item in (month_note,) if item),
                "The named calendar day does not exist.",
            )
        if start > now.date():
            return (
                None,
                "future_time_window_unsupported",
                "absolute_day",
                single_match.group(0),
                tuple(item for item in (month_note,) if item),
                "The requested day is in the future.",
            )
        return (
            (start.isoformat(), (start + timedelta(days=1)).isoformat()),
            "",
            "absolute_day",
            single_match.group(0),
            tuple(item for item in (month_note,) if item),
            "The named day resolves to a half-open one-day interval.",
        )

    match = _NAMED_MONTH_YEAR_RE.search(q)
    relative_match = _RELATIVE_NAMED_MONTH_RE.search(q)
    bare_match = _BARE_NAMED_MONTH_RE.search(q)
    phrase = ""
    year: int | None = None
    month: int | None = None
    if match:
        month, note = _month_number(match.group("month"))
        if month is None:
            return (None, "", "", "", (), "")
        if note:
            notes.append(note)
        year = _year_from_qualifier(match.group("year"), now.year)
        phrase = match.group(0)
    elif relative_match:
        month, note = _month_number(relative_match.group("month"))
        if month is None:
            return (None, "", "", "", (), "")
        if note:
            notes.append(note)
        relative = relative_match.group("relative").casefold()
        year = now.year - 1 if relative in {"last", "previous", "prior"} else now.year
        phrase = relative_match.group(0)
    elif bare_match:
        month, note = _month_number(bare_match.group("month"))
        if month is None:
            return (None, "", "", "", (), "")
        if note:
            notes.append(note)
        year = now.year
        phrase = bare_match.group(0)
        notes.append(f"implicit_year:{now.year}")
    if month is None or year is None:
        return (None, "", "", "", (), "")
    try:
        start, end = _month_bounds(year, month)
    except ValueError:
        return (
            None,
            "absolute_date_invalid",
            "named_month",
            phrase,
            tuple(notes),
            "The named month or year was invalid.",
        )
    if end > now.date() + timedelta(days=1):
        return (
            None,
            "future_time_window_unsupported",
            "named_month",
            phrase,
            tuple(notes),
            "The requested completed month extends into the future.",
        )
    return (
        (start.isoformat(), end.isoformat()),
        "",
        "named_month",
        phrase,
        tuple(notes),
        f"{calendar.month_name[month]} {year} resolves to the complete calendar month.",
    )


def _fiscal_year_start(
    label_year: int,
    profile: TimeSemanticsProfile,
) -> date:
    if profile.fiscal_year_start_month == 1:
        start_year = label_year
    elif profile.fiscal_year_label == "end":
        start_year = label_year - 1
    else:
        start_year = label_year
    return date(start_year, profile.fiscal_year_start_month, 1)


def _match_fiscal_window(
    q: str,
    *,
    profile: TimeSemanticsProfile,
    now: datetime,
) -> tuple[tuple[str, str] | None, str, str, str]:
    if not _FISCAL_TIME_RE.search(q):
        return None, "", "", ""
    if profile.timezone_source == "invalid_fallback":
        return (
            None,
            "FISCAL_CALENDAR_CONFIGURATION_REQUIRED",
            "fiscal",
            "Fiscal periods require a valid IANA timezone and fiscal-year policy.",
        )
    fy_match = _FISCAL_YEAR_RE.search(q)
    q_match = _FISCAL_QUARTER_RE.search(q)
    if "fiscal year to date" in q:
        start_year = now.year
        candidate = date(start_year, profile.fiscal_year_start_month, 1)
        if candidate > now.date():
            start_year -= 1
        return (
            (candidate.isoformat(), "now"),
            "",
            "fiscal_year_to_date",
            "Fiscal year to date runs from the configured fiscal-year boundary through now.",
        )
    fiscal_year = int(fy_match.group(1)) if fy_match else None
    if q_match and q_match.group(2):
        fiscal_year = int(q_match.group(2))
    if fiscal_year is None:
        return (
            None,
            "FISCAL_YEAR_REQUIRED",
            "fiscal",
            "Specify a four-digit fiscal year, for example 'fiscal Q2 FY2026'.",
        )
    start = _fiscal_year_start(fiscal_year, profile)
    if q_match:
        quarter = int(q_match.group(1))
        start = _add_months(start, (quarter - 1) * 3)
        end = _add_months(start, 3)
        kind = "fiscal_quarter"
    else:
        end = _add_months(start, 12)
        kind = "fiscal_year"
    if end > now.date() + timedelta(days=1):
        return (
            None,
            "future_time_window_unsupported",
            kind,
            "The requested fiscal period extends into the future.",
        )
    return (
        (start.isoformat(), end.isoformat()),
        "",
        kind,
        "The fiscal interval uses the configured start month and year-label policy.",
    )


def _unsupported_relative_duration_reason(
    q: str,
    profile: TimeSemanticsProfile | None = None,
) -> str:
    """Return an explicit V1 boundary failure before legacy time heuristics run."""
    if _APPROXIMATE_TIME_RE.search(q):
        return "approximate_time_unsupported"
    if _BUSINESS_DAY_RE.search(q):
        return "BUSINESS_CALENDAR_CONFIGURATION_REQUIRED"
    if _UNSUPPORTED_CALENDAR_TIME_RE.search(q):
        return "calendar_relative_time_unsupported"
    if _TIME_OF_DAY_RE.search(q) or _CALENDAR_SUBDAY_RE.search(q):
        return "time_of_day_unsupported"
    calendar, calendar_reason = _match_calendar_relative_v1(q, profile)
    if calendar_reason:
        return calendar_reason
    if _TIMEZONE_RE.search(q) and (
        _TIME_OF_DAY_RE.search(q)
        or _ABSOLUTE_DATE_RE.search(q)
        or calendar is not None
    ):
        return "timezone_time_unsupported"
    if _RELATIVE_DURATION_INVALID_RE.search(q):
        return "relative_duration_invalid"
    if _RELATIVE_DURATION_BEFORE_AFTER_RE.search(q):
        return "relative_before_after_unsupported"
    if _RELATIVE_DURATION_FUTURE_RE.search(q):
        return "future_time_window_unsupported"
    return ""


def _unsupported_absolute_date_language_reason(q: str) -> str:
    """Reject explicit non-ISO/named date language outside Absolute Time V1."""
    if _UNSUPPORTED_NAMED_DATE_RE.search(q):
        return "absolute_time_expression_unsupported"
    if _UNSUPPORTED_RELATIVE_WEEKDAY_RE.search(q):
        return "calendar_relative_time_unsupported"
    return ""


_RELATIVE_DURATION_LIMITS = {
    "s": 31_536_000,
    "m": 525_600,
    "h": 87_600,
    "d": 3_650,
    "w": 520,
    "mon": 120,
    "q": 40,
    "y": 10,
}


def _match_relative_duration_v1(
    q: str,
    profile: TimeSemanticsProfile | None = None,
) -> tuple[tuple[str, str] | None, str]:
    """Capture rolling durations, historical unit buckets, and bare units."""
    resolved_profile = profile or load_time_semantics_profile()
    matches: list[tuple[str, str]] = []
    for match in _RELATIVE_DURATION_RE.finditer(q):
        introducer = match.group(1).casefold()
        raw_amount = match.group(2)
        raw_unit = match.group(3)
        unit = _relative_duration_unit_to_splunk(raw_unit)
        if raw_amount is None:
            # Previous/prior singular periods are completed calendar windows
            # and are resolved by the named catalog, not as rolling durations.
            if introducer in {"previous", "prior"}:
                continue
            if raw_unit.casefold().endswith("s"):
                return None, "relative_duration_invalid"
            amount = 1
        elif "half" in raw_amount:
            if unit not in _HALF_UNITS:
                return None, "fractional_duration_unsupported"
            if raw_unit.endswith("s"):
                return None, "relative_duration_invalid"
            amount, unit = _HALF_UNITS[unit]
        else:
            try:
                amount = int(raw_amount)
            except ValueError:
                return None, "relative_duration_invalid"
            if amount <= 0:
                return None, "relative_duration_invalid"
        if amount > _RELATIVE_DURATION_LIMITS[unit]:
            return None, "time_window_exceeds_maximum"
        matches.append((f"-{amount}{unit}", "now"))

    for match in _RELATIVE_DURATION_AGO_RE.finditer(q):
        since_prefix, raw_amount, raw_unit = match.groups()
        amount = int(raw_amount)
        if amount <= 0:
            return None, "relative_duration_invalid"
        unit = _relative_duration_unit_to_splunk(raw_unit)
        if amount > _RELATIVE_DURATION_LIMITS[unit]:
            return None, "time_window_exceeds_maximum"
        if since_prefix:
            matches.append((f"-{amount}{unit}", "now"))
            continue
        latest_amount = amount - 1
        snap = resolved_profile.week_snap if unit == "w" else f"@{unit}"
        latest = f"-{latest_amount}{unit}{snap}" if latest_amount else snap
        matches.append((f"-{amount}{unit}{snap}", latest))

    if not matches:
        bare = _BARE_CALENDAR_UNIT_RE.search(q)
        if bare:
            unit_word = bare.group(1)
            if unit_word.casefold().endswith("s"):
                return None, "relative_duration_invalid"
            matches.append((f"-1{_relative_duration_unit_to_splunk(unit_word)}", "now"))

    if not matches:
        return None, ""
    distinct = {item[0] for item in matches}
    if len(distinct) > 1:
        return None, "multiple_relative_time_windows_unsupported"
    return matches[0], ""


def _parse_absolute_date(
    value: str,
    profile: TimeSemanticsProfile | None = None,
) -> date | None:
    token = str(value or "").strip()
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", token):
            return date.fromisoformat(token)
        match = re.fullmatch(r"(\d{1,2})/(\d{1,2})/(\d{4})", token)
        if match:
            first, second, year = (int(item) for item in match.groups())
            order = (profile or load_time_semantics_profile()).date_order
            month, day = (first, second) if order == "MDY" else (second, first)
            return date(year, month, day)
    except ValueError:
        return None
    return None


def _canonical_absolute_date(
    value: str,
    profile: TimeSemanticsProfile | None = None,
) -> str:
    parsed = _parse_absolute_date(value, profile)
    return parsed.isoformat() if parsed is not None else ""


def _parse_utc_datetime(
    value: str,
    profile: TimeSemanticsProfile | None = None,
) -> tuple[datetime | None, str]:
    """Normalize RFC3339 or unambiguous configured local wall time to UTC."""
    token = str(value or "").strip()
    if not _UTC_DATETIME_RE.fullmatch(token):
        return None, "utc_datetime_format_unsupported"
    try:
        if token.upper().endswith("Z"):
            return (
                datetime.fromisoformat(token[:-1]).replace(tzinfo=timezone.utc),
                "",
            )
        if re.search(r"[+-]\d{2}:\d{2}$", token):
            parsed = datetime.fromisoformat(token)
            return parsed.astimezone(timezone.utc), ""
        resolved_profile = profile or load_time_semantics_profile()
        zone = ZoneInfo(resolved_profile.timezone_name)
        wall = datetime.fromisoformat(token)
        valid: list[datetime] = []
        for fold in (0, 1):
            aware = wall.replace(tzinfo=zone, fold=fold)
            utc_value = aware.astimezone(timezone.utc)
            if utc_value.astimezone(zone).replace(tzinfo=None) == wall:
                valid.append(utc_value)
        distinct = {item.isoformat() for item in valid}
        if not distinct:
            return None, "local_datetime_nonexistent"
        if len(distinct) > 1:
            return None, "local_datetime_ambiguous"
        return valid[0], ""
    except ValueError:
        return None, "utc_datetime_invalid"


def _utc_datetime_form_reason(value: str) -> str:
    """Classify a range endpoint that is not supported datetime grammar."""
    token = str(value or "").strip()
    if re.search(
        r"\b(?:utc|gmt|est|edt|cst|cdt|mst|mdt|pst|pdt)\b$",
        token,
        re.I,
    ):
        return "utc_datetime_timezone_unsupported"
    return "utc_datetime_format_unsupported"


def _match_utc_datetime_range(
    q: str,
    profile: TimeSemanticsProfile | None = None,
) -> tuple[tuple[str, str] | None, str]:
    """Capture one supported datetime range or one-sided boundary exactly."""
    q = re.sub(r"\b(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)\s+UTC\b",
               lambda m: m.group(1) + "T" + m.group(2) + "Z", q, flags=re.I)
    range_matches = list(_DATETIME_RANGE_INTENT_RE.finditer(q))
    one_sided_matches = list(_DATETIME_ONE_SIDED_INTENT_RE.finditer(q))
    if range_matches and one_sided_matches:
        return None, "conflicting_time_expressions"
    if len(range_matches) > 1:
        return None, "multiple_utc_datetime_ranges_unsupported"
    if len(one_sided_matches) > 1:
        return None, "multiple_utc_datetime_boundaries_unsupported"
    if range_matches:
        match = range_matches[0]
        prefix = "between" if match.group("between_start") else "from"
        raw_start = match.group(prefix + "_start").rstrip(".")
        raw_end = match.group(prefix + "_end").rstrip(".")
        start_kind = match.group(prefix + "_start_kind") or "inclusive"
        end_kind = match.group(prefix + "_end_kind") or "exclusive"
        if not _UTC_DATETIME_RE.fullmatch(raw_start):
            return None, _utc_datetime_form_reason(raw_start)
        if not _UTC_DATETIME_RE.fullmatch(raw_end):
            return None, _utc_datetime_form_reason(raw_end)
        start, start_reason = _parse_utc_datetime(raw_start, profile)
        end, end_reason = _parse_utc_datetime(raw_end, profile)
        if start is None or end is None:
            return None, start_reason or end_reason or "utc_datetime_invalid"
        if start > end or (start == end and (start_kind != "inclusive" or end_kind != "inclusive")):
            return None, "absolute_time_range_invalid"
        # The deployed MCP/Splunk boundary rounds very small epoch offsets.
        # Never substitute +1 second or nextafter for a requested strict lower
        # or inclusive upper instant: either would change the event set.
        if start_kind != "inclusive" or end_kind != "exclusive":
            return None, "endpoint_precision_unsupported"
        if start.microsecond or end.microsecond:
            return None, "subsecond_time_precision_unsupported"
        return (start.isoformat().replace("+00:00", "Z"),
                end.isoformat().replace("+00:00", "Z")), ""
    if one_sided_matches:
        operator, raw_boundary, annotation = one_sided_matches[0].groups()
        raw_boundary = raw_boundary.rstrip(".")
        if not _UTC_DATETIME_RE.fullmatch(raw_boundary):
            return None, _utc_datetime_form_reason(raw_boundary)
        boundary, boundary_reason = _parse_utc_datetime(raw_boundary, profile)
        if boundary is None:
            return None, boundary_reason or "utc_datetime_invalid"
        if boundary.microsecond:
            return None, "subsecond_time_precision_unsupported"
        canonical = boundary.strftime("%Y-%m-%dT%H:%M:%SZ")
        if (operator == "since" and annotation == "exclusive") or (operator in {"before", "until"} and annotation == "inclusive"):
            return None, "endpoint_precision_unsupported"
        if operator == "after":
            # Date-only ``after`` advances to the next full day.  At instant
            # precision that would require an unsafe +1 second approximation,
            # so retain fail-closed behavior rather than weaken exclusivity.
            return None, "absolute_time_of_day_unsupported"
        if operator == "since":
            return (canonical, "now"), ""
        # Existing date-only before/until both use the supplied upper search
        # boundary.  Reuse that convention without arithmetic.
        return ("0", canonical), ""
    if _DATETIME_EXPLICIT_INTENT_RE.search(q):
        return None, "absolute_time_of_day_unsupported"
    return None, ""


def _unsupported_comparative_time_reason(q: str) -> str:
    if re.search(
        r"\b(?:day|week|month|quarter|year)[ -]over[ -](?:day|week|month|quarter|year)\b",
        q,
    ):
        return "comparative_period_unsupported"
    if (
        re.search(r"\b(?:today|yesterday)\b", q)
        and re.search(r"\b(?:versus|vs\.?)\b", q)
        and len(re.findall(r"\b(?:today|yesterday)\b", q)) >= 2
    ):
        return "comparative_period_unsupported"
    if (
        re.search(r"\bcompare(?:d)?\b", q)
        and re.search(r"\b(?:with|to|versus|vs\.?|against)\b", q)
        and re.search(
            r"\b(?:today|yesterday|week|month|quarter|year|period|previous|prior)\b",
            q,
        )
    ):
        return "comparative_period_unsupported"
    if (
        len(_ABSOLUTE_DATE_RE.findall(q)) >= 2
        and re.search(r"\bcompare(?:d)?\b", q)
    ):
        return "comparative_period_unsupported"
    return ""


def _match_absolute_window(
    q: str,
    profile: TimeSemanticsProfile | None = None,
) -> tuple[tuple[str, str] | None, str]:
    """Parse bounded date-only intent; return a stable unsupported reason on failure."""
    date_tokens = _ABSOLUTE_DATE_RE.findall(q)
    if not date_tokens:
        return None, ""
    if _ABSOLUTE_AROUND_RE.search(q):
        return None, "absolute_time_expression_unsupported"
    has_time_context = bool(
        _ABSOLUTE_RANGE_RE.search(q)
        or _ABSOLUTE_START_RE.search(q)
        or _ABSOLUTE_END_RE.search(q)
        or any(
            _ABSOLUTE_DATE_RE.fullmatch(match.group(1).strip().rstrip(".!?"))
            for match in _SPLUNK_LITERAL_RE.finditer(q)
        )
        or re.search(
            rf"\b(?:since|after|before|until|on|during|date|as\s+of)\s+"
            rf"(?:the\s+)?{_ABSOLUTE_DATE_TOKEN}",
            q,
        )
    )
    if not has_time_context:
        # Date-shaped identifiers are legal values in other semantic domains;
        # syntax alone must not steal them as analyst time intent.
        return None, ""
    if re.search(
        rf"{_ABSOLUTE_DATE_TOKEN}(?:[tT]|\s+)\d{{1,2}}:\d{{2}}",
        q,
    ) and not (
        _DATETIME_RANGE_INTENT_RE.search(q)
        or _DATETIME_ONE_SIDED_INTENT_RE.search(q)
    ):
        return None, "absolute_time_of_day_unsupported"
    if re.search(r"\b(?:utc|gmt|est|edt|cst|cdt|mst|mdt|pst|pdt)\b", q):
        return None, "absolute_time_of_day_unsupported"
    if any(_parse_absolute_date(token, profile) is None for token in date_tokens):
        return None, "absolute_date_invalid"

    single_day_matches = _ABSOLUTE_SINGLE_DAY_RE.findall(q)
    if single_day_matches:
        # A day interval is a distinct analyst requirement, never a shortcut
        # for an overlapping range or rolling duration.  Do not select one
        # date when the text contains several explicit boundaries.
        if len({_canonical_absolute_date(token, profile) for token in single_day_matches}) != 1:
            return None, "multiple_absolute_time_windows_unsupported"
        if (
            _ABSOLUTE_RANGE_RE.search(q)
            or _ABSOLUTE_START_RE.search(q)
            or _ABSOLUTE_END_RE.search(q)
            or _SPLUNK_LITERAL_RE.search(q)
        ):
            return None, "conflicting_time_expressions"
        start = _parse_absolute_date(single_day_matches[0], profile)
        if start is None:
            return None, "absolute_date_invalid"
        try:
            end = start + timedelta(days=1)
        except OverflowError:
            return None, "absolute_time_range_invalid"
        return (start.isoformat(), end.isoformat()), ""

    range_match = _ABSOLUTE_RANGE_RE.search(q)
    if range_match:
        raw_start, raw_end = (
            (range_match.group(1), range_match.group(2))
            if range_match.group(1)
            else (range_match.group(3), range_match.group(4))
        )
        start = _parse_absolute_date(raw_start, profile)
        end = _parse_absolute_date(raw_end, profile)
        if start is None or end is None:
            return None, "absolute_date_invalid"
        if re.search(
            rf"\bfrom\s+{re.escape(raw_start)}\s+(?:through|until)\s+",
            q,
        ):
            end += timedelta(days=1)
        if start >= end:
            return None, "absolute_time_range_invalid"
        return (start.isoformat(), end.isoformat()), ""

    start_match = _ABSOLUTE_START_RE.search(q)
    if start_match:
        boundary = _parse_absolute_date(start_match.group(2), profile)
        if boundary is None:
            return None, "absolute_date_invalid"
        if start_match.group(1) == "after":
            try:
                boundary += timedelta(days=1)
            except OverflowError:
                return None, "absolute_time_range_invalid"
        return (boundary.isoformat(), "now"), ""

    end_match = _ABSOLUTE_END_RE.search(q)
    if end_match:
        boundary = _canonical_absolute_date(end_match.group(2), profile)
        if not boundary:
            return None, "absolute_date_invalid"
        return ("0", boundary), ""

    absolute_assignments: dict[str, str] = {}
    for match in _SPLUNK_LITERAL_RE.finditer(q):
        key = match.group(0).split("=")[0].split(":")[0].strip().lower()
        raw_value = match.group(1).strip().rstrip(".!?")
        if not _ABSOLUTE_DATE_RE.fullmatch(raw_value):
            continue
        canonical = _canonical_absolute_date(raw_value, profile)
        if not canonical:
            return None, "absolute_date_invalid"
        absolute_assignments["earliest" if key.startswith("earliest") else "latest"] = canonical
    if absolute_assignments:
        earliest = absolute_assignments.get("earliest", "0")
        latest = absolute_assignments.get("latest", "now")
        if earliest not in {"0"} and latest != "now" and earliest >= latest:
            return None, "absolute_time_range_invalid"
        return (earliest, latest), ""

    return None, "absolute_time_expression_unsupported"

_WEEKDAY_TO_SPLUNK: dict[str, str] = {
    "sunday": "@w0",
    "monday": "@w1",
    "tuesday": "@w2",
    "wednesday": "@w3",
    "thursday": "@w4",
    "friday": "@w5",
    "saturday": "@w6",
}

# Longer phrases first when scanning substring maps.
_NAMED_BOUNDED_WINDOWS: tuple[tuple[str, str, str], ...] = (
    ("day before yesterday", "-2d@d", "-1d@d"),
    ("last 24 hours", "-24h", "now"),
    ("past 24 hours", "-24h", "now"),
    ("previous 24 hours", "-24h", "now"),
    ("last 48 hours", "-48h", "now"),
    ("last 72 hours", "-72h", "now"),
    ("last 90 days", "-90d", "now"),
    ("past 90 days", "-90d", "now"),
    ("last 30 days", "-30d", "now"),
    ("past 30 days", "-30d", "now"),
    ("last 60 days", "-60d", "now"),
    ("last 12 months", "-12mon", "now"),
    ("last 6 months", "-6mon", "now"),
    ("last 3 months", "-3mon", "now"),
    ("year to date", "@y", "now"),
    ("month to date", "@mon", "now"),
    ("quarter to date", "@q", "now"),
    ("so far today", "@d", "now"),
    ("today so far", "@d", "now"),
    ("this morning", "@d", "now"),
    ("this afternoon", "@d", "now"),
    ("this evening", "@d", "now"),
    ("over the weekend", "-2d@w6", "@w0"),
    ("during the weekend", "-2d@w6", "@w0"),
    ("business hours today", "@d+9h", "@d+17h"),
    ("after hours today", "@d+17h", "now"),
    ("previous hour", "-1h", "now"),
    ("past hour", "-1h", "now"),
    ("last hour", "-1h", "now"),
    ("previous day", "-1d", "now"),
    ("past day", "-1d", "now"),
    ("last day", "-1d", "now"),
    ("previous week", "-7d@w0", "@w0"),
    ("previous calendar week", "-7d@w0", "@w0"),
    ("prior week", "-7d@w0", "@w0"),
    ("past week", "-7d", "now"),
    ("last week", "-7d", "now"),
    ("previous month", "-1mon@mon", "@mon"),
    ("prior month", "-1mon@mon", "@mon"),
    ("past month", "-1mon", "now"),
    ("last month", "-1mon", "now"),
    ("previous quarter", "-1q@q", "@q"),
    ("prior quarter", "-1q@q", "@q"),
    ("past quarter", "-1q", "now"),
    ("last quarter", "-1q", "now"),
    ("previous year", "-1y@y", "@y"),
    ("prior year", "-1y@y", "@y"),
    ("past year", "-1y", "now"),
    ("last year", "-1y", "now"),
    ("this week", "@w0", "now"),
    ("this month", "@mon", "now"),
    ("this quarter", "@q", "now"),
    ("this year", "@y", "now"),
    ("yesterday", "-1d@d", "@d"),
    ("today", "@d", "now"),
    ("ytd", "@y", "now"),
    ("mtd", "@mon", "now"),
    ("qtd", "@q", "now"),
)

_ALL_TIME_PHRASES: tuple[str, ...] = (
    "all time",
    "all-time",
    "all available time",
    "all available history",
    "all indexed time",
    "all indexed data",
    "all retained data",
    "all retention",
    "full botsv3 dataset",
    "entire botsv3 dataset",
    "at any point ever",
    "at any point",
    "any point ever",
    "at any time ever",
    "at any time",
    "any time ever",
    "entire history",
    "whole history",
    "all history",
    "full history",
    "complete history",
    "maximum history",
    "max history",
    "full retention",
    "maximum lookback",
    "max lookback",
    "as far back as",
    "since the beginning",
    "since beginning",
    "from the beginning",
    "from beginning",
    "over all time",
    "across all time",
    "throughout history",
    "historically",
    "ever recorded",
    "ever logged",
    "ever observed",
    "ever seen",
)


def _splunk_relative(count: int, unit_word: str) -> str:
    unit = _SPLUNK_TIME_UNIT.get(unit_word.lower(), "d")
    return f"-{max(1, int(count))}{unit}"


def _match_relative_count_window(q: str) -> tuple[str, str] | None:
    for pattern in (_RELATIVE_COUNT_RE, _AGO_COUNT_RE):
        match = pattern.search(q)
        if not match:
            continue
        count = int(match.group(1))
        unit_word = match.group(2)
        return _splunk_relative(count, unit_word), "now"
    since_ago = _SINCE_AGO_RE.search(q)
    if since_ago:
        count = int(since_ago.group(1))
        unit_word = since_ago.group(2)
        return _splunk_relative(count, unit_word), "now"
    return None


def _match_named_window(q: str) -> tuple[str, str] | None:
    for phrase, earliest, latest in _NAMED_BOUNDED_WINDOWS:
        if phrase in q:
            return earliest, latest
    return None


_BARE_UNIT_WINDOW_RE = re.compile(
    r"\b(?:in|during|over|within|for|across)\s+the\s+"
    r"(hour|day|week|month|quarter|year)\b(?!\s+of\b)"
)


def _match_bare_unit_window(q: str) -> tuple[str, str] | None:
    """Catch lenient phrasing that drops an explicit last/past/previous qualifier.

    Analysts frequently drop the qualifier in casual phrasing -- "which indexes
    have data in the month?" is meant as "in the last month", not "give me
    whatever the system feels like defaulting to". Time is load-bearing for
    query correctness, so a single trailing window of the named unit is a far
    better inference than silently falling back to the generic
    DEFAULT_UNBOUNDED_EARLIEST. This is intentionally the lowest-priority
    matcher: it only runs after every more specific matcher (explicit counts,
    since/until anchors, and named windows like "last month") has already
    failed, so it never overrides a question that stated its window precisely.
    The "month of <name>" phrasing is excluded because it signals an absolute
    calendar month, not a relative trailing window -- that's a different (and
    still unhandled) parsing case, so we deliberately don't guess there.
    """
    match = _BARE_UNIT_WINDOW_RE.search(q)
    if not match:
        return None
    return _splunk_relative(1, match.group(1)), "now"


def _match_since_anchor(q: str) -> tuple[str, str] | None:
    if "since yesterday" in q:
        return "-1d@d", "now"
    if "since today" in q or "since this morning" in q:
        return "@d", "now"
    if "since start of week" in q or "since beginning of week" in q:
        return "@w0", "now"
    if "since start of month" in q or "since beginning of month" in q:
        return "@mon", "now"
    if "since start of quarter" in q or "since beginning of quarter" in q:
        return "@q", "now"
    if "since start of year" in q or "since beginning of year" in q:
        return "@y", "now"
    weekday = _SINCE_WEEKDAY_RE.search(q)
    if weekday:
        snap = _WEEKDAY_TO_SPLUNK.get(weekday.group(2), "@w0")
        return snap, "now"
    iso = _ISO_DATE_RE.search(q)
    if iso and "since" in q:
        return iso.group(0), "now"
    us_date = _US_DATE_RE.search(q)
    if us_date and "since" in q:
        month, day, year = us_date.groups()
        return f"{month}/{day}/{year}", "now"
    return None


def _match_until_anchor(q: str) -> tuple[str, str] | None:
    if any(phrase in q for phrase in ("until yesterday", "through yesterday", "up to yesterday", "before today")):
        return "-30d", "@d"
    if any(phrase in q for phrase in ("until today", "through today", "up to now", "through now", "until now")):
        return "-30d", "now"
    if "end of yesterday" in q:
        return "-2d@d", "@d"
    return None


def _match_range_window(q: str) -> tuple[str, str] | None:
    if re.search(r"\bfrom\s+yesterday\b.*\b(to|through|until)\b.*\btoday\b", q):
        return "-1d@d", "now"
    if re.search(r"\bfrom\s+today\b.*\b(to|through|until)\b.*\bnow\b", q):
        return "@d", "now"
    if re.search(r"\bbetween\s+yesterday\s+and\s+today\b", q):
        return "-1d@d", "now"
    if re.search(r"\bbetween\s+today\s+and\s+now\b", q):
        return "@d", "now"
    from_last = re.search(
        r"\bfrom\s+(?:the\s+)?(?:last|past|previous)\s+(\d+)\s+"
        r"(day|days|week|weeks|hour|hours|month|months|year|years)\b",
        q,
    )
    if from_last:
        count = int(from_last.group(1))
        unit_word = from_last.group(2)
        return _splunk_relative(count, unit_word), "now"
    return None


def _match_splunk_literal_window(
    q: str,
    *,
    default_earliest: str = DEFAULT_UNBOUNDED_EARLIEST,
    default_latest: str = DEFAULT_UNBOUNDED_LATEST,
) -> tuple[str, str] | None:
    earliest = ""
    latest = ""
    for match in _SPLUNK_LITERAL_RE.finditer(q):
        key = match.group(0).split("=")[0].split(":")[0].strip().lower()
        value = match.group(1).strip().rstrip(".!?")
        if key.startswith("earliest"):
            earliest = value
        elif key.startswith("latest"):
            latest = value
    if earliest or latest:
        return earliest or default_earliest, latest or default_latest
    return None


def _parse_bounded_time_window(
    question: str,
    *,
    default_earliest: str = DEFAULT_UNBOUNDED_EARLIEST,
    default_latest: str = DEFAULT_UNBOUNDED_LATEST,
) -> tuple[str, str] | None:
    q = _normalize_time_question(question)
    if not q:
        return None
    matchers = (
        lambda value: _match_splunk_literal_window(
            value,
            default_earliest=default_earliest,
            default_latest=default_latest,
        ),
        _match_range_window,
        _match_relative_count_window,
        _match_since_anchor,
        _match_until_anchor,
        _match_named_window,
        _match_bare_unit_window,
    )
    for matcher in matchers:
        parsed = matcher(q)
        if parsed:
            earliest, latest = parsed
            return (
                str(earliest).strip() or default_earliest,
                str(latest).strip() or default_latest,
            )
    return None


def question_has_explicit_relative_window(question: str) -> bool:
    q = _normalize_time_question(question)
    calendar, calendar_reason = _match_calendar_relative_v1(q)
    utc, utc_reason = _match_utc_datetime_range(q)
    absolute, reason = _match_absolute_window(q)
    relative, relative_reason = _match_relative_duration_v1(q)
    return not calendar_reason and not utc_reason and not reason and not relative_reason and (
        calendar is not None or utc is not None or absolute is not None or relative is not None
    )


def question_requests_all_time(question: str) -> bool:
    q = _normalize_time_question(question)
    if not q:
        return False
    if question_has_explicit_relative_window(question):
        return False
    if any(phrase in q for phrase in _ALL_TIME_PHRASES):
        return True
    if re.search(r"\bever\s+(in|on|for|across|recorded|logged|observed|seen)\b", q):
        return True
    if re.search(r"\b(were there any|have there been any|has there ever been|has there been any)\b", q):
        return True
    if re.search(r"\bdid\b.+\bever\b", q):
        return True
    if re.search(r"\bany(?:one|body)?\s+ever\b", q):
        return True
    return False


def infer_time_window(
    question: str,
    *,
    default_earliest: str = DEFAULT_UNBOUNDED_EARLIEST,
    default_latest: str = DEFAULT_UNBOUNDED_LATEST,
    profile: TimeSemanticsProfile | None = None,
    now: datetime | None = None,
) -> tuple[str, str]:
    inferred = infer_time_window_details(
        question,
        default_earliest=default_earliest,
        default_latest=default_latest,
        profile=profile,
        now=now,
    )
    return inferred.earliest, inferred.latest


def _infer_text_time_window_details(
    question: str,
    *,
    default_earliest: str = DEFAULT_UNBOUNDED_EARLIEST,
    default_latest: str = DEFAULT_UNBOUNDED_LATEST,
    profile: TimeSemanticsProfile | None = None,
    now: datetime | None = None,
    anchored_request: bool = False,
) -> TimeWindowInference:
    """Return supported bounds or an explicit fail-closed time reason.

    Unsupported explicit time language exposes no dispatchable default window.
    The Analyst Requirement Contract records TIME_EXPRESSION_UNSUPPORTED.
    """
    resolved_profile = profile or load_time_semantics_profile()
    profile_now = _profile_now(resolved_profile, now)
    original = str(question or "").strip()

    def decision(
        earliest: str,
        latest: str,
        *,
        explicit: bool,
        supported: bool = True,
        reason: str = "",
        kind: str = "default",
        phrase: str = "",
        explanation: str = "",
        extra_normalizations: tuple[str, ...] = (),
    ) -> TimeWindowInference:
        endpoint_notes = tuple(
            note
            for match in _DATETIME_RANGE_INTENT_RE.finditer(q)
            for prefix in ("between" if match.group("between_start") else "from",)
            for note in (
                "endpoint_lower:" + (match.group(prefix + "_start_kind") or "inclusive"),
                "endpoint_upper:" + (match.group(prefix + "_end_kind") or "exclusive"),
            )
        ) if kind == "datetime" else ()
        all_normalizations = tuple(
            dict.fromkeys((*normalizations, *extra_normalizations, *endpoint_notes))
        )
        normalized_phrase = normalized_q
        for note in all_normalizations:
            if note.startswith(("month_typo:", "month_alias:")) and "->" in note:
                before, after = note.split(":", 1)[1].split("->", 1)
                normalized_phrase = re.sub(
                    rf"\b{re.escape(before)}\b",
                    after,
                    normalized_phrase,
                    flags=re.IGNORECASE,
                )
        matched_phrase = phrase.strip() or (normalized_phrase if explicit else "")
        span: tuple[int, int] = ()
        if matched_phrase:
            start = original.casefold().find(matched_phrase.casefold())
            if start >= 0:
                span = (start, start + len(matched_phrase))
        if explicit and not supported:
            earliest, latest = "", ""
        return TimeWindowInference(
            earliest,
            latest,
            explicit,
            supported,
            reason,
            kind,
            matched_phrase,
            normalized_phrase,
            span,
            explanation,
            resolved_profile.timezone_name,
            resolved_profile.week_start_name,
            resolved_profile.fiscal_year_start_month,
            all_normalizations,
        )

    q = _normalize_time_question(original)
    q = re.sub(r"\b(\d{4}-\d{2}-\d{2})[ t](\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)\s+utc\b",
               lambda m: m.group(1) + "t" + m.group(2) + "z", q)
    q = _mask_calendar_relative_literals(q)
    normalized_q, normalizations = _normalize_enterprise_time_language(q)
    q = normalized_q
    from event_time_relation import event_gap
    relation = event_gap(q)
    if relation:
        # The sequence contract consumes the gap. Only the outer-window parser
        # sees this mask. Preserve offsets, filters and the full analyst objective.
        q = q[:relation.start()] + " " * len(relation.group()) + q[relation.end():]
        normalizations = (*normalizations, "event_relative_interval")
    if not original:
        return decision(
            default_earliest,
            default_latest,
            explicit=False,
            explanation="No explicit time expression was supplied; the bounded default applies.",
        )
    approximate_named_month = re.search(
        r"\b(?:about|approximately|approx\.?|around|roughly|circa)\s+"
        rf"(?P<month>{_MONTH_TOKEN})\b",
        q,
        re.IGNORECASE,
    )
    approximate_calendar_time = bool(
        re.search(
            r"\b(?:about|approximately|approx\.?|around|roughly|circa)\s+"
            r"\d{4}-\d{2}-\d{2}\b",
            q,
            re.IGNORECASE,
        )
        or (
            approximate_named_month
            and _month_number(approximate_named_month.group("month"))[0] is not None
        )
    )
    if approximate_calendar_time:
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason="approximate_time_unsupported",
            kind="unsupported",
            explanation="Approximate time language cannot produce an exact execution boundary. Use explicit dates or a precise duration.",
        )
    if re.search(r"\b\d{1,2}/\d{1,2}/\d{2}\b", q):
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason="two_digit_year_unsupported",
            kind="unsupported",
            explanation="Two-digit years are ambiguous. Use a four-digit year such as 2026.",
        )
    pair = _CIVIL_PAIR_RE.search(q)
    pair_days = _pair_days(pair) if pair else []
    detached_day = pair_days[0] if len(pair_days) == 1 and not pair["date"] else None
    remaining = q
    if pair:
        remaining = q[:pair.start()] + " " * len(pair.group()) + q[pair.end():]
        if detached_day:
            remaining = remaining[:detached_day.start()] + " " * len(detached_day.group()) + remaining[detached_day.end():]
    comparative_reason = _unsupported_comparative_time_reason(remaining)
    if comparative_reason:
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason=comparative_reason,
            kind="comparison",
            explanation="The request contains more than one analytical time window. Rephrase it as one window per investigation.",
        )

    fiscal, fiscal_reason, fiscal_kind, fiscal_explanation = _match_fiscal_window(
        q,
        profile=resolved_profile,
        now=profile_now,
    )
    if fiscal_reason:
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason=fiscal_reason,
            kind=fiscal_kind or "fiscal",
            explanation=fiscal_explanation,
        )

    civil = _civil_day_match(q)
    morning = _SINCE_MORNING_RE.search(q)
    if (relation or now is not None) and not civil:
        # Bind the calendar day to the request clock and configured zone.
        # The sequence verifier needs absolute endpoints for its evidence window.
        day = _CIVIL_DAY_RE.search(q)
        if day and (day["relative"] or relation or anchored_request) and not re.search(
            r"\b(?:since|from|before|after|until|through|day before)\s*$", q[:day.start()]
        ) and len(list(_CIVIL_DAY_RE.finditer(q))) == 1:
            civil = day
    # A date may introduce an objective while the clock range follows it.
    detached_clock = _clock_without_day(q) if civil and not civil["start"] and not pair else None
    clock_only = None if civil else _clock_without_day(q)
    if clock_only and not pair and not _ABSOLUTE_DATE_RE.search(q) and not _CIVIL_DAY_RE.search(q):
        # Keep legacy reason codes for clock-only expressions; the explanation
        # and semantic kind identify the missing calendar-day clarification.
        return decision("", "", explicit=True, supported=False, reason="time_of_day_unsupported",
                        kind="local_calendar", phrase=clock_only.group(), explanation="Which day did you mean?")
    windows = ()
    if pair:
        named_phrase = pair.group()
        if re.match(rf"\s+(?:and|versus|vs\.?|against|compared\s+(?:with|to))\s+(?:(?:from|between)\s+)?{_CIVIL_CLOCK_RANGE}", q[pair.end():]):
            return decision("", "", explicit=True, supported=False, reason="multiple_absolute_time_windows_unsupported",
                            kind="comparison", explanation="Which two intervals should I compare?")
        if len(pair_days) > 1:
            return decision("", "", explicit=True, supported=False, reason="conflicting_calendar_days",
                            kind="local_calendar", phrase=named_phrase, explanation="Which day should apply to both intervals?")
        if not pair_days:
            return decision("", "", explicit=True, supported=False, reason="time_of_day_unsupported",
                            kind="local_calendar", phrase=named_phrase, explanation="Which day applies to both intervals?")
        if not pair["zone"] and _trailing_zone_abbreviation(original, named_phrase):
            return decision("", "", explicit=True, supported=False, reason="unknown_timezone",
                            kind="local_calendar", phrase=named_phrase, explanation="Which timezone applies to both intervals?")
        windows, named_reason, named_explanation, resolved_profile = _comparison_windows(pair, pair_days[0], profile_now, resolved_profile)
        named = (min(a for a, b in windows), max(b for a, b in windows)) if windows else None
        named_kind, named_normalizations = "local_calendar", ()
    elif morning:
        fields = dict(relative="today", start=morning["clock"], start_fold=None, end_fold=None, zone=morning["zone"])
        named, named_reason, named_explanation, resolved_profile = _civil_window(
            fields, profile_now, resolved_profile, since_morning=True)
        named_phrase, named_kind = morning.group(), "local_calendar"
        named_normalizations = ("through_request_time",)
    elif civil:
        if civil["start"] and not civil["zone"] and _trailing_zone_abbreviation(original, civil.group()):
            return decision("", "", explicit=True, supported=False, reason="unknown_timezone", kind="local_calendar",
                            phrase=civil.group(), explanation="Which timezone did you mean?")
        suffix = q[civil.end():]
        if re.match(r"\s+(?:from|between|till|until|to|at|before|after|in the (?:morning|afternoon|evening))\b", suffix):
            return decision("", "", explicit=True, supported=False, reason="local_clock_incomplete",
                            kind="local_calendar", phrase=civil.group(), explanation="What start and end times did you mean?")
        named_phrase = civil.group()
        fields = civil
        if detached_clock:
            fields = {**civil.groupdict(), **detached_clock.groupdict()}
            if civil["zone"] and detached_clock["zone"] and civil["zone"] != detached_clock["zone"]:
                return decision("", "", explicit=True, supported=False, reason="conflicting_timezones",
                                kind="conflict", explanation="Which timezone applies to the requested range?")
            fields["zone"] = detached_clock["zone"] or civil["zone"]
        named, named_reason, named_explanation, resolved_profile = _civil_window(
            fields, profile_now, resolved_profile, elapsed_only=bool(relation or now is not None)
        )
        named_kind, named_normalizations = "local_calendar", ()
        if named and (civil["relative"] == "this week so far" or named[1] ==
                      profile_now.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")):
            named_normalizations = ("through_request_time",)
        if (relation or now is not None) and named and not fields["start"]:
            # A date containing the request instant has an observable prefix.
            # Store its cutoff once so discovery and the final search cannot drift.
            cutoff = profile_now.astimezone(timezone.utc).replace(microsecond=0)
            start, end = (datetime.fromisoformat(value.replace("Z", "+00:00")) for value in named)
            if start <= cutoff < end:
                if cutoff == start:
                    return decision("", "", explicit=True, supported=False, reason="empty_observation_window",
                                    kind=named_kind, phrase=named_phrase,
                                    explanation="The requested day has only just begun. No elapsed interval is available yet.")
                named = (named[0], cutoff.isoformat().replace("+00:00", "Z"))
                named_normalizations = ("through_request_time",)
                named_explanation = f"From local midnight through the request cutoff in {resolved_profile.timezone_name} (end exclusive)."
    else:
        (
            named,
            named_reason,
            named_kind,
            named_phrase,
            named_normalizations,
            named_explanation,
        ) = _match_named_calendar_window(
            q,
            profile=resolved_profile,
            now=profile_now,
        )
    if named_reason:
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason=named_reason,
            kind=named_kind or "named_calendar",
            phrase=named_phrase,
            explanation=named_explanation,
            extra_normalizations=named_normalizations,
        )

    residual_q = remaining if pair else q
    if named_phrase and not pair:
        residual_q = residual_q.replace(named_phrase, " " * len(named_phrase), 1)
    if fiscal is not None:
        residual_q = re.sub(
            r"\bfiscal\s+year\s+to\s+date\b",
            " ",
            residual_q,
            flags=re.IGNORECASE,
        )
        residual_q = _FISCAL_YEAR_RE.sub(" ", residual_q)
        residual_q = _FISCAL_QUARTER_RE.sub(" ", residual_q)
    if detached_clock:
        residual_q = residual_q.replace(detached_clock.group(), " " * len(detached_clock.group()), 1)
    calendar, calendar_reason = _match_calendar_relative_v1(
        residual_q,
        resolved_profile,
    )
    if calendar_reason:
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason=calendar_reason,
            kind="calendar",
            explanation="Calendar-relative language was recognized but did not identify one supported interval.",
        )
    utc, utc_reason = _match_utc_datetime_range(q, resolved_profile)
    if utc_reason:
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason=utc_reason,
            kind="datetime",
            explanation=(
                "This search connection cannot reliably enforce an exclusive start or inclusive end at exact timestamp precision. Please provide an inclusive start and exclusive end."
                if utc_reason == "endpoint_precision_unsupported" else
                "This search connection cannot reliably enforce subsecond time boundaries. Please provide whole-second boundaries."
                if utc_reason == "subsecond_time_precision_unsupported" else
                "The requested time range is reversed or empty. Please provide a start before the end, with an inclusive start and exclusive end."
                if utc_reason == "absolute_time_range_invalid" else
                "The local timestamp occurs twice during a timezone transition. Please provide an explicit UTC timestamp or numeric UTC offset."
                if utc_reason == "local_datetime_ambiguous" else
                "The local timestamp does not exist during a timezone transition. Please provide an existing local time or an explicit UTC timestamp."
                if utc_reason == "local_datetime_nonexistent" else
                "The requested timestamp is not a valid calendar date or time. Please provide valid whole-second UTC timestamps or numeric UTC offsets."
                if utc_reason == "utc_datetime_invalid" else
                "The datetime or timezone could not be interpreted as one exact interval. Please provide whole-second UTC timestamps or numeric UTC offsets, with an inclusive start and exclusive end."
            ),
        )
    if utc is not None and _window_extends_into_future(utc, now=profile_now):
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason="future_time_window_unsupported",
            kind="datetime",
            explanation="The requested datetime interval extends into the future.",
        )
    secondary_q = residual_q
    if utc is not None:
        secondary_q = _DATETIME_RANGE_INTENT_RE.sub(" ", secondary_q)
        secondary_q = _DATETIME_ONE_SIDED_INTENT_RE.sub(" ", secondary_q)
    relative_boundary_reason = _unsupported_relative_duration_reason(
        secondary_q,
        resolved_profile,
    )
    if relative_boundary_reason:
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason=relative_boundary_reason,
            kind="unsupported",
            explanation={
                "future_time_window_unsupported": "This time range appears to start in the future. Which recorded period should I search?",
                "approximate_time_unsupported": "What exact date or duration should I use for this search?",
                "BUSINESS_CALENDAR_CONFIGURATION_REQUIRED": "Which calendar dates should count as business days?",
                "calendar_relative_time_unsupported": "Which calendar dates should I search?",
                "time_of_day_unsupported": "Which day and clock times should I search?",
                "timezone_time_unsupported": "Which time zone applies to the search period?",
                "relative_duration_invalid": "What positive duration should I use for the search period?",
                "relative_before_after_unsupported": "Which date or event should anchor that duration?",
            }.get(relative_boundary_reason, "Which start and end should I use for the search period?"),
        )
    absolute_boundary_reason = _unsupported_absolute_date_language_reason(
        secondary_q
    )
    if absolute_boundary_reason:
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason=absolute_boundary_reason,
            kind="absolute_date",
            explanation="The date language was recognized but is outside the deterministic date grammar.",
        )
    absolute, absolute_reason = _match_absolute_window(
        secondary_q,
        resolved_profile,
    )
    if absolute_reason:
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason=absolute_reason,
            kind="absolute_date",
            explanation="The absolute date expression did not produce an ordered, non-empty interval.",
        )
    if absolute is not None and _window_extends_into_future(
        absolute,
        now=profile_now,
    ):
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason="future_time_window_unsupported",
            kind="absolute_date",
            explanation="The requested date interval extends into the future.",
        )
    relative, relative_reason = _match_relative_duration_v1(
        secondary_q,
        resolved_profile,
    )
    if relative_reason:
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason=relative_reason,
            kind="rolling_or_bucket",
            explanation=("Which exact start and end, or whole-second duration, should I use?"
                         if relative_reason == "fractional_duration_unsupported" else
                         "The duration must be positive, bounded, and identify exactly one window."),
        )
    if ((civil or pair) and (_civil_day_match(residual_q) or _TIMEZONE_RE.search(residual_q)
                   or _CLOCK_ONLY_RE.search(residual_q))) or sum(
        item is not None
        for item in (fiscal, named, calendar, utc, absolute, relative)
    ) > 1:
        return decision(
            default_earliest,
            default_latest,
            explicit=True,
            supported=False,
            reason="conflicting_time_expressions",
            kind="conflict",
            explanation="Multiple time expressions resolve to competing execution windows. Use one window per investigation.",
        )
    if fiscal is not None:
        return decision(
            *fiscal,
            explicit=True,
            kind=fiscal_kind,
            explanation=fiscal_explanation,
        )
    if named is not None:
        source_spans = ()
        if detached_day:
            # All spans index the original utterance, even with irregular
            # whitespace. Never treat intervening source/measure words as time.
            original_pair = _CIVIL_PAIR_RE.search(_mask_calendar_relative_literals(original.lower()))
            original_days = _pair_days(original_pair) if original_pair else []
            if len(original_days) == 1:
                source_spans = tuple(sorted((original_pair.span(), original_days[0].span())))
        if detached_clock:
            day_part = _CIVIL_DAY_RE.search(original)
            clock_part = _CLOCK_ONLY_RE.search(original)
            if day_part and clock_part:
                source_spans = tuple(sorted((day_part.span(), clock_part.span())))
        return replace(decision(
            *named,
            explicit=True,
            kind=named_kind,
            phrase=named_phrase,
            explanation=named_explanation,
            extra_normalizations=named_normalizations,
        ), windows=windows, source_spans=source_spans)
    if calendar is not None:
        if calendar == ("-15m", "now"):
            return decision(
                *calendar,
                explicit=True,
                kind="rolling",
                phrase="right now" if "right now" in q else "at the moment",
                explanation="Near-real-time language uses a bounded rolling 15-minute window ending at execution time.",
            )
        return decision(
            *calendar,
            explicit=True,
            kind="calendar",
            explanation=f"Calendar boundaries use a {resolved_profile.week_start_name} week start and half-open interval semantics.",
        )
    if utc is not None:
        return decision(
            *utc,
            explicit=True,
            kind="datetime",
            explanation="RFC3339 offsets or configured local wall time were normalized to an inclusive-start, exclusive-end UTC interval.",
            extra_normalizations=tuple(
                note
                for match in _DATETIME_RANGE_INTENT_RE.finditer(q)
                for prefix in ("between" if match.group("between_start") else "from",)
                for note in (
                    "endpoint_lower:" + (match.group(prefix + "_start_kind") or "inclusive"),
                    "endpoint_upper:" + (match.group(prefix + "_end_kind") or "exclusive"),
                    "endpoint_resolution:whole_second_search_bounds",
                )
            ),
        )
    if absolute is not None:
        return decision(
            *absolute,
            explicit=True,
            kind="absolute_date",
            explanation="The absolute date expression resolves to a half-open calendar interval.",
        )
    if relative is not None:
        bucket = bool(re.search(r"\bago\b", q) and not re.search(r"\bsince\b", q))
        return decision(
            *relative,
            explicit=True,
            kind="completed_unit_bucket" if bucket else "rolling",
            explanation=(
                "This is one completed unit-sized bucket at the requested offset."
                if bucket
                else "This rolling duration is anchored at search execution time."
            ),
        )
    if question_requests_all_time(question):
        return decision(
            "0",
            "now",
            explicit=True,
            kind="all_time",
            explanation="The analyst explicitly requested all retained history.",
        )
    return decision(
        default_earliest,
        default_latest,
        explicit=False,
        explanation="No explicit time expression was supplied; the bounded default applies.",
    )


# Return ranges in the untouched analyst question. A legacy diagnostic
# source_span can cover the entire utterance and is never sufficient evidence
# on its own to remove a time clause.
_OWNED_ROLLING = re.compile(
    rf"\b(?:(?:in|within|over|during|for)\s+(?:the\s+)?)?(?:the\s+)?(?:last|past|previous|prior|recent|preceding)\s+"
    rf"(?:{_HALF_DURATION}|(?:[1-9]\d*|(?:(?:{'|'.join(_NUMBER_WORDS)})(?:[ -]+|$)){{1,8}})\s*)?{_RELATIVE_DURATION_UNIT}\b", re.I)


def _owned_outer_spans(text, window):
    if not window.supported or not window.explicit:
        return ()
    if window.source_spans:
        return window.source_spans
    kind = window.semantic_kind
    if kind == "local_calendar" and window.source_span:
        return (window.source_span,)
    if kind in {"absolute_day", "absolute_date_range", "named_month"} and window.source_span:
        return (window.source_span,)
    patterns = {
        "rolling": (_OWNED_ROLLING, _RELATIVE_DURATION_AGO_RE),
        "datetime": (_DATETIME_RANGE_INTENT_RE, _DATETIME_ONE_SIDED_INTENT_RE),
        "absolute_date": (_ABSOLUTE_RANGE_RE, _ABSOLUTE_SINGLE_DAY_RE, _ABSOLUTE_START_RE, _ABSOLUTE_END_RE),
    }.get(kind, ())
    masked = _mask_calendar_relative_literals(text.lower())
    for pattern in patterns:
        matches = list(pattern.finditer(masked))
        if len(matches) == 1:
            return (matches[0].span(),)
    return ()


def remove_outer_time_phrases(text, window=None):
    """Remove only parser-owned search-time clauses, retaining other analyst words."""
    spans = _owned_outer_spans(text, window or infer_time_window_details(text))
    for start, end in reversed(spans):
        text = text[:start] + " " + text[end:]
    return text.strip()


def infer_time_window_details(
    question: str,
    *,
    default_earliest: str = DEFAULT_UNBOUNDED_EARLIEST,
    default_latest: str = DEFAULT_UNBOUNDED_LATEST,
    profile: TimeSemanticsProfile | None = None,
    now: datetime | None = None,
) -> TimeWindowInference:
    """Interpret textual and explicitly supplied API bounds as one contract."""
    from request_time_contract import resolve_time_inference
    from request_output_contract import requested_rex
    rex = requested_rex(question)
    if rex:
        question = rex.prose(question)
    from investigation_checkpoint import current_run
    anchor = getattr(current_run(), "execution_anchor", None)
    if now is None and type(anchor) in {int, float}:
        now = datetime.fromtimestamp(anchor, timezone.utc)
    textual = _infer_text_time_window_details(
        question, default_earliest=default_earliest,
        default_latest=default_latest, profile=profile, now=now, anchored_request=type(anchor) in {int, float},
    )
    if textual.supported and textual.explicit:
        spans = _owned_outer_spans(question, textual)
        if spans:
            # Prepositions introducing the date are part of the outer clause.
            start, end = spans[0]
            prefix = re.search(r"(?<![\w.-])(?:during|in|over|within|for)(?:\s+the)?\s+$", question[:start], re.I)
            if prefix and not re.search(r"\b(?:sign|log)\s+in\s+$", question[:start], re.I):
                spans = ((prefix.start(), end), *spans[1:])
            textual = replace(textual, source_spans=spans)
    literal_bounds: dict[str, Any] = {}
    for match in _SPLUNK_LITERAL_RE.finditer(str(question or "")):
        key = re.match(r"earliest(?:_time)?|latest(?:_time)?", match.group(0), flags=re.I).group(0).lower()
        key = "earliest_time" if key.startswith("earliest") else "latest_time"
        value = match.group(1).rstrip(".!?)")
        if key in literal_bounds and not spl_time_values_equivalent(literal_bounds[key], value):
            literal_bounds["conflict"] = True
        literal_bounds[key] = value
    if literal_bounds:
        textual = resolve_time_inference(question, textual, structured_bounds=literal_bounds,
                                         profile=profile, now=now)
        textual = replace(
            textual,
            semantic_kind="splunk_literal" if textual.semantic_kind == "structured_api" else textual.semantic_kind,
            normalizations=tuple(note.replace("structured_api_bounds", "textual_splunk_bounds") for note in textual.normalizations),
        )
    resolved = resolve_time_inference(question, textual, profile=profile, now=now)
    if resolved.supported and now and type(anchor) in {int, float} and all(
            _ISO_DATE_RE.fullmatch(value) for value in (resolved.earliest, resolved.latest)):
        # Date-only bounds denote local midnights, including 23/25-hour days.
        zone_profile = replace(profile or load_time_semantics_profile(), timezone_name=resolved.timezone_name)
        endpoints = [_parse_utc_datetime(value + "T00:00:00", zone_profile) for value in (resolved.earliest, resolved.latest)]
        if any(reason for _, reason in endpoints):
            return replace(resolved, earliest="", latest="", supported=False, reason="local_calendar_midnight_unresolved")
        start, end = (stamp.isoformat().replace("+00:00", "Z") for stamp, _ in endpoints)
        cutoff = now.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        if start < cutoff < end:
            return replace(resolved, earliest=start, latest=cutoff,
                           normalizations=(*resolved.normalizations, "through_request_time"))
        return replace(resolved, earliest=start, latest=end)
    if resolved.supported and now and "event_relative_interval" in resolved.normalizations:
        from request_time_contract import rolling_offset_seconds
        offset = rolling_offset_seconds(resolved.earliest)
        if resolved.semantic_kind == "rolling" and offset is not None and offset < 0 and resolved.latest == "now":
            cutoff = now.astimezone(timezone.utc).replace(microsecond=0)
            return replace(resolved, earliest=(cutoff + timedelta(seconds=offset)).isoformat().replace("+00:00", "Z"),
                           latest=cutoff.isoformat().replace("+00:00", "Z"),
                           normalizations=(*resolved.normalizations, "through_request_time"))
    return resolved


def apply_question_time_window(
    question: str,
    tool_args: dict[str, Any],
    *,
    default_earliest: str = DEFAULT_UNBOUNDED_EARLIEST,
    default_latest: str = DEFAULT_UNBOUNDED_LATEST,
    requirement_contract: dict[str, Any] | None = None,
) -> None:
    """Apply the question-owned time contract to query tool arguments."""
    contract = requirement_contract if isinstance(requirement_contract, dict) else {}
    time_contract = contract.get("time", {}) if isinstance(contract.get("time"), dict) else {}
    if time_contract.get("supported") is False:
        raise ValueError("unresolved_request_time:" + str(time_contract.get("reason", "unsupported")))
    inferred_e = str(time_contract.get("earliest", "")).strip()
    inferred_l = str(time_contract.get("latest", "")).strip()
    if not inferred_e or not inferred_l:
        inferred = infer_time_window_details(
            question, default_earliest=default_earliest, default_latest=default_latest,
        )
        if not inferred.supported:
            raise ValueError("unresolved_request_time:" + inferred.reason)
        inferred_e, inferred_l = inferred.earliest, inferred.latest
    tool_args["earliest_time"] = inferred_e
    tool_args["latest_time"] = inferred_l


def spl_time_values_equivalent(left: str, right: str) -> bool:
    """Compare exact or equivalent rolling Splunk relative-time values."""
    left_value = str(left or "").strip().lower()
    right_value = str(right or "").strip().lower()
    if left_value == right_value:
        return True

    def absolute_epoch(value: str) -> float | None:
        if re.fullmatch(r"[0-9]{9,}(?:\.\d+)?", value):
            return float(value)
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:z|[+-]\d{2}:\d{2})", value):
            try:
                return datetime.fromisoformat(value.upper().replace("Z", "+00:00")).timestamp()
            except ValueError:
                return None
        return None

    left_epoch, right_epoch = absolute_epoch(left_value), absolute_epoch(right_value)
    if left_epoch is not None and right_epoch is not None:
        return left_epoch == right_epoch

    def rolling_seconds(value: str) -> int | None:
        normalized = value[3:] if value.startswith("now-") else value
        match = re.fullmatch(r"-(\d+)(s|m|h|d|w)", normalized)
        if not match:
            return None
        multipliers = {
            "s": 1,
            "m": 60,
            "h": 60 * 60,
            "d": 24 * 60 * 60,
            "w": 7 * 24 * 60 * 60,
        }
        return int(match.group(1)) * multipliers[match.group(2)]

    left_seconds = rolling_seconds(left_value)
    right_seconds = rolling_seconds(right_value)
    return left_seconds is not None and left_seconds == right_seconds


def describe_supported_time_windows(*, verbose: bool = False) -> str:
    """Describe deterministic time support; optionally return the full catalog."""
    if verbose:
        profile = load_time_semantics_profile()
        return (
            supported_time_catalog_text()
            + f" Active policy: timezone={profile.timezone_name} "
            f"({profile.timezone_source}), week_start={profile.week_start_name}, "
            f"numeric_date_order={profile.date_order}, "
            f"fiscal_year_start_month={profile.fiscal_year_start_month}, "
            f"fiscal_year_label={profile.fiscal_year_label}. "
            "Rolling durations accept last, past, recent, previous, or prior "
            "plus a positive count and seconds, minutes, hours, days, weeks, "
            "months, quarters, or years. Bare singular units such as 'in the "
            "month' mean one rolling unit. 'N units ago' means the completed "
            "unit-sized bucket at that offset; 'since N units ago' runs from "
            "that rolling offset through now. Named months, four-digit years, "
            "ISO or configured-order numeric dates, RFC3339 offsets, and "
            "unambiguous local datetimes are supported. Every interval is "
            "half-open [earliest, latest); 'through' and 'until' date endings "
            "advance the exclusive boundary by one day. Conflicting, "
            "comparative, approximate, future, malformed, two-digit-year, "
            "ambiguous DST, and unconfigured business-calendar expressions fail "
            "closed with a stable reason and require clarification."
        )
    return (
        "Supported time phrases include rolling seconds through years; completed "
        "unit buckets using 'N units ago'; today/yesterday; current and previous "
        "calendar hour/day/week/month/quarter/year; HTD/DTD/WTD/MTD/QTD/YTD; "
        "start/since/until anchors; explicit date and UTC datetime ranges; "
        "earliest_time=/latest_time= literals; and all-time phrases; "
        f"unspecified questions default to {DEFAULT_UNBOUNDED_EARLIEST} through {DEFAULT_UNBOUNDED_LATEST}."
    )


EXPLICIT_SOURCETYPE_MARKERS: tuple[str, ...] = (
    "access_combined",
    "auth.log",
    "aws:cloudtrail",
    "aws:cloudwatchlogs:vpcflow",
    "cisco:asa",
    "linux_audit",
    "ms:aad:signin",
    "ms:o365:management",
    "osquery:results",
    "stream:http",
    "stream:dns",
    "audittrail",
    "xmlwineventlog",
)

APACHE_WEB_INTENTS: frozenset[str] = APACHE_INTENTS


def _clean_explicit_assignment_value(value: Any, *, quoted: bool) -> str:
    """Normalize one analyst assignment without changing quoted literals.

    Unquoted assignment tokens can absorb a sentence terminator because a
    period is also valid inside executable, index, and field values.  The
    authoritative requirement extractors already remove trailing sentence
    punctuation from those unquoted tokens.  Keep the auxiliary question
    intelligence and dataset-lock validator aligned with that boundary while
    preserving punctuation that the analyst explicitly placed inside quotes.
    """
    text = str(value or "").strip()
    from request_interpretation import clean_dataset_name
    return clean_dataset_name(text, quoted=quoted)


def dataset_request_preface(question: str):
    """An anchored named-dataset preface is explicit scope, never semantics."""
    return re.match(
        r'''^\s*(?:in|from)\s+(?:the\s+)?(?:historical\s+)?(?:"([^"\\\r\n]+)"|'([^'\\\r\n]+)'|([A-Za-z0-9_.:/-]+))\s+(?:dataset|index)\s*,\s*''',
        str(question or ""), re.I)


def dataset_request_preface_name(preface) -> str:
    """Resolve unquoted prose spelling only against an unambiguous inventory.

    Quoted names remain exact literal identities. This uses the existing
    canonical-index lookup; it does not assume search-platform case behavior
    or substitute an available dataset for an unknown name.
    """
    quoted = any(preface.groups()[:2])
    name = _clean_explicit_assignment_value(next(part for part in preface.groups() if part), quoted=quoted)
    if quoted:
        return name
    from environment_profile import load_environment_index_names, _pick_canonical_index
    matches = {index for index in load_environment_index_names() if index.casefold() == name.casefold()}
    return _pick_canonical_index(matches, (name,)) if len(matches) == 1 else name


def extract_explicit_indexes(question: str) -> list[str]:
    """Return index names explicitly supplied by the analyst, preserving order."""
    from intent_scope import mask_inventory_metadata
    from request_output_contract import requested_rex
    q = mask_inventory_metadata(str(question or ""))
    rex = requested_rex(q)
    if rex:
        q = rex.prose(q)
    positioned: list[tuple[int, str]] = []
    preface = dataset_request_preface(q)
    if preface:
        name = dataset_request_preface_name(preface)
        if name:
            positioned.append((preface.start(), name))
    patterns = (
        (
            r'\bindex\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_*.:-]+))',
            True,
        ),
        (r"\bindex\s+([A-Za-z0-9_*.:-]+)\s+sourcetype\b", False),
        (r'\b(?:in|from)\s+(?:the\s+)?index\s+(?:"([^\"]+)"|\'([^\']+)\'|([A-Za-z0-9_*.:/-]+))', True),
        # Splunk's reserved indexes are commonly named directly ("in
        # _internal" or "the _internal index"). The leading underscore keeps
        # this conservative enough to treat as a literal dataset name.
        (r"\b(?:in|from)\s+(?:the\s+)?(_[A-Za-z0-9_*.:-]+)\b", False),
        (r"\b(_[A-Za-z0-9_*.:-]+)\s+index\b", False),
        (r"\b(?:search|in|from)\s+the\s+([A-Za-z0-9_.:-]+)\s+index\s+and\s+[A-Za-z0-9_.:-]+\s+sourcetype\b", False),
        (r"\b(linux|windows|main|network|web|botsv3)\s+index\b", False),
        (r"\b(?:in|from|into)\s+(main)\b", False),
    )
    for pattern, supports_quoted_value in patterns:
        for match in re.finditer(pattern, q, flags=re.IGNORECASE):
            # In an extraction clause, ``from FIELD into OUTPUT`` describes
            # an input field, even if its name begins with an underscore.
            # Explicit ``from index NAME`` and ``NAME index`` stay datasets.
            if re.match(r"from\s+(?:the\s+)?_[A-Za-z0-9_*.:-]+", match.group(0), re.I):
                clause = re.split(r"[;!?\n]|\.(?![A-Za-z0-9_:-])", q[:match.start()])[-1]
                extraction_source = bool(re.search(
                    r"\b(?:extract|parse|decode|derive|read)\b[^;!?\n]*"
                    r"\b(?:json|xml|array|paths?|fields?|values?|strings?|payload|capture)\b",
                    clause, re.I,
                ) or re.search(r"\b(?:spath|rex)\b", clause, re.I))
                if extraction_source:
                    continue
            quoted = supports_quoted_value and any(
                part is not None for part in match.groups()[:2]
            )
            value = _clean_explicit_assignment_value(
                next((part for part in match.groups() if part), ""),
                quoted=quoted,
            )
            if value:
                positioned.append((match.start(), value))
    # Cross-event questions may use the compact ``index/sourcetype`` form.
    # Keep the same conservative shape check used by sourcetype extraction so
    # ordinary prose containing fractions or path-like text is not locked.
    for match in re.finditer(
        r"(?<![A-Za-z0-9_.:-])([A-Za-z0-9_*.:-]+)/"
        r"[A-Za-z0-9_.:-]*(?::|_)[A-Za-z0-9_.:-]*"
        r"(?![A-Za-z0-9_.:-])",
        q,
    ):
        positioned.append((match.start(1), match.group(1)))
    found: list[str] = []
    seen: set[str] = set()
    for _, value in sorted(positioned, key=lambda item: item[0]):
        if value.casefold() not in seen:
            found.append(value)
            seen.add(value.casefold())
    if re.search(r"\bbotsv3\b", q, flags=re.IGNORECASE) and "botsv3" not in {
        item.lower() for item in found
    }:
        found.append("botsv3")
    return found


def extract_explicit_sourcetypes(question: str) -> list[str]:
    """Return all explicitly named sourcetypes in analyst order."""
    from intent_scope import mask_inventory_metadata
    from request_output_contract import requested_rex
    q = mask_inventory_metadata(str(question or ""))
    rex = requested_rex(q)
    if rex:
        q = rex.prose(q)
    if not q.strip():
        return []
    positioned: list[tuple[int, str]] = []
    ignored_bare_values = {
        "field",
        "fields",
        "inventory",
        "metadata",
        "value",
        "values",
        "volume",
        "volumes",
        "count",
        "counts",
    }
    paired = re.search(r"\b[A-Za-z0-9_.:-]+\s+index\s+and\s+([A-Za-z0-9_.:-]+)\s+sourcetype\b", q, re.I)
    if paired:
        positioned.append((paired.start(1), paired[1]))
    for match in re.finditer(
        r"\bsourcetype\b\s*(?:=\s*)?"
        r"(?:\"([^\"]+)\"|'([^']+)'|([A-Za-z0-9_*.:/-]+))",
        q,
        flags=re.IGNORECASE,
    ):
        value = _clean_explicit_assignment_value(next((part for part in match.groups() if part), ""), quoted=any(part is not None for part in match.groups()[:2]))
        if paired and paired.start(1) < match.start() < paired.end() and "=" not in match.group(0):
            continue
        if value and value.casefold() not in ignored_bare_values:
            positioned.append((match.start(), value))
    for marker in EXPLICIT_SOURCETYPE_MARKERS:
        match = re.search(
            rf"(?<![a-z0-9_:-]){re.escape(marker)}(?![a-z0-9_:-])",
            q,
            flags=re.IGNORECASE,
        )
        if match:
            positioned.append((match.start(), match.group(0)))
    # Generated and analyst-authored cross-event questions commonly use the
    # compact ``index/sourcetype`` notation. Require a colon or underscore in
    # the right-hand token so dates, fractions, and ordinary slash text do not
    # become hard dataset locks.
    for match in re.finditer(
        r"(?<![A-Za-z0-9_.:-])[A-Za-z0-9_.:-]+/"
        r"([A-Za-z0-9_.:-]*(?::|_)[A-Za-z0-9_.:-]*)"
        r"(?![A-Za-z0-9_.:-])",
        q,
    ):
        value = match.group(1).strip()
        if value:
            positioned.append((match.start(1), value))
    found: list[str] = []
    seen: set[str] = set()
    for _, value in sorted(positioned, key=lambda item: item[0]):
        key = value.casefold()
        if key not in seen:
            found.append(value)
            seen.add(key)
    return found


def extract_explicit_sourcetype(question: str) -> str:
    """Return the first explicit sourcetype for legacy single-scope callers."""
    values = extract_explicit_sourcetypes(question)
    return values[0] if values else ""


def extract_explicit_dataset_locks(question: str) -> dict[str, list[str]]:
    """Build hard dataset locks from exact index/sourcetype names in a question."""
    return {
        "indexes": extract_explicit_indexes(question),
        "sourcetypes": extract_explicit_sourcetypes(question),
    }


def validate_query_dataset_locks(question: str, query: str) -> tuple[bool, str]:
    """Require final SPL to use exactly the analyst's explicit dataset scope."""
    locks = extract_explicit_dataset_locks(question)
    query_text = str(query or "")
    query_indexes = {
        next((part for part in match if part), "").strip().lower()
        for match in re.findall(
            r'\bindex\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_*.:-]+))',
            query_text,
            flags=re.IGNORECASE,
        )
        if any(match)
    }
    query_sourcetypes = {
        next((part for part in match if part), "").strip().lower()
        for match in re.findall(
            r'\bsourcetype\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_*.:/-]+))',
            query_text,
            flags=re.IGNORECASE,
        )
        if any(match)
    }
    locked_indexes = {item.lower() for item in locks["indexes"]}
    locked_sourcetypes = {item.lower() for item in locks["sourcetypes"]}
    if locked_indexes and query_indexes != locked_indexes:
        return False, "explicit_index_lock_violation"
    if locked_sourcetypes and query_sourcetypes != locked_sourcetypes:
        return False, "explicit_sourcetype_lock_violation"
    return True, "dataset_locks_ok"


_SEMANTIC_ROLE_ALIASES: dict[str, tuple[str, ...]] = {
    "http_method": ("http_method", "method", "verb"),
    # Deliberately do not include bare `status`: it is used by many non-HTTP
    # data sources. A verified Phase 3 binding may still normalize a native
    # `status` field into this canonical role.
    "http_status": (
        "http_status", "http status", "status_code", "status code",
        "response_status", "response status", "response_code", "response code",
        "sc_status",
    ),
    "authentication_outcome": (
        "authentication_outcome",
        "authentication outcome",
        "login_outcome",
        "login outcome",
        "logon_outcome",
        "logon outcome",
    ),
    "process_name": (
        "process_name",
        "process name",
        "process",
        "executable",
    ),
    "process_path": (
        "process_path",
        "process path",
        "executable path",
    ),
    "network_action_outcome": (
        "network_action_outcome",
        "action_outcome",
    ),
    "query_name": (
        "query_name",
        "queryname",
        "dns_query",
    ),
    "host": ("host", "hostname", "dest_host", "computer", "system"),
    "user": (
        "user",
        "username",
        "user_name",
        "account",
        "account_name",
        "targetusername",
        "target_user_name",
        "userprincipalname",
        "user_principal_name",
        "principal",
    ),
    "src_ip": (
        "src_ip",
        "src",
        "srcip",
        "clientip",
        "client_ip",
        "sourceip",
        "source_ip",
        "sourceipaddress",
        "source_network_address",
        "ipaddress",
        "ip_address",
        "ip address",
    ),
    "dest_ip": (
        "dest_ip",
        "destinationip",
        "destination_ip",
        "destination ip",
        "observed_dest",
        "observed_dest_ip",
    ),
    "src_port": (
        "src_port",
        "source port",
        "sourceport",
        "src port",
        "sport",
    ),
    "dest_port": (
        "dest_port",
        "destination port",
        "destinationport",
        "dest port",
        "dst port",
        "dport",
    ),
    "operation": ("operation", "eventname", "event_name", "activity"),
    "aws_region": ("aws_region", "awsregion", "aws region"),
    "resource": ("resource", "resourcename", "resource_name", "object", "uri", "url", "target"),
    "query": ("query", "queryname", "query_name", "domain", "requested_domain"),
    "answer": ("answer", "answers", "answer_data", "rdata", "response_value"),
    "resolver": ("resolver", "resolver_ip", "dns_server"),
    "port": ("port", "dest_port", "dstport", "service_port"),
}


def canonical_semantic_role(value: Any) -> str:
    """Return one stable role for analyst labels and known native aliases."""
    lowered = re.sub(r"\s+", " ", str(value or "").strip().casefold())
    compact = lowered.replace(" ", "_")
    for role, aliases in _SEMANTIC_ROLE_ALIASES.items():
        normalized = {str(item).strip().casefold() for item in aliases}
        if lowered == role or compact == role or lowered in normalized or compact in normalized:
            return role
    return compact


def is_known_semantic_role(value: Any) -> bool:
    """Whether a conceptual label has a vocabulary, not a verified source binding."""
    return canonical_semantic_role(value) in _SEMANTIC_ROLE_ALIASES


def semantic_role_aliases(role: Any) -> tuple[str, ...]:
    """Expose the canonical role vocabulary to contract and coverage validators."""
    canonical = canonical_semantic_role(role)
    aliases = _SEMANTIC_ROLE_ALIASES.get(canonical, (canonical,))
    return tuple(dict.fromkeys((canonical, *aliases)))


_COMPOSITION_ROLE_ALIASES: tuple[tuple[str, str], ...] = (
    ("client ip", "src_ip"),
    ("clientip", "src_ip"),
    ("source ip", "src_ip"),
    ("source address", "src_ip"),
    ("src ip", "src_ip"),
    ("src_ip", "src_ip"),
    ("source", "source"),
    ("src", "src_ip"),
    ("ip address", "src_ip"),
    ("ipaddress", "src_ip"),
    ("destination ip", "dest_ip"),
    ("destination address", "dest_ip"),
    ("dest ip", "dest_ip"),
    ("dest_ip", "dest_ip"),
    ("destinationip", "dest_ip"),
    ("observed dest ip", "dest_ip"),
    ("observed_dest_ip", "dest_ip"),
    ("source port", "src_port"),
    ("src port", "src_port"),
    ("src_port", "src_port"),
    ("destination port", "dest_port"),
    ("dest port", "dest_port"),
    ("dst port", "dest_port"),
    ("dest_port", "dest_port"),
    ("user", "user"),
    ("caller", "user"),
    ("username", "user"),
    ("target user name", "user"),
    ("target username", "user"),
    ("targetusername", "user"),
    ("target account", "user"),
    ("user principal name", "user"),
    ("userprincipalname", "user"),
    ("account", "user"),
    ("principal", "user"),
    ("process name", "process_name"),
    ("process_name", "process_name"),
    ("process path", "process_path"),
    ("process_path", "process_path"),
    ("executable path", "process_path"),
    ("process", "process_name"),
    ("executable", "process_name"),
    ("host", "host"),
    ("system", "host"),
    ("computer", "host"),
    ("operation", "operation"),
    ("event name", "operation"),
    ("eventname", "operation"),
    ("activity", "operation"),
    ("method", "operation"),
    ("verb", "operation"),
    ("action", "operation"),
    ("requested path", "resource"),
    ("request path", "resource"),
    ("resource", "resource"),
    ("uri", "resource"),
    ("url", "resource"),
    ("target", "resource"),
    ("query", "query"),
    ("domain", "query"),
    ("requested domain", "query"),
    ("answer", "answer"),
    ("response value", "answer"),
    ("response", "answer"),
    ("resolver", "resolver"),
    ("dns server", "resolver"),
    ("port", "port"),
    ("state", "state"),
    ("status", "state"),
    ("result", "state"),
    ("outcome", "state"),
    ("action", "state"),
)


def _composition_role_hint(value: Any) -> str:
    """Map analyst-facing field language to a stable plan role."""
    text = re.sub(r"\s+", " ", str(value or "").strip().casefold())
    text = re.sub(r"^(?:(?:the|shared|observed|distinct|extracted|literal(?:\s+fields?)?)\s+)+", "", text)
    text = re.sub(r"\s+(?:values?|fields?|sets?)$", "", text)
    for phrase, role in sorted(_COMPOSITION_ROLE_ALIASES, key=lambda item: -len(item[0])):
        if text == phrase or re.search(rf"\b{re.escape(phrase)}\b", text):
            return role
    compact = re.sub(r"[^a-z0-9_.:-]+", "_", text).strip("_")
    return compact if re.fullmatch(r"[a-z_][a-z0-9_.:-]*", compact) else ""


def _composition_field_hints(question: str) -> list[str]:
    """Extract field roles used by value-set/intersection requests."""
    q = str(question or "").casefold()
    found: list[str] = []
    patterns = (
        r"\b(?:collect|retain|preserve)\b[^,.!?;]*?"
        r"\b(?:observed\s+)?(.+?)\s+(?:values?|sets?)\b",
        r"\b(?:both|overlap|intersection)\s+"
        r"([a-z][a-z0-9_.:/ -]*?)\s+and\s+([a-z][a-z0-9_.:/ -]*?)"
        r"(?:\s+(?:fields?|values?))?\s+(?:are\s+)?present\b",
    )
    for pattern in patterns:
        for match in re.finditer(pattern, q, flags=re.IGNORECASE):
            parts = list(match.groups())
            if len(parts) == 1:
                parts = re.split(r"\s+(?:and|&)\s+", parts[0])
            for part in parts:
                role = _composition_role_hint(part)
                if role and role not in found:
                    found.append(role)
    return found


def _composition_dimensions(question: str, existing: list[str]) -> list[str]:
    """Extract grouping roles without treating output-function words as fields."""
    from request_interpretation import analytical_grouping_phrase
    from request_output_contract import explicit_output_columns
    projected_identifiers = {value.casefold() for value in explicit_output_columns(question)}
    q = str(question or "").casefold()
    from analyst_derivations import capture_derivations
    derived_names = {item.output.casefold() for item in capture_derivations(question, "", [])}
    result = list(existing)
    grouping = (
        r"(?:\bgroup(?:ed)?\s+by|\bbreak(?:ed)?\s+down\s+by|"
        r"(?<!represented\s)(?<!denied\s)(?<!blocked\s)(?<!allowed\s)"
        r"(?<!rejected\s)(?<!accepted\s)\bby|\bper|\bfor\s+each|"
        r"through|via|map)\s+(?:the\s+)?(.+?)"
        r"(?=\s+(?:through|via)\b|[!?;]|\.(?![A-Za-z0-9_:-])|$)"
    )
    stop_words = (
        r"(?:values?|records?|events?|results?|outcomes?|activity|activities|"
        r"calculate|compute|sum|divide|as|collect|count|report|show|where|excluding|except|over|during|with|"
        r"that|whose|which|to|from|in|on|using|requiring|retaining|through|via|then|"
        r"rank|order|return|last|past|this|current|today|yesterday|week|month|day|hour|at|"
        r"for|the|percentage|percent|share|ratio|rate|"
        r"distinct|unique|top|ascending|descending|alphabetically|numerically|lexicographically|breaking|ties|at\s+least|more|less|exceeds?|above|below)"
    )
    for match in re.finditer(grouping, q, flags=re.IGNORECASE):
        prefix = q[: match.start()]
        if re.search(r"\b(?:top\s+\d+|rank|ranked|ranking|order|ordered|sort|sorted|ties?)\b[^,.!?;]*$", prefix):
            continue
        fragment = re.split(rf"\s+\b{stop_words}\b", analytical_grouping_phrase(match.group(1)), maxsplit=1)[0]
        if fragment.strip().casefold() == "shared":
            continue
        if re.match(r"for\s+each\b", match.group(0), re.I) and fragment.strip() in {"event", "record"}:
            # Per-event calculation describes evaluation granularity, not a
            # stats BY column named event/record.
            continue
        if re.match(r"^(?:through|via|map)\b", match.group(0), re.IGNORECASE) and not any(
            re.search(rf"\b{re.escape(phrase)}\b", fragment)
            for phrase, _role in _COMPOSITION_ROLE_ALIASES
        ):
            continue
        if "/" in fragment:
            role_alias_present = any(
                re.search(rf"\b{re.escape(phrase)}\b", fragment)
                for phrase, _ in _COMPOSITION_ROLE_ALIASES
            )
            if not role_alias_present:
                continue
        # Compact cross-source notation such as ``src / src_ip`` is one role.
        for part in re.split(r"\s*(?:,|\band\b|&)\s*|/", fragment):
            literal_identity = part.strip().casefold() in projected_identifiers
            original_role = _composition_role_hint(part)
            role = part.strip().casefold() if part.strip().casefold() in derived_names or literal_identity else _composition_role_hint(part)
            if part.strip().casefold() not in derived_names and not literal_identity and role == "source" and re.search(r"\b(?:correlate|shared)\b", q):
                role = "src_ip"
            if part.strip().casefold() not in derived_names and not literal_identity and role == "state" and re.search(
                r"\b(?:http|apache|web|requests?|responses?)\b",
                q,
            ):
                role = "http_status"
            elif part.strip().casefold() not in derived_names and not literal_identity and role == "method" and re.search(
                r"\b(?:http|apache|web|requests?|responses?)\b",
                q,
            ):
                role = "http_method"
            elif part.strip().casefold() not in derived_names and not literal_identity and role == "query" and re.search(
                r"\b(?:dns|event\s*(?:id|code)\s*=?\s*22)\b",
                q,
            ):
                role = "query_name"
            obsolete = {canonical_semantic_role(part), original_role} - projected_identifiers - derived_names - {role}
            result = [value for value in result if value not in obsolete]
            if role and role not in result:
                result.append(role)
    return result


def _comparison_state_field(question: str) -> str:
    q = str(question or "").casefold()
    for phrase, role in (
        ("result_state", "state"),
        ("status_code", "state"),
        ("status", "state"),
        ("result", "state"),
        ("outcome", "state"),
        ("state", "state"),
        ("action", "state"),
    ):
        if re.search(rf"\b{re.escape(phrase)}\b", q):
            return role
    return ""


_SCALAR_AGGREGATE_FUNCTION_ALIASES = {
    "values": "values",
    "list": "list",
    "min": "min",
    "minimum": "min",
    "max": "max",
    "maximum": "max",
    "earliest": "earliest",
    "latest": "latest",
    "first": "first",
    "last": "last",
}
_SCALAR_AGGREGATE_FIELD_ALIASES = {
    "dns query name": "dns_query",
    "dns query names": "dns_query",
    "cloud operation name": "cloud_operation",
    "cloud operation names": "cloud_operation",
    "application identifier": "application_id",
    "application id": "application_id",
    "queue depth": "queue_depth",
}
_SCALAR_AGGREGATE_NON_FIELDS = {
    "available_users",
    "examples",
    "indexes",
    "some_examples",
}


def _scalar_aggregate_field(value: Any) -> str:
    """Normalize one explicitly delimited aggregate-field phrase."""
    text = re.sub(r"\s+", " ", str(value or "").strip().casefold())
    text = re.sub(r"^(?:(?:the|a|an|registered)\s+)+", "", text)
    text = re.sub(r"\s+(?:field|fields)$", "", text).strip()
    if re.search(r"\b(?:activity|activities|events?)\b", text):
        return ""
    if text in _SCALAR_AGGREGATE_FIELD_ALIASES:
        return _SCALAR_AGGREGATE_FIELD_ALIASES[text]
    canonical = canonical_semantic_role(text)
    if canonical != text or canonical in _SEMANTIC_ROLE_ALIASES:
        return canonical
    # Preserve an explicitly named native field verbatim.  In particular,
    # Splunk's ``_time`` must not lose its leading underscore and become the
    # unrelated field ``time`` during requirement capture.
    if re.fullmatch(r"[a-z_][a-z0-9_.:-]*", text):
        return "" if text in _SCALAR_AGGREGATE_NON_FIELDS else text
    candidate = re.sub(r"[^a-z0-9_.:-]+", "_", text).strip("_")
    if candidate in _SCALAR_AGGREGATE_NON_FIELDS:
        return ""
    return candidate if re.fullmatch(r"[a-z_][a-z0-9_.:-]*", candidate) else ""


def _explicit_scalar_aggregate_measures(question: str) -> list[dict[str, str]]:
    """Capture bounded aggregate function+field grammar without broad NLP."""
    q = str(question or "").strip()
    terminator = (
        r"(?=\s+(?:by|per|for\s+each)\s+|\s+for\s+(?:user|account|principal)\b|"
        r"\s+(?:where|during|between|since|before|until|on|today|yesterday|"
        r"last|past|in\s+index\b)\b|[.!?;]|$)"
    )
    captures: list[tuple[str, str, str, bool]] = []
    alias_pattern = re.compile(
        r"\b(?:return|show|calculate|compute)\s+(?:the\s+)?"
        r"(?P<function>values|list|min(?:imum)?|max(?:imum)?|earliest|latest|first|last)\s+"
        r"(?:of\s+)?(?:numeric\s+)?(?P<field>[A-Za-z_][A-Za-z0-9_.:-]*)\s+"
        r"as\s+(?P<alias>[A-Za-z_][A-Za-z0-9_.:-]*)"
        r"(?=\s+(?:by|per|for\s+each)\s+|[,;!?]|\.(?![A-Za-z0-9_:-])|$)", re.I,
    )
    aliased_spans = []
    for match in alias_pattern.finditer(q):
        captures.append((match.group("function"), match.group("field"), match.group("alias").rstrip("."), True))
        aliased_spans.append(match.span())
    patterns = (
        # Explicit `Return/Show FUNCTION of FIELD` forms.
        rf"\b(?:return|show)\s+(?:the\s+)?"
        rf"(?P<function>values|list|min(?:imum)?|max(?:imum)?|earliest|latest|first|last)\s+of\s+"
        rf"(?P<field>[A-Za-z_][A-Za-z0-9_.:/ -]*?){terminator}",
        # First/last additionally support the explicit `value of` noun phrase.
        rf"\b(?:return|show)\s+(?:the\s+)?"
        rf"(?P<function>first|last)\s+value\s+of\s+"
        rf"(?P<field>[A-Za-z_][A-Za-z0-9_.:/ -]*?){terminator}",
        # Concise analytical forms require an explicit grouping boundary.
        r"\b(?P<function>minimum|maximum)\s+(?:of\s+)?"
        r"(?P<field>[A-Za-z_][A-Za-z0-9_.:/ -]*?)"
        r"(?=\s+(?:by|per|for\s+each)\s+)",
        r"\b(?P<function>first|last)\s+value\s+of\s+"
        r"(?P<field>[A-Za-z_][A-Za-z0-9_.:/ -]*?)"
        r"(?=\s+(?:by|per|for\s+each)\s+|[.!?;]|$)",
        # Imperative `List FIELD` is aggregate syntax only with grouping.
        r"^\s*(?P<function>list)\s+(?:the\s+)?"
        r"(?P<field>[A-Za-z_][A-Za-z0-9_.:/ -]*?)"
        r"(?=\s+(?:by|per|for\s+each)\s+)",
    )
    for pattern in patterns:
        for match in re.finditer(pattern, q, flags=re.IGNORECASE):
            if not any(match.start() < end and match.end() > start for start, end in aliased_spans):
                captures.append((match.group("function"), match.group("field"), "", False))

    # Registered extraction followed by `list its values` is values(), not
    # list(), and the antecedent is explicitly bounded by the conjunction.
    antecedent = re.search(
        r"\bextract\s+(?:the\s+)?(?:registered\s+)?"
        r"(?P<field>[A-Za-z_][A-Za-z0-9_.:/ -]*?)\s+"
        r"and\s+list\s+(?:its|their)\s+values\b",
        q,
        flags=re.IGNORECASE,
    )
    if antecedent:
        captures.append(("values", antecedent.group("field"), "", False))

    measures: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw_function, raw_field, explicit_alias, literal_field in captures:
        function = _SCALAR_AGGREGATE_FUNCTION_ALIASES.get(raw_function.casefold(), "")
        field_name = raw_field if literal_field else _scalar_aggregate_field(raw_field)
        signature = (function, field_name)
        if not function or not field_name or signature in seen:
            continue
        seen.add(signature)
        measures.append(
            {
                "function": function,
                "field_hint": field_name,
                "name_hint": explicit_alias or f"{field_name}_{function}",
                "field_is_literal": literal_field,
                # Only this bounded grammar makes the aggregate field an
                # immutable analyst-contract requirement.  Other shape hints
                # (notably the existing composition/value-set machinery) may
                # carry a field hint for planner migration without changing
                # the serialized public requirement contract.
                "explicit_scalar_aggregate": True,
            }
        )
    return measures


def _explicit_count_measures(question: str) -> list[dict[str, Any]]:
    """Capture explicit field occurrences and distinct counts before generic count."""
    q = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', " ", str(question or ""))
    # Preserve complete dotted identifiers; a dot inside a field is not punctuation.
    field = r"(?:API\s+operation\s+names?|(?:source|destination|src|dest|client)\s+IPs?|[A-Za-z_][A-Za-z0-9_:-]*(?:\.[A-Za-z0-9_:-]+)*)"
    patterns = (
        # Analyst aliases attach to their exact aggregate input. Capture each
        # conjunct independently, before unnamed count hints can deduplicate it.
        rf"\b(?P<mode>distinct|unique|non[- ]null)\s+(?P<literal>literal\s+)?(?P<field>{field})"
        rf"(?P<count_noun>\s+(?:values?|strings?|count))?\s+as\s+(?P<alias>[A-Za-z_][A-Za-z0-9_.:-]*)",
        rf"\b(?:count(?:\s+of)?|number\s+of|how\s+many|most|fewest)\s+(?:the\s+)?"
        rf"(?P<mode>non[- ]null|distinct|unique)\s+"
        rf"(?:values?\s+(?:of|in)\s+(?:the\s+)?(?:field\s+)?)?"
        rf"(?P<field>{field})(?![A-Za-z0-9_:-]|\.[A-Za-z0-9_:-])(?:\s+values?)?"
        rf"(?=\s+(?:are\s+)?(?:in|where|by|grouped|per|for|during|over|last|past|made|with|from|and)\b|[,!?;]|\.(?![A-Za-z0-9_:-])|$)",
        rf"\b(?P<mode>count|dc)\s*\(\s*(?P<field>{field})\s*\)"
        rf"(?:\s+as\s+(?P<alias>[A-Za-z_][A-Za-z0-9_.:-]*))?",
        rf"\b(?:(?P<mode>count)\s+(?:all\s+|the\s+)?)?"
        rf"(?P<event_count>events?|requests?|records?)\s+as\s+(?P<alias>[A-Za-z_][A-Za-z0-9_.:-]*)",
    )
    result: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for pattern in patterns:
        for match in re.finditer(pattern, q, re.IGNORECASE):
            event_count = bool(match.groupdict().get("event_count"))
            if ((match.groupdict().get("count_noun") or "").strip().casefold() in {"value", "values", "string", "strings"}
                or event_count and not match.groupdict().get("mode")):
                # Unique value-set outputs are values(), not cardinalities.
                # A coordinated ``count distinct F ... and distinct G values``
                # clause carries the explicit count verb across conjunctions.
                clause_prefix = re.split(r"[;!?\n]|\.(?![A-Za-z0-9_:-])", q[:match.start()])[-1]
                count_context = re.search(r"\bcount\b(?!.*\b(?:return|show|display|collect|retain|preserve)\b)", clause_prefix, re.I)
                if not count_context:
                    continue
                if event_count and re.search(r"\b(?:failed|unsuccessful|successful|denied|allowed|error)\s*$", clause_prefix, re.I):
                    continue
            function = "dc" if (match.groupdict().get("mode") or "count").casefold() in {"distinct", "unique", "dc"} else "count"
            raw_field = match.groupdict().get("field") or ""
            # Pluralize human role phrases without altering literal identifiers.
            role_phrase = re.sub(r"(?i)\bIPs$", "IP", raw_field) if " " in raw_field else raw_field
            human_plural = {"users": "user", "hosts": "host", "sources": "source", "uris": "uri", "processes": "process_name"}
            field_name = _scalar_aggregate_field({"api operation name": "eventName", "api operation names": "eventName"}.get(role_phrase.casefold(), human_plural.get(role_phrase.casefold(), role_phrase)))
            # A field-shaped singular token is an explicit source name even
            # when lowercase (host, src_ip). Plural human labels and phrases
            # remain conceptual roles requiring an environment binding.
            literal_field = bool(match.groupdict().get("literal")) or (bool(raw_field) and not re.search(r"\s", raw_field) and raw_field.casefold() not in human_plural)
            if literal_field:
                field_name = raw_field
            if (not field_name and not event_count) or (function, field_name) in seen:
                continue
            seen.add((function, field_name))
            result.append({
                "function": function,
                "field_hint": field_name,
                "name_hint": (match.groupdict().get("alias") or "").rstrip(".,;!?") or (f"distinct_{field_name}" if function == "dc" else f"{field_name}_count"),
                "explicit_count_field": not event_count,
                "field_is_literal": literal_field,
            })
    return result


def _explicit_sum_avg_measures(question: str) -> list[dict[str, str]]:
    """Capture analyst-explicit sum/avg fields without wildcard equivalence."""
    q = str(question or "").strip()
    q = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', " ", q)
    prefix = r"(?:^|[.!?;]\s*|\b(?:show|return|calculate|compute)\s+)"
    terminator = (
        r"(?=\s+(?:by|per|for\s+each)\s+|\s+for\s+(?:user|account|principal|"
        r"\d{3}\s+[A-Za-z]+\s+requests?)\b|\s+(?:where|during|between|since|"
        r"before|until|on|today|yesterday|last|past|excluding|except|"
        r"in\s+index\b)\b|[.!?;]|$)"
    )
    patterns = (
        rf"\b(?P<function>sum|average|avg|mean)\s+(?:of\s+)?(?:numeric\s+)?"
        rf"(?P<field>[A-Za-z_][A-Za-z0-9_.:-]*)\s+as\s+"
        rf"(?P<alias>[A-Za-z_][A-Za-z0-9_.:-]*)(?=\s+(?:and|by|per|for|ordered|alphabetically)\b|[,;!?]|\.(?![A-Za-z0-9_:-])|$)",
        rf"\b(?P<function>sum|average|avg|mean)\s+(?:of\s+)?"
        rf"(?P<field>[A-Za-z_][A-Za-z0-9_.:-]*)(?=\s+and\s+(?:divide|multiply)\s+that\s+(?:sum|average|mean)\b)",
        rf"{prefix}(?P<function>sum|average|avg|mean)\s+of\s+(?:the\s+)?"
        rf"(?P<field>[A-Za-z_][A-Za-z0-9_.:-]*?){terminator}",
        rf"{prefix}(?P<function>sum|average|avg|mean)\s+"
        rf"(?P<field>[A-Za-z_][A-Za-z0-9_.:-]*?){terminator}",
        rf"\b(?P<function>sum|avg)\s*\(\s*"
        rf"(?P<field>[A-Za-z_][A-Za-z0-9_.:-]*)\s*\)",
    )
    functions = {
        "sum": "sum",
        "average": "avg",
        "avg": "avg",
        "mean": "avg",
    }
    measures: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for pattern in patterns:
        for match in re.finditer(pattern, q, flags=re.IGNORECASE):
            function = functions[match.group("function").casefold()]
            raw_field = match.group("field")
            exact = bool(match.groupdict().get("alias")) or bool(re.match(r"\s+and\s+(?:divide|multiply)\b", q[match.end():], re.I))
            field_name = raw_field if exact else _scalar_aggregate_field(raw_field)
            signature = (function, field_name)
            if not field_name or signature in seen:
                continue
            seen.add(signature)
            measures.append(
                {
                    "function": function,
                    "field_hint": field_name,
                    "name_hint": (match.groupdict().get("alias") or "").rstrip(".") or f"{field_name}_{function}",
                    "field_is_literal": exact,
                    "explicit_measure_field": True,
                }
            )
    return measures


def _mask_negated_measure_assumptions(question: str) -> str:
    """Described assumptions are not additional analytical operations.

    Negation is local to an explanatory assume/treat clause. Actual analytical
    instructions and unrelated clauses keep their original polarity.
    """
    return re.sub(
        r"\b(?:do\s+)?not\s+(?:assume(?:d)?|consider(?:ed)?|treat(?:ed)?|interpret(?:ed)?)\b[^.!?;]*?"
        r"(?=[.!?;]|$|,\s*(?:(?:and|but)\s+)?(?:count|return|show|calculate|compute|extract|keep|group)\b|"
        r"\s+(?:and|but)\s+(?:count|return|show|calculate|compute|extract|keep|group)\b)",
        lambda match: " " * len(match.group(0)), str(question or ""), flags=re.I,
    )


def infer_analytical_shape_hints(question: str) -> dict[str, Any]:
    """Derive reusable, non-authoritative plan-shape hints without inventing literals."""
    from request_output_contract import requested_rex
    rex = requested_rex(question)
    q = _mask_negated_measure_assumptions((rex.prose(question) if rex else str(question or "")).strip())
    # A generated or analyst-supplied exclusion clause constrains scope; the
    # word "sources" in it is not a request to group by Splunk ``sourcetype``.
    q = re.sub(
        r"^\s*exclude\s+[A-Za-z0-9_.:-]+\s+sources?\s*[.!?]\s*",
        "",
        q,
        flags=re.IGNORECASE,
    )
    q_lower = q.lower()
    dimensions = infer_question_dimensions(q)
    locks = extract_explicit_dataset_locks(q)

    from analyst_derivations import capture_derivations
    derived_names = {item.output.casefold() for item in capture_derivations(q, "", [])}
    requested_dimensions: list[str] = []
    role_names = {
        "index": "index",
        "indexes": "index",
        "sourcetype": "sourcetype",
        "sourcetypes": "sourcetype",
        "host": "host",
        "hosts": "host",
        "user": "user",
        "users": "user",
        "username": "user",
        "source ip": "src_ip",
        "source address": "src_ip",
        "src ip": "src_ip",
        "src_ip": "src_ip",
        "client ip": "src_ip",
        "client_ip": "src_ip",
        "source": "source",
        "sources": "source",
        "destination ip": "dest_ip",
        "destination address": "dest_ip",
        "dest ip": "dest_ip",
        "dest_ip": "dest_ip",
        "source port": "src_port",
        "src port": "src_port",
        "src_port": "src_port",
        "destination port": "dest_port",
        "dest port": "dest_port",
        "dst port": "dest_port",
        "dest_port": "dest_port",
        "status": "status",
        "method": "method",
        "requested path": "resource",
        "request path": "resource",
        "uri": "uri",
        "user agent": "user_agent",
        "process": "process_name",
        "processes": "process_name",
        "process name": "process_name",
        "process_name": "process_name",
        "executable": "process_name",
        "process path": "process_path",
        "process paths": "process_path",
        "process_path": "process_path",
        "executable path": "process_path",
    }
    for phrase, role in role_names.items():
        if phrase.casefold() in derived_names:
            role = phrase.casefold()
        if phrase in {"source", "sources"} and re.search(
            r"\bsource\s+(?:ips?|addresses?)\b",
            q_lower,
        ):
            continue
        if phrase in {"process", "processes"} and re.search(
            r"\b(?:by|per|for each|top\s+\d+)\s+(?:the\s+)?process\s+paths?\b",
            q_lower,
        ):
            continue
        if re.search(rf"\b(?:by|per|for each)\s+(?:the\s+)?{re.escape(phrase)}s?\b", q_lower):
            if role not in requested_dimensions:
                requested_dimensions.append(role)
        if re.search(rf"\btop\s+\d+\s+(?:the\s+)?{re.escape(phrase)}s?\b", q_lower):
            if role not in requested_dimensions:
                requested_dimensions.append(role)
    ranked_inventory = re.search(
        r"\btop\s+\d+\s+(?:non[- ]internal\s+)?(indexes|sourcetypes)\b",
        q_lower,
    )
    if ranked_inventory:
        role = "index" if ranked_inventory.group(1) == "indexes" else "sourcetype"
        if role not in requested_dimensions:
            requested_dimensions.append(role)
    requested_dimensions = _composition_dimensions(q, requested_dimensions)
    if (
        "source" in requested_dimensions
        and re.search(r"\b(?:top\s+\d+|rank|busiest)\b", q_lower)
        and re.search(r"\bsource\s+values?\b", q_lower)
        and re.search(r"\b(?:distinct|unique|cardinality)\b", q_lower)
    ):
        # In compound top-N cardinality prompts, bare "source values" is an
        # ambiguous mutation placeholder rather than an explicit Splunk
        # ``source`` field request. The typed plan retains field authority.
        requested_dimensions = [
            item for item in requested_dimensions if item != "source"
        ]
    if "src_ip" in requested_dimensions and re.search(
        r"\bsource\s+(?:ips?|addresses?)\b",
        q_lower,
    ):
        requested_dimensions = [
            role for role in requested_dimensions if role != "source"
        ]
    grouping_clause_match = re.search(
        r"(?:\bgroup(?:ed)?\s+by|\bbreak(?:ed)?\s+down\s+by|"
        r"(?<!represented\s)(?<!denied\s)(?<!blocked\s)(?<!allowed\s)"
        r"(?<!rejected\s)(?<!accepted\s)\bby|"
        r"\bper|\bfor\s+each)\s+"
        r"(?:the\s+)?(.+)",
        q_lower,
    )
    from request_interpretation import analytical_grouping_phrase
    from request_output_contract import explicit_output_columns
    projected_identifiers = set(explicit_output_columns(q))
    projected_group_identifiers = {value.casefold() for value in projected_identifiers}
    grouping_clause = ""
    dimensions_exact = False
    if grouping_clause_match:
        # An explicit grouping clause is the analyst's complete dimension set.
        # Multi-operation correlation/collection requests can legitimately
        # carry additional structural dimensions owned by those operations.
        dimensions_exact = False
        grouping_clause = re.split(
            r"\s+(?:and\s+)?\b(?:for|where|excluding|except|from|to|during|between|"
            r"since|before|until|today|yesterday|last|this|current|at|"
            r"collect|retain|preserve|show|"
            r"display|return|calculate|compute|sum|divide|as|count|report|rank|order|percentage|percent|"
            r"share|ratio|ascending|descending|alphabetically|numerically|lexicographically|breaking|ties)\b",
            analytical_grouping_phrase(grouping_clause_match.group(1)),
            maxsplit=1,
        )[0]
        grouping_clause = re.split(r"[;\n]|\.(?![A-Za-z0-9_:-])", grouping_clause, maxsplit=1)[0]
        for part in re.split(r"\s*(?:,|\band\b|&)\s*", grouping_clause):
            literal_identity = part.strip().casefold() in projected_group_identifiers
            role = part.strip().casefold() if part.strip().casefold() in derived_names or literal_identity else _composition_role_hint(part)
            if part.strip().casefold() not in derived_names and not literal_identity and role == "source" and (
                re.search(
                    r"\b(?:collect|compare|correlate|join|shared|through|percentage|percent|share|ratio)\b",
                    q_lower,
                )
                or "%" in q_lower
            ):
                role = "src_ip"
                requested_dimensions = [
                    item for item in requested_dimensions if item != "source"
                ]
            if part.strip().casefold() not in derived_names and not literal_identity and role == "state" and re.search(
                r"\b(?:http|apache|web|requests?|responses?)\b",
                q_lower,
            ):
                role = "http_status"
            elif part.strip().casefold() not in derived_names and not literal_identity and role == "method" and re.search(
                r"\b(?:http|apache|web|requests?|responses?)\b",
                q_lower,
            ):
                role = "http_method"
            elif part.strip().casefold() not in derived_names and not literal_identity and role == "query" and re.search(
                r"\b(?:dns|event\s*(?:id|code)\s*=?\s*22)\b",
                q_lower,
            ):
                role = "query_name"
            known_role = any(role == candidate for _phrase, candidate in _COMPOSITION_ROLE_ALIASES)
            known_role = known_role or role in {
                "http_status",
                "http_method",
                "query_name",
            }
            if (known_role or literal_identity or part.strip().casefold() in derived_names) and role not in requested_dimensions:
                requested_dimensions.append(role)
    for role in dimensions.get("entities", []):
        if role not in requested_dimensions and re.search(
            rf"\b{re.escape(role.replace('_', ' '))}s?\b",
            grouping_clause,
        ):
            requested_dimensions.append(role)
    if "src_ip" in requested_dimensions and re.search(
        r"\bsource\s+(?:ip|address)(?:es)?\b",
        q_lower,
    ):
        requested_dimensions = [
            role for role in requested_dimensions if role != "source"
        ]
    measures: list[dict[str, str]] = []
    from report_language import count_language, report_shape
    measure_text = count_language(q)
    if re.search(r"\bcounts?\b", measure_text, re.I) or any(
        phrase in q_lower
        for phrase in (
            "how many",
            "number of",
            "total events",
            "total requests",
            "event volume",
            "volume of",
            "percentage of events",
            "share of events",
            "proportion of events",
        )
    ):
        measures.append({"function": "count", "name_hint": "events"})
    cardinality_entity = re.search(
        r"\b(?:how many|number of|count of|total number of)\s+"
        r"(indexes?|sourcetypes?|hosts?)\b",
        q_lower,
    )
    if cardinality_entity:
        label = cardinality_entity.group(1).casefold()
        field_name = (
            "index"
            if label.startswith("index")
            else "sourcetype"
            if label.startswith("sourcetype")
            else "host"
        )
        measures = [
            item
            for item in measures
            if item.get("function") != "count"
        ]
        measures.append(
            {
                "function": "dc",
                "field_hint": field_name,
                "name_hint": f"{field_name}_count",
            }
        )
    if (
        re.search(r"\btop\s+\d+\b", q_lower)
        and re.search(r"\b(?:requests?|events?|records?|activity)\b", q_lower)
        and not measures
    ):
        measures.append({"function": "count", "name_hint": "events"})
    if (
        re.search(r"\btop\s+\d+\s+process(?:\s+paths?|es)?\b", q_lower)
        and ({"process_name", "process_path"} & set(requested_dimensions))
        and not measures
    ):
        measures.append({"function": "count", "name_hint": "events"})
    if (
        re.search(r"\btop\s+\d+\s+(?:source|src|destination|dest|dst)\s+ports?\b", q_lower)
        and ({"src_port", "dest_port"} & set(requested_dimensions))
        and not measures
    ):
        measures.append({"function": "count", "name_hint": "events"})
    explicit_counts = _explicit_count_measures(measure_text)
    distinct = re.search(
        r"\b(?:distinct|unique)\s+(hosts?|users?|source ips?|src ips?|client ips?|source ports?|src ports?|destination ports?|dest ports?|dst ports?|sources?|process(?:\s+paths?|es)?|uris?|values?)\b",
        q_lower,
    )
    # Bare "values" is a prose noun, not a field named value. A distinct
    # aggregate needs the explicit input grammar above; explanatory dedup and
    # sorted output descriptions cannot invent dc(value).
    if distinct and distinct.group(1).casefold() not in {"value", "values"}:
        if re.search(r"\b(?:how many|number of)\s+(?:distinct|unique)\b", q_lower):
            measures = [item for item in measures if item.get("function") != "count"]
        distinct_label = distinct.group(1).casefold()
        singular = (
            "process_path"
            if distinct_label in {"process path", "process paths"}
            else "src_port"
            if distinct_label in {"source port", "source ports", "src port", "src ports"}
            else "dest_port"
            if distinct_label in {"destination port", "destination ports", "dest port", "dest ports", "dst port", "dst ports"}
            else "process"
            if distinct_label in {"process", "processes"}
            else distinct_label.rstrip("s")
        )
        field_hint = role_names.get(singular, singular.replace(" ", "_"))
        if not any(item.get("function") == "dc" and item.get("field_is_literal") is True
                   and str(item.get("field_hint", "")).casefold() == distinct_label
                   for item in explicit_counts):
            measures.append({"function": "dc", "field_hint": field_hint, "name_hint": f"distinct_{field_hint}", "explicit_count_field": True})
    if explicit_counts:
        # The count verb in "count distinct X" does not request a second
        # event count. Keep one only when a separate event count is explicit.
        independent_event_count = any(item["function"] == "count" and not item["field_hint"] for item in explicit_counts) or bool(re.search(
            r"\b(?:counts?\s+(?:of\s+)?|number\s+of\s+|how\s+many\s+|total\s+)(?:(?:all|the|[A-Za-z_]+)\s+)?(?:events?|requests?|records?)\b",
            q_lower,
        ))
        if not independent_event_count:
            measures = [item for item in measures if item.get("function") != "count"]
        for explicit in explicit_counts:
            measures = [item for item in measures if not (
                item.get("function") == explicit["function"]
                and (item.get("field_hint") or "") == explicit["field_hint"]
            )]
            measures.append(explicit)
    explicit_sum_avg = _explicit_sum_avg_measures(q)
    measures.extend(explicit_sum_avg)
    if grouping_clause_match:
        dimensions_exact = not (
            bool(re.search(
                r"\b(?:collect|retain|preserve|compare|correlate|join|through|"
                r"intersection|overlap|percentage|percent|share|ratio)\b",
                q_lower,
            ))
            or "%" in q_lower
        )
    for phrase, function in (
        ("average", "avg"),
        ("mean", "avg"),
        ("sum", "sum"),
        ("earliest", "earliest"),
        ("latest", "latest"),
        ("first seen", "earliest"),
        ("last seen", "latest"),
    ):
        # Earliest/latest are also chronology and ranking adjectives. Only
        # explicit field/value/time grammar can introduce those aggregates;
        # a request for the earliest N buckets cannot invent earliest().
        if phrase in {"earliest", "latest"} and not re.search(
            rf"\b{phrase}\s+(?:of|values?|timestamps?|time|_time)\b|\b{phrase}\s*\(", q_lower,
        ):
            continue
        if re.search(rf"\b{re.escape(phrase)}\b", q_lower) and not any(
            item.get("function") == function for item in measures
        ):
            measures.append({"function": function, "field_hint": "", "name_hint": phrase.replace(" ", "_")})

    for explicit_measure in _explicit_scalar_aggregate_measures(q):
        # The generic earliest/latest shape detector deliberately carries no
        # field authority.  When the bounded explicit grammar proves a field,
        # replace that weaker same-function hint rather than serializing two
        # required measures for one analyst request.
        measures = [
            item
            for item in measures
            if not (
                item.get("function") == explicit_measure["function"]
                and not str(item.get("field_hint", "")).strip()
                and item.get("explicit_scalar_aggregate") is not True
            )
        ]
        if not any(
            item.get("function") == explicit_measure["function"]
            and item.get("field_hint", "") == explicit_measure["field_hint"]
            for item in measures
        ):
            measures.append(explicit_measure)

    value_fields = _composition_field_hints(q)
    if value_fields:
        for field_name in value_fields:
            measures.append(
                {
                    "function": "values",
                    "field_hint": field_name,
                    "name_hint": f"{field_name}_values",
                }
            )

    state_field = _comparison_state_field(q)
    has_positive = bool(re.search(r"\b(success(?:ful)?|succeeded|allowed|ok|good)\b", q))
    has_negative = bool(
        re.search(r"\b(unsuccess(?:ful)?|failed?|failure|denied|error|bad|non-good)\b", q)
    )
    if state_field and has_positive and has_negative:
        positive_literal = "allowed" if "allowed" in q else "ok" if re.search(r"\bok\b", q) else "success"
        if has_positive:
            measures.append(
                {
                    "function": "count",
                    "name_hint": "successful_events",
                    "condition": {"field": state_field, "operator": "eq", "value": positive_literal},
                }
            )
        if has_negative:
            measures.append(
                {
                    "function": "count",
                    "name_hint": "unsuccessful_events",
                    "condition": {"field": state_field, "operator": "neq", "value": positive_literal},
                }
            )

    explicit_filters: list[dict[str, Any]] = []
    for match in re.finditer(
        r"\b([A-Za-z_][A-Za-z0-9_.:-]*)\s*(=|!=|>=|<=|>|<)\s*"
        r'(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_.:/-]+))',
        q,
    ):
        field_name, symbol = match.group(1), match.group(2)
        if field_name.lower() in {"index", "sourcetype", "earliest", "latest", "earliest_time", "latest_time"}:
            continue
        quoted = match.group(3) is not None or match.group(4) is not None
        value = _clean_explicit_assignment_value(
            next((part for part in match.groups()[2:] if part is not None), ""),
            quoted=quoted,
        )
        if re.fullmatch(r"-?\d+", value):
            value = int(value)
        elif re.fullmatch(r"-?\d+\.\d+", value):
            value = float(value)
        operator = {"=": "eq", "!=": "neq", ">": "gt", ">=": "gte", "<": "lt", "<=": "lte"}[symbol]
        explicit_filters.append({"field": field_name, "operator": operator, "value": value})

    thresholds: list[dict[str, Any]] = []
    threshold_small_words = "|".join(
        re.escape(word)
        for word, value in sorted(
            _CARDINAL_SMALL.items(),
            key=lambda item: (-len(item[0]), item[0]),
        )
        if value > 0
    )
    threshold_unit_words = "|".join(
        re.escape(word)
        for word, value in sorted(
            _CARDINAL_SMALL.items(),
            key=lambda item: (-len(item[0]), item[0]),
        )
        if 0 < value < 10
    )
    threshold_tens_words = "|".join(
        re.escape(word)
        for word in sorted(_CARDINAL_TENS, key=lambda item: (-len(item), item))
    )
    threshold_word_number = (
        rf"(?:{threshold_small_words}|"
        rf"(?:{threshold_tens_words})(?:[- ](?:{threshold_unit_words}))?)"
    )
    threshold_value_pattern = rf"(?:\d+(?:\.\d+)?|{threshold_word_number})"
    threshold = re.search(
        r"\b(at least|more than|greater than|over|fewer than|less than|at most|"
        rf"exceeds?|exceeding|above|below)\s+({threshold_value_pattern})\b",
        q_lower,
    )
    if threshold:
        raw_threshold_value = threshold.group(2)
        parsed_threshold_value: int | float | None
        if re.fullmatch(r"\d+(?:\.\d+)?", raw_threshold_value):
            parsed_threshold_value = (
                float(raw_threshold_value)
                if "." in raw_threshold_value
                else int(raw_threshold_value)
            )
        else:
            parsed_threshold_value = _parse_cardinal_words(raw_threshold_value)
        if parsed_threshold_value is not None:
            thresholds.append(
                {
                    "operator": {
                        "at least": "gte",
                        "more than": "gt",
                        "greater than": "gt",
                        "over": "gt",
                        "fewer than": "lt",
                        "less than": "lt",
                        "at most": "lte",
                        "exceed": "gt",
                        "exceeds": "gt",
                        "exceeding": "gt",
                        "above": "gt",
                        "below": "lt",
                    }[threshold.group(1)],
                    "value": parsed_threshold_value,
                }
            )

    # A plural role followed by this exact quantified event construction is a
    # grouped aggregate, not an implicit identity literal.  Keep this narrow:
    # ordinary prose such as "more than 5 users" and "users alice and bob"
    # must continue through their existing grammar paths.
    grouped_user_event_threshold = re.search(
        r"\busers\s+with\s+more\s+than\s+([1-9]\d*)\s+events\b",
        q_lower,
    )
    if grouped_user_event_threshold:
        if "user" not in requested_dimensions:
            requested_dimensions.append("user")
        dimensions_exact = True
        if not any(
            item.get("function") == "count"
            and not isinstance(item.get("condition"), dict)
            for item in measures
        ):
            measures.append({"function": "count", "name_hint": "events"})
        # Replace the generic numeric hint above with an analytical threshold
        # tied to the ordinary event-count measure.  The function, rather than
        # a generated SPL alias, is the analyst-owned identity here.
        thresholds = [
            {
                "measure_function": "count",
                "operator": "gt",
                "post_aggregation": True,
                "value": int(grouped_user_event_threshold.group(1)),
            }
        ]
    grouped_role_threshold = re.search(
        r"\b(?P<role>users?|hosts?|source\s+ips?|destination\s+ips?|"
        r"source\s+ports?|destination\s+ports?|http\s+status(?:\s+codes?)?|"
        r"http\s+methods?|process\s+names?)\s+with\s+"
        r"(?P<quantifier>at\s+least|more\s+than|greater\s+than|over|"
        r"fewer\s+than|less\s+than|at\s+most|above|below)\s+"
        rf"(?P<value>[1-9]\d*(?:\.\d+)?|{threshold_word_number})\s+"
        r"(?:(?:failed|successful|accepted|rejected|denied|blocked|"
        r"get|post|put|patch|delete|head|options)\s+)?"
        r"(?:events?|requests?|connections?|logins?|logons?|executions?|calls?)\b",
        q_lower,
    )
    if grouped_role_threshold:
        role_text = re.sub(r"\s+", " ", grouped_role_threshold.group("role"))
        role = {
            "user": "user",
            "users": "user",
            "host": "host",
            "hosts": "host",
            "source ip": "src_ip",
            "source ips": "src_ip",
            "destination ip": "dest_ip",
            "destination ips": "dest_ip",
            "source port": "src_port",
            "source ports": "src_port",
            "destination port": "dest_port",
            "destination ports": "dest_port",
            "http status": "http_status",
            "http status code": "http_status",
            "http status codes": "http_status",
            "http method": "http_method",
            "http methods": "http_method",
            "process name": "process_name",
            "process names": "process_name",
        }[role_text]
        if role not in requested_dimensions:
            requested_dimensions.append(role)
        dimensions_exact = True
        measures = [
            item
            for item in measures
            if not (
                item.get("function") == "count"
                and isinstance(item.get("condition"), dict)
            )
        ]
        if not any(
            item.get("function") == "count"
            and not isinstance(item.get("condition"), dict)
            for item in measures
        ):
            measures.append(
                {
                    "function": "count",
                    "name_hint": (
                        "request_count"
                        if re.search(r"\brequests?\b", grouped_role_threshold.group(0))
                        else "events"
                    ),
                }
            )
        operator = {
            "at least": "gte",
            "more than": "gt",
            "greater than": "gt",
            "over": "gt",
            "fewer than": "lt",
            "less than": "lt",
            "at most": "lte",
            "above": "gt",
            "below": "lt",
        }[re.sub(r"\s+", " ", grouped_role_threshold.group("quantifier"))]
        raw_value = grouped_role_threshold.group("value")
        parsed_value = (
            float(raw_value)
            if re.fullmatch(r"\d+\.\d+", raw_value)
            else int(raw_value)
            if raw_value.isdigit()
            else _parse_cardinal_words(raw_value)
        )
        thresholds = [
            {
                "measure_function": "count",
                "operator": operator,
                "post_aggregation": True,
                "value": parsed_value,
            }
        ]

    time_bin = ""
    invalid_time_bin = False
    # An analyst-owned aggregation interval is distinct from an event search
    # window (for example, ``last 15 minutes``). Keep this grammar narrow so
    # ordinary durations, timeouts, and session lengths never create a bin.
    interval_match = re.search(
        r"\bin\s+([1-9]\d*)[ -]minutes?\s+intervals?\b",
        q_lower,
    )
    invalid_interval_match = re.search(
        r"\bin\s+(?:0\d*|-\d+|[a-z]+)[ -]minutes?\s+intervals?\b",
        q_lower,
    )
    if interval_match:
        time_bin = f"{interval_match.group(1)}m"
    elif invalid_interval_match:
        invalid_time_bin = True
    time_match = re.search(
        r"\b(?:every|per)\s+(\d+\s*)?(second|minute|hour|day|week)s?\b",
        q_lower,
    )
    if not time_bin and not invalid_time_bin and time_match:
        number = (time_match.group(1) or "1").strip()
        unit = {"second": "s", "minute": "m", "hour": "h", "day": "d", "week": "w"}[time_match.group(2)]
        time_bin = f"{number}{unit}"
    elif not time_bin and not invalid_time_bin:
        adverbial_bin = re.search(
            r"\b(second-by-second|minutely|hourly|daily|weekly)\b",
            q_lower,
        )
        if adverbial_bin:
            time_bin = {
                "second-by-second": "1s",
                "minutely": "1m",
                "hourly": "1h",
                "daily": "1d",
                "weekly": "1w",
            }[adverbial_bin.group(1)]
        bucket_match = re.search(
            r"\b(\d+)[ -]?(second|minute|hour|day|week)s?\s+(?:utc(?:[- ]midnight[- ]aligned)?\s+)?(?:bucket|buckets|bin|bins)\b",
            q_lower,
        )
        if not time_bin and bucket_match:
            unit = {
                "second": "s",
                "minute": "m",
                "hour": "h",
                "day": "d",
                "week": "w",
            }[bucket_match.group(2)]
            time_bin = f"{bucket_match.group(1)}{unit}"
    if not time_bin and any(phrase in q_lower for phrase in ("over time", "timeline", "time series", "trend")):
        time_bin = "1h"

    word_numbers = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
                    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
                    "eleven": 11, "twelve": 12}
    word_bucket = re.search(
        r"\b(" + "|".join(word_numbers) + r")[ -](second|minute|hour|day|week)s?\s+(?:utc(?:[- ]midnight[- ]aligned)?\s+)?(?:buckets?|bins?)\b",
        q_lower,
    )
    if not time_bin and not invalid_time_bin and word_bucket:
        time_bin = str(word_numbers[word_bucket.group(1)]) + {
            "second": "s", "minute": "m", "hour": "h", "day": "d", "week": "w"
        }[word_bucket.group(2)]
    ranking: dict[str, Any] = {}
    top_match = re.search(r"\btop\s+(\d+)\b", q_lower)
    word_top_match = re.search(
        r"\b(" + "|".join(word_numbers) + r")\s+(?:busiest|highest|most\s+frequent|largest)\b", q_lower)
    ranked_literal_match = re.search(
        r"\b(?:find|show|rank|return)\s+(?:the\s+)?(?P<number>[1-9]\d*|" + "|".join(word_numbers) +
        r")\s+(?P<field>[A-Za-z_][A-Za-z0-9_.:]*)\s+values\s+with\s+(?:the\s+)?"
        r"(?P<direction>fewest|lowest|smallest|least|most|highest|largest|greatest)\s+"
        r"(?:events|sum|average|avg|mean|min(?:imum)?|max(?:imum)?)\b", q, re.I)
    ranked_set_match = ranked_literal_match or re.search(
        r"\brank\s+(?:the\s+)?(?P<number>[1-9]\d*|" + "|".join(word_numbers) +
        r")\s+(?:[A-Za-z_][A-Za-z0-9_ -]*?|\([A-Za-z_][A-Za-z0-9_, .-]*\)\s+pairs?)\s+with\s+the\s+"
        r"(?P<direction>fewest|lowest|smallest|most|highest|largest)\b", q_lower)
    ranked_metric_match = re.search(
        r"\b(?:find|show|rank|return)\s+(?:the\s+)?(?P<number>[1-9]\d*|" + "|".join(word_numbers) +
        r")\s+(?:[A-Za-z_][A-Za-z0-9_.:]*\s+)?(?:groups|clients|rows|results)\s+with\s+(?:the\s+)?"
        r"(?P<direction>fewest|lowest|smallest|least|most|highest|largest|greatest)\s+[A-Za-z_][A-Za-z0-9_.:]*\b", q, re.I,
    ) or re.search(
        r"\b(?:find|show|rank|return)\s+(?:the\s+)?(?P<number>[1-9]\d*|" + "|".join(word_numbers) +
        r")\s+(?P<direction>fewest|lowest|smallest|least|most|highest|largest|greatest)\s+"
        r"[A-Za-z_][A-Za-z0-9_.:]*\s+values\b", q, re.I,
    )
    bounded_return = re.search(
        r"\b(?:return|show|list)\s+(?:the\s+)?(?:(?P<chronology>first|earliest|latest)\s+|up\s+to\s+)"
        r"(?P<number>[1-9]\d*|" + "|".join(word_numbers) + r")\s+(?:rows|groups|buckets|results|events)\b", q_lower,
    )
    if top_match:
        ranking = {"direction": "desc", "limit": int(top_match.group(1))}
    elif word_top_match:
        ranking = {"direction": "desc", "limit": word_numbers[word_top_match.group(1)]}
    elif ranked_set_match or ranked_metric_match:
        ranked_match = ranked_set_match or ranked_metric_match
        number = ranked_match.group("number").casefold()
        ranking = {
            "direction": "asc" if ranked_match.group("direction").casefold() in {"fewest", "lowest", "smallest", "least"} else "desc",
            "limit": int(number) if number.isdigit() else word_numbers[number],
        }
    elif bounded_return:
        number = bounded_return.group("number")
        chronology = bounded_return.group("chronology")
        direction = "desc" if chronology == "latest" else "asc"
        if chronology in {"first", None} and re.search(r"\border(?:ed)?\b[^.!?;]*\bdescending\b", q_lower):
            direction = "desc"
        ranking = {"direction": direction, "limit": int(number) if number.isdigit() else word_numbers[number]}
    elif re.search(r"\b(?:rank|ranking)\b.*\b(?:highest|largest|most|descending)\b", q_lower):
        ranking = {"direction": "desc"}
    elif re.search(r"\b(?:rank|ranking)\b.*\b(?:lowest|smallest|least|ascending)\b", q_lower):
        ranking = {"direction": "asc"}

    if not requested_dimensions and re.search(
        r"\b(?:count|how many|number of)\b|\b(?:single|one)\s+(?:number|value)\b",
        q_lower,
    ) and not (
        re.search(
            r"\b(?:collect|retain|preserve|compare|correlate|join|through|"
            r"intersection|overlap|percentage|percent|share|ratio)\b",
            q_lower,
        )
        or "%" in q_lower
        or bool(re.search(
            r"\b(?:top\s+\d+|rank|busiest)\b.*\b(?:distinct|unique|cardinality)\b",
            q_lower,
        ))
    ) and not re.search(
        r"\bfor\s+(?:the\s+)?(?:user|account)\s+(?:=\s*)?[A-Za-z0-9_.@\\$-]+",
        q,
    ):
        dimensions_exact = True

    comparisons: list[dict[str, Any]] = []
    if re.search(r"\b(?:compare|comparison|versus|vs\.?|against)\b", q_lower):
        comparisons.append({"kind": "requested"})

    ratio_requested = bool(
        re.search(r"\b(?:percentage|percent|share|proportion|ratio|rate)\b", q_lower)
    )
    ratios: list[dict[str, Any]] = []
    if ratio_requested:
        ratio_name = "ratio"
        if re.search(r"\b(?:unsuccessful|failed|failure|denied|error)\b", q_lower):
            ratio_name = "unsuccessful_pct"
        elif re.search(r"\b(?:successful|success|succeeded|allowed|ok)\b", q_lower):
            ratio_name = "selected_pct"
        ratios.append({"name_hint": ratio_name, "scale": 100})

    intersections: list[dict[str, Any]] = []
    if value_fields and (
        re.search(r"\b(?:both|overlap|intersection|co-occurrence|co occurrence)\b", q_lower)
        or re.search(r"\b(?:collect|retain|preserve)\b[^,.!?;]*\b(?:both|overlap)\b", q_lower)
    ):
        intersections.append(
            {
                "name_hint": "intersection_events",
                "fields": value_fields[:2],
            }
        )

    # A prose literal modifier delimits exact native fields, including the
    # following coordinated field list. It is never part of an identifier.
    literal_group = re.search(r"\b(?:group(?:ed)?\s+by|by|per)\s+literal(?:\s+fields?)?\s+(.+?)(?=[;!?]|\.(?![A-Za-z0-9_:-])|$)", q, re.I)
    literal_group_fields = []
    if literal_group:
        phrase = re.split(r"\s+(?:as|where|for|during|return|count|order|in|from|to)\b", analytical_grouping_phrase(literal_group.group(1)), maxsplit=1, flags=re.I)[0]
        parts = re.split(r"\s*(?:,|\band\b)\s*", phrase)
        if parts and all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.:]*", part) for part in parts):
            literal_group_fields = parts
            requested_dimensions = [canonical_semantic_role(part) for part in parts]
            dimensions_exact = True
    occupied_group = re.search(
        r"\bgroup\s+(?:occupied\s+)?(?:utc\s+)?(?:[1-9]\d*|" + "|".join(word_numbers) +
        r")[ -](?:second|minute|hour|day|week)s?\s+buckets?\s+and\s+"
        r"(?P<fields>[A-Za-z_][A-Za-z0-9_.:]*?(?:\s*(?:,|and)\s*[A-Za-z_][A-Za-z0-9_.:]*)*)(?=[;.!?]|$)", q, re.I,
    )
    if occupied_group:
        fields = re.split(r"\s*(?:,|\band\b)\s*", occupied_group.group("fields"))
        literal_group_fields.extend(fields)
        requested_dimensions.extend(canonical_semantic_role(field) for field in fields if canonical_semantic_role(field) not in requested_dimensions)
        dimensions_exact = True
    explicit_native_dimensions = list(literal_group_fields)
    if ranked_literal_match:
        ranked_field = ranked_literal_match.group("field")
        requested_dimensions = [canonical_semantic_role(ranked_field)]
        explicit_native_dimensions.append(ranked_field)
        dimensions_exact = True
    derived_outputs = set(re.findall(
        r"\b(?:calculate|derive|compute)\s+([A-Za-z_][A-Za-z0-9_.:]*)\s+as\b", q, re.I,
    ))
    # An explicit population predicate already identifies its source field.
    # Reuse that authority when the same field is grouped, instead of turning
    # a lowercase name such as process into a conceptual process_name role.
    from intent_scope import explicit_population_predicates
    population_predicates, _population_spans = explicit_population_predicates(q)
    declared_source_fields = {row.field for row in population_predicates
                              if row.operator in {"=", "!="} and row.value in {"*", ""}}
    for group in re.finditer(r"\b(?:group(?:ed)?\s+by|by|per|for\s+each)\s+(.+?)(?=[;!?]|\.(?![A-Za-z0-9_:-])|$)", q, re.I):
        prefix = q[:group.start()]
        if re.search(r"\b(?:order(?:ed)?|sort(?:ed)?|rank(?:ed|ing)?|ties?)\b[^,.!?;]*$|\bthen\s*$", prefix, re.I):
            continue
        phrase = re.split(r"\s+(?:where|for|during|return|count|sum|divide|calculate|compute|as|order|in|alphabetically|numerically|lexicographically|ascending|descending)\b", analytical_grouping_phrase(group.group(1)), maxsplit=1, flags=re.I)[0]
        for raw_token in re.split(r"\s*(?:,|\band\b)\s*", phrase):
            marked_literal = bool(re.match(r"literal(?:\s+fields?)?\s+", raw_token, re.I))
            token = re.sub(r"^(?:the\s+)?literal(?:\s+fields?)?\s+", "", raw_token, flags=re.I)
            if (re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.:]*", token)
                and (marked_literal or token in projected_identifiers or re.search(r"[A-Z_.]", token) or token in declared_source_fields or token.casefold() in derived_names) and token not in derived_outputs):
                explicit_native_dimensions.append(token)

    tuple_group = re.search(r"\brank\s+(?:the\s+)?(?:[1-9]\d*|" + "|".join(word_numbers) +
        r")\s+\(([^)]+)\)\s+pairs?\b", q_lower)
    if tuple_group:
        requested_dimensions = [canonical_semantic_role(part.strip()) for part in tuple_group.group(1).split(",")]
        dimensions_exact = True

    if tuple_group:
        raw_tuple = re.search(r"\(([^)]+)\)\s+pairs?\b", q, re.I)
        if raw_tuple:
            explicit_native_dimensions.extend(token.strip() for token in raw_tuple.group(1).split(",") if re.search(r"[A-Z_.]", token))
    if rex and ranking and rex.ranks_values(q):
        requested_dimensions = [rex.output_field]
        explicit_native_dimensions.append(rex.output_field)
        dimensions_exact = True
        # In a two-column frequency table the one non-group column names the count.
        from request_output_contract import explicit_output_columns
        projection = explicit_output_columns(q)
        if len(projection) == 2 and rex.output_field in projection and len(measures) == 1 and measures[0]["function"] == "count":
            measures[0]["name_hint"] = next(field for field in projection if field != rex.output_field)
    from event_frequency import frequency_shape
    frequency = frequency_shape(question)
    if frequency:
        requested_dimensions = [frequency["dimension"]]
        dimensions_exact = True
        ranking = {"direction": frequency["direction"], "limit": frequency["limit"]}
        measures = [{"function": "count", "name_hint": "events"}]
    from scalar_average_request import average_shape
    scalar_average = average_shape(question)
    if scalar_average:
        # In producer attribution ("measured by ..."), by never introduces a group.
        requested_dimensions = []
        explicit_native_dimensions = []
        dimensions_exact = True
        measures = [{"function": "avg", "field_hint": scalar_average["measure"].replace(" ", "_"),
                     "name_hint": "average", "explicit_measure_field": True}]
        temporal = scalar_average.get("temporal")
        if temporal:
            requested_dimensions = ["bucket"]
            time_bin = "1h" if temporal == "hourly" else ""
            measures.append({"function": "count", "field": scalar_average["measure"].replace(" ", "_"),
                             "name_hint": "readings", "explicit_count_field": True})
    if not (rex or frequency or scalar_average or time_bin or ranking):
        measures, requested_dimensions, explicit_native_dimensions, dimensions_exact = report_shape(
            q, explicit_output_columns(q), measures, requested_dimensions, explicit_native_dimensions, dimensions_exact)
    required_outputs = list(requested_dimensions)
    required_outputs.extend(
        str(item.get("name_hint", "")).strip()
        for item in measures
        if str(item.get("name_hint", "")).strip()
    )
    required_outputs.extend(
        str(item.get("name_hint", "")).strip()
        for item in intersections + ratios
        if str(item.get("name_hint", "")).strip()
    )
    if time_bin:
        required_outputs.append("bucket")

    platform_ops_hints: dict[str, Any] = {}
    if any(
        token in q_lower
        for token in (
            "_internal",
            "splunk internal",
            "splunkd",
            "scheduler",
            "license usage",
            "forwarder",
            "deploymentclient",
            "audittrail",
            "_audit",
            "_introspection",
        )
    ):
        platform_ops_hints = {
            "domain": "platform_ops",
            "preferred_dimensions": ["sourcetype", "host", "component"],
            "preferred_measures": [{"function": "count", "name_hint": "events"}],
            "dataset_locks": ["index=_internal", "index=_audit"],
            "avoid": ["security_review_heavy_pivots", "invented_host_filters"],
        }
    elif any(
        token in q_lower
        for token in (
            "index=linux",
            "linux index",
            "linux sourcetype",
            "linux host",
            "linux auth",
            "linux sudo",
            "linux audit",
            "linux session",
            "linux failed login",
        )
    ) or re.search(r"\blinux\b.*\b(?:sourcetype|host|auth|sudo|audit|session)\b", q_lower):
        platform_ops_hints = {
            "domain": "linux_ops",
            "preferred_dimensions": ["sourcetype", "host", "user", "src_ip"],
            "preferred_measures": [{"function": "count", "name_hint": "events"}],
            "dataset_locks": ["index=linux"],
            "avoid": ["windows_eventcode_on_linux", "invented_host_filters"],
        }

    return {
        **({"event_frequency": frequency} if frequency else {}),
        **({"scalar_average": scalar_average} if scalar_average else {}),
        "requested_datasets": locks,
        "filters": explicit_filters,
        "dimensions": requested_dimensions,
        "literal_dimensions": list(dict.fromkeys(explicit_native_dimensions)),
        "dimensions_exact": dimensions_exact,
        "measures": measures,
        "comparisons": comparisons,
        "thresholds": thresholds,
        "cardinality": "cardinality" in dimensions.get("shapes", []),
        "time_bin": time_bin,
        "invalid_time_bin": invalid_time_bin,
        "ranking": ranking,
        "ratios": ratios,
        "intersections": intersections,
        "output_fields": list(dict.fromkeys(required_outputs)),
        "platform_ops": platform_ops_hints,
    }


def query_conflicts_with_explicit_sourcetype(question: str, query: str) -> bool:
    """True when generated SPL ignores a sourcetype the analyst explicitly scoped."""
    explicit_values = extract_explicit_sourcetypes(question)
    if not explicit_values:
        return False
    query_l = (query or "").strip().lower()
    expected = {item.casefold() for item in explicit_values}
    actual = {
        next((part for part in match if part), "").strip().casefold()
        for match in re.findall(
            r'\bsourcetype\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_*.:/-]+))',
            query_l,
            flags=re.IGNORECASE,
        )
        if any(match)
    }
    if actual == expected:
        return False
    if len(expected) > 1:
        return True
    explicit_l = next(iter(expected))
    if explicit_l == "access_combined":
        return any(
            tok in query_l
            for tok in (
                "osquery",
                "hostidentifier",
                "columns.path",
                "columns.cmdline",
                "sourcetype=stream:http",
            )
        )
    if explicit_l == "auth.log":
        return "osquery" in query_l or "access_combined" in query_l
    if explicit_l == "aws:cloudtrail":
        return "osquery" in query_l or "access_combined" in query_l
    if explicit_l.startswith("osquery"):
        return "access_combined" in query_l
    return False


PLATFORM_ORACLE_INTENTS: frozenset[str] = frozenset(
    {
        "splunk_internal_health",
        "internal_sourcetypes",
        "splunk_license_usage",
        "forwarder_connectivity",
        "internal_splunkd_health",
        "internal_auth_failures",
        "linux_sourcetypes",
        "linux_host_activity",
        "linux_auth_failures",
        "linux_successful_logins",
        "linux_privilege_escalation",
        "linux_privilege_escalation_activity",
        "linux_session_activity",
        "linux_audit_activity",
    }
)

LINUX_ORACLE_INTENTS: frozenset[str] = frozenset(
    {
        "linux_sourcetypes",
        "linux_host_activity",
        "linux_auth_failures",
        "linux_successful_logins",
        "linux_privilege_escalation",
        "linux_privilege_escalation_activity",
        "linux_session_activity",
        "linux_audit_activity",
    }
)


def domain_oracle_threshold_for_question(
    question: str,
    *,
    domain_intent: str = "",
    mapped_intent: str = "",
) -> float:
    """Lower oracle short-circuit threshold when the question names an explicit sourcetype."""
    q = (question or "").lower()
    domain_intent = str(domain_intent or "").strip()
    mapped_intent = str(mapped_intent or "").strip()
    platform_hit = domain_intent in PLATFORM_ORACLE_INTENTS or mapped_intent in PLATFORM_ORACLE_INTENTS
    if platform_hit and any(
        term in q
        for term in ("_internal", "splunk internal", "internal index", "_audit", "license", "forwarder", "scheduler", "splunkd")
    ):
        return 0.70
    if (domain_intent in LINUX_ORACLE_INTENTS or mapped_intent in LINUX_ORACLE_INTENTS) and any(
        term in q for term in ("linux index", "index=linux", "linux sourcetype", "linux host", "linux auth", "linux sudo", "linux audit")
    ):
        return 0.70
    if re.search(r"\blinux\b", q) and (domain_intent in LINUX_ORACLE_INTENTS or mapped_intent in LINUX_ORACLE_INTENTS):
        return 0.72
    explicit = extract_explicit_sourcetype(question)
    if not explicit:
        return 0.85
    if explicit == "access_combined" and domain_intent in APACHE_WEB_INTENTS:
        return 0.75
    if domain_intent and mapped_intent and domain_intent == mapped_intent:
        return 0.75
    return 0.85
