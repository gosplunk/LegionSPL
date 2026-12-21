"""Decide whether the analyst's objective needs a security specialist.

The decision is advisory for model routing. It grants no authority to search,
change scope, accept a candidate, or interpret unverified events.
"""
from __future__ import annotations

import hashlib
import re

from event_frequency import frequency_shape, requirement as frequency_requirement
from investigation_progress import is_inventory_question
from scalar_average_request import average_requirement
from spl_summary_authority import requests_security_interpretation

# A physical source named by the analyst is scope, not their objective.
_SOURCE = re.compile(r"""\b(?:index|source|sourcetype|host)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s|,)]+)""", re.I)
_AUTH_FAILURE = re.compile(
    r"\b(?:failed|unsuccessful|denied|invalid|rejected)\s+(?:\w+\s+){0,2}"
    r"(?:log[ -]?(?:in|on)s?|sign[ -]?ins?|authentications?|access attempts?)\b|"
    r"\b(?:log[ -]?(?:in|on)|sign[ -]?in|auth(?:entication)?)\s+fail(?:ed|ures?)\b", re.I)
_THREAT = re.compile(
    r"\b(?:tamper(?:ed|ing)?|unauthori[sz]ed|intruders?|breach(?:ed|es)?|"
    r"compromis(?:e[ds]?|ing)|indicators? of compromise|iocs?|malware|ransomware|phishing|attackers?|attacks?|attacking|"
    r"(?:stolen|exposed|leaked) (?:access |api |session |refresh )?(?:tokens?|keys?|passwords?|credentials?)|"
    r"password spray(?:ing)?|credential (?:theft|stuffing)|account takeover|"
    r"lateral movement|stolen credentials?|security (?:incident|impact|implication|significance|risk)s?)\b", re.I)
_UNCERTAINTY = re.compile(
    r"\b(?:unusual|anomal(?:y|ies|ous)|weird|odd|unexpected|abnormal|outliers?|"
    r"what(?:'s| is| has)? changed|anything (?:new|different)|should (?:we|I) worry|"
    r"does (?:this|that) look (?:normal|right))\b", re.I)
# A count or technical metric in one clause cannot settle the aim of a
# second clause, causal question or tentative explanation.
_INTERPRETATION = re.compile(
    r"\b(?:why|how come|explain|investigat\w*|interpret\w*|assess\w*|"
    r"suggest\w*|indicative|indicate\w*|could|might|possibly|someone|"
    r"because of|caused? by|reason for|root cause|evidence of|signs? of|"
    r"change[ds]?|spik(?:e[ds]?|ing)|drop(?:ped|s)?|jump(?:ed|s)?)\b", re.I)
_COMPOUND = re.compile(r"[;?]\s*\S|\b(?:and|also|plus|then|as well as)\b", re.I)
_DIRECT = re.compile(r"^(?:please\s+)?(?:what|which|when|how (?:many|much|long)|"
                     r"calculate|compute|count|list|show|report|give|return|find|"
                     r"average|sum|minimum|maximum|total|compare)\b", re.I)
_OPERATIONAL_MEASURE = re.compile(
    r"\b(?:ingest(?:ion)? (?:lag|delay|latency|rate|volume)|index(?:ing)? "
    r"(?:lag|delay|latency|rate|volume)|throughput|response times?|latency|"
    r"uptime|disk (?:space|usage)|(?:cpu|memory) (?:usage|utili[sz]ation)|"
    r"storage (?:usage|capacity)|availability)\b", re.I)
_SECURITY_CONTEXT = re.compile(
    r"\b(?:authentication|sign[ -]?in|log[ -]?(?:in|on)|firewalls?|security|"
    r"credentials?|privileged|administrators?|passwords?|powershell|sysmon|detections?|alerts?|permissions?|"
    r"tokens?|vulnerabilit(?:y|ies)|incidents?|mfa|462[45])\b", re.I)
_FACTUAL_REQUEST = re.compile(
    r"\b(?:how many|number of|count(?:s)?|most (?:common|frequent)|average|"
    r"mean|sum|median|minimum|maximum|percentile|distribution|top \d+)\b", re.I)


_CATALOG_SCOPE = re.compile(
    r"\b(?:indexes|indices|sourcetypes|sources) (?:that |which )?"
    r"(?:carry|contain|include|receive|ingest|store|hold|forward|collect)(?:s|ing)? "
    r"(?:data|events|logs|records) (?:from|for|produced by)\b", re.I)
_EVENT_ID_RANK = re.compile(
    r"\b(?:event (?:ids?|identifiers?|codes?))\b", re.I)


def _identity(question):
    return hashlib.sha256(question.encode()).hexdigest()


def proposed_review(question, contract):
    """Only analyst/request evidence can settle relevance without a peer."""
    contract = contract or {}
    wording = _SOURCE.sub(" ", question)
    inventory = is_inventory_question(wording)
    extra_objective = _INTERPRETATION.search(wording) or _COMPOUND.search(wording) or _UNCERTAINTY.search(wording)
    if inventory and not extra_objective and _CATALOG_SCOPE.search(wording):
        return "metadata", "inventory_objective"
    if (contract.get("authentication_sequence") or requests_security_interpretation(wording)
            or _THREAT.search(wording)):
        return "security", "security_objective"
    if _AUTH_FAILURE.search(wording) and not inventory:
        return "security", "authentication_failures"
    # The frequency grammar consumes the complete utterance, including
    # counts accompanying a ranking. Unknown qualifiers do not qualify.
    from windows_event_request import requirement as windows_event_requirement
    if windows_event_requirement(contract).get("kind") in {"rank", "id_count", "volume"}:
        return "operational", "request_bound_measure"
    if frequency_requirement(contract) and frequency_shape(question).get("consumed"):
        return "operational", "request_bound_measure"
    if extra_objective:
        return "", "ambiguous_objective"
    if inventory:
        return "metadata", "inventory_objective"
    # A physical system can report an ordinary performance metric. When the
    # analyst conditions the population on identity/access, that is a
    # different objective and the local peer must evaluate the entire question.
    qualification = re.search(r"\b(?:who|whose|where|with|without|involving|using|during|after|before)\b(.*)", wording, re.I)
    if qualification and _SECURITY_CONTEXT.search(qualification[1]):
        return "", "security_qualified_population"
    if _DIRECT.search(wording.strip()) and _OPERATIONAL_MEASURE.search(wording):
        return "operational", "operational_measure"
    if _SECURITY_CONTEXT.search(wording):
        return "", "security_context_without_clear_objective"
    if average_requirement(contract):
        return "operational", "request_bound_measure"
    if (_DIRECT.search(wording.strip()) and _FACTUAL_REQUEST.search(wording)
            and (contract.get("measures") or _EVENT_ID_RANK.search(wording))):
        return "operational", "factual_aggregation"
    return "", "ambiguous_objective"


def saved_review(state):
    question = state.get("question")
    receipt = state.get("security_relevance")
    if (isinstance(question, str) and question.strip() and isinstance(receipt, dict)
            and receipt.get("profile") in ("metadata", "operational", "security")
            and receipt.get("question_sha256") == _identity(question.strip())):
        return receipt
    return {}


def resolve(state, *, planner_intent=""):
    receipt = saved_review(state)
    if receipt:
        return receipt
    question = str(state.get("question") or "").strip()
    profile, reason = proposed_review(question, state.get("analyst_requirement_contract"))
    receipt = {"question_sha256": _identity(question), "reason": reason}
    if not profile:
        from security_relevance_peer import assess_security_relevance
        peer = assess_security_relevance(question, planner_intent=planner_intent)
        receipt["peer"] = peer
        if peer.get("status") == "decided" and peer.get("verdict") in {"operational", "security"}:
            profile = peer["verdict"]
            receipt["reason"] = "peer_" + profile
        else:
            profile = "security"
            receipt["reason"] = "uncertainty_requires_security"
    receipt["profile"] = profile
    return receipt
