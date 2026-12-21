"""Pure provenance decisions for the additive 2026-09-30 screening policy.

This module does not establish hardware fit or mutate historical eligibility.
Evidence verification is a separate, recorded review; model names alone do not
establish substantive post-training, ancestry, or physical training location.
"""
from collections.abc import Mapping
from copy import deepcopy
from typing import Any


POLICY_VERSION = "derivative_provenance_20260930"
_CHINESE_COUNTRIES = {"cn", "chn", "china", "chinese", "prc", "people's republic of china", "peoples republic of china"}
_UNKNOWN_COUNTRIES = {"", "unknown", "uncertain", "unverified", "pending", "n/a"}
_ORNITH_NAMES = {"ornith", "ornith ai", "ornith-ai"}


def evaluate_provenance(record: Mapping[str, Any]) -> dict[str, Any]:
    """Return permitted/excluded/pending, preserving separate review identities.

    ``final_developer`` contains ``name`` and organization ``country`` (not a
    claim about training location). General permission requires literal True
    for ``substantive_development`` and ``evidence_verified``, plus nonempty
    ``evidence``. ``unchanged_republication`` is an independent exclusion.
    Explicit Ornith permission overrides missing organization geography/proof,
    but never an affirmative unchanged-republication record. Base and teachers
    are retained for audit, not used as developer-country substitutes.
    """
    if not isinstance(record, Mapping):
        raise TypeError("provenance record must be a mapping")
    developer = record.get("final_developer")
    valid_developer = isinstance(developer, Mapping)
    raw_name = developer.get("name") if valid_developer else None
    raw_country = developer.get("country") if valid_developer else None
    name = raw_name.strip() if isinstance(raw_name, str) else ""
    country = raw_country.strip() if isinstance(raw_country, str) else ""
    result = {
        "policy_version": POLICY_VERSION,
        "final_developer": deepcopy(developer),
        "base_model": deepcopy(record.get("base_model")),
        "teacher_models": deepcopy(record.get("teacher_models", [])),
        "quantizer": deepcopy(record.get("quantizer")),
        "evidence": deepcopy(record.get("evidence", [])),
        "evidence_verified": record.get("evidence_verified") is True,
        "substantive_development": record.get("substantive_development") is True,
        "unchanged_republication": record.get("unchanged_republication") is True,
        "explicit_permission": record.get("explicit_permission") is True,
    }

    def decide(status: str, reason: str) -> dict[str, Any]:
        return {**result, "status": status, "eligible": status == "permitted", "reason": reason}

    if record.get("unchanged_republication") is True:
        return decide("excluded", "unchanged_republication_is_not_substantive_development")
    if not valid_developer or not name or name.lower() in _UNKNOWN_COUNTRIES:
        return decide("pending", "final_developer_not_established")
    if name.lower() in _ORNITH_NAMES and record.get("explicit_permission") is True:
        return decide("permitted", "explicit_user_permission_ornith")
    if country.lower() in _CHINESE_COUNTRIES:
        return decide("excluded", "final_developer_is_chinese_organization")
    if country.lower() in _UNKNOWN_COUNTRIES:
        return decide("pending", "final_developer_organization_country_not_established")
    if record.get("substantive_development") is not True:
        return decide("pending", "substantive_development_not_established")
    evidence = record.get("evidence")
    if not isinstance(evidence, list) or not evidence or not all(
        isinstance(item, str) and item.strip() for item in evidence
    ) or record.get("evidence_verified") is not True:
        return decide("pending", "substantive_development_evidence_not_verified")
    return decide("permitted", "verified_non_chinese_substantive_development")
