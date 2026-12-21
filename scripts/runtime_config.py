#!/usr/bin/env python3
"""Shared runtime configuration helpers for A.G.E.N.T. Smith."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from contextlib import contextmanager
from scripts.investigation_context import check_investigation_cancelled
from scripts.investigation_context import MODELS as _INVESTIGATION_MODELS, DEADLINE as _INVESTIGATION_DEADLINE
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

# Script entrypoints and package imports must share one configuration module.
if __name__ in {"runtime_config", "scripts.runtime_config"} and __name__ in sys.modules:
    sys.modules.setdefault("scripts.runtime_config" if __name__ == "runtime_config" else "runtime_config", sys.modules[__name__])

DEFAULT_OLLAMA_HOST = "http://127.0.0.1:11434"
DEFAULT_SPLUNK_MCP_URL = "https://127.0.0.1:8089/services/mcp"
DEFAULT_SPLUNK_BASE_URL = "https://127.0.0.1:8089"
DEFAULT_EDGE_LLM_ROLE = "edge_router_splitter"
DEFAULT_EDGE_LLM_TIMEOUT_SEC = "60"
# Google/US, ~815MB, non-Chinese by design (matches the v1.5.x US-primary
# stack rationale in docs/model_strategy.md). Right-sized for a
# classification-only task -- turns a raw question into a small structured
# hint (platform/activity/data_category/entities/time_hint) consumed by
# resolve_authoritative_domains_for_question's embedding retrieval blend.
DEFAULT_EDGE_LLM_MODEL = "gemma3:1b"
DEFAULT_SOC_UI_SESSION_TIMEOUT_MIN = "60"
DEFAULT_SOC_UI_SESSION_REMEMBER_TIMEOUT_MIN = "480"
DEFAULT_OLLAMA_KEEP_ALIVE = "0"
DEFAULT_OLLAMA_WARM_KEEP_ALIVE = "30m"
DEFAULT_RUNTIME_ROUTING_MODE = "observe"
DEFAULT_SEMANTIC_DISPOSITION_MODE = "prefer"
LOCAL_OLLAMA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "127.0.0.1",
        "localhost",
        "::1",
        "host.docker.internal",
        "ollama",
    }
)

# Data Domains (environment profile) auto-refresh scheduler. Checked on by
# default at first-run configuration time so the profile self-heals without
# an operator remembering to click "Refresh Data Domains" manually.
DEFAULT_ENV_PROFILE_AUTO_REFRESH_ENABLED = "1"
DEFAULT_ENV_PROFILE_REFRESH_INTERVAL_MINUTES = "60"
ENV_PROFILE_AUTO_REFRESH_INTERVAL_CHOICES_MINUTES = (60, 240, 1440)

# Wide, wildcard `index=*` searches over broad windows (a month, a quarter, a
# year -- see question_intelligence.infer_time_window) legitimately scan far
# more data than the narrow 24h/7d windows this budget was originally tuned
# for. 90s was already tight for a 7-day full-index scan on a moderately
# sized lab; a shorter total MCP budget than the search itself needs simply
# converts "answer took a while" into "guardrail-shaped timeout error" for
# exactly the broader-window questions this time-window fix now honors
# correctly. 240s keeps ad hoc UI queries from hanging forever while giving
# multi-week/month scans realistic room to finish.
DEFAULT_MCP_REQUEST_TIMEOUT_SEC = "240"
DEFAULT_OLLAMA_REQUEST_TIMEOUT_SEC = "180"
DEFAULT_TIMEZONE = "UTC"
DEFAULT_WEEK_START = "sunday"
DEFAULT_DATE_ORDER = "MDY"
DEFAULT_FISCAL_YEAR_START_MONTH = "1"
DEFAULT_FISCAL_YEAR_LABEL = "end"

# Public recommendations. Explicit constrained and custom profiles remain available.
DEFAULT_MODEL_QUERY_PLANNER = "ministral-3:14b-instruct-2512-q4_K_M"
PLANNER_BAKEOFF_WINNER_ARTIFACT = "hf.co/EnlistedGhost/Ministral-3-3B-Reasoning-2512-GGUF:Q5_K_M"
DEFAULT_MODEL_QUERY_PLANNER_FALLBACK = "TechyShishy/ministral-3:3b-reasoning-2512-q4_K_M"
QUALITY_MODEL_QUERY_WRITER = "gemma4:31b-it-q4_K_M"
DEFAULT_MODEL_QUERY_WRITER = QUALITY_MODEL_QUERY_WRITER
DEFAULT_MODEL_US_PEER = "gpt-oss:20b"
DEFAULT_MODEL_REASONING = "hf.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF:latest"
DEFAULT_MODEL_SECURITY_REVIEWER = DEFAULT_MODEL_REASONING
DEFAULT_MODEL_EVIDENCE_REVIEWER = DEFAULT_MODEL_REASONING
DEFAULT_MODEL_ANALYST_REVIEWER = DEFAULT_MODEL_QUERY_PLANNER_FALLBACK
DEFAULT_MODEL_PEER_REVIEWER = DEFAULT_MODEL_US_PEER
DEFAULT_MODEL_PEER_REVIEWER_2 = DEFAULT_MODEL_QUERY_WRITER
DEFAULT_MODEL_AGENTIC_CONTINUATION_REVIEWER = DEFAULT_MODEL_PEER_REVIEWER_2
DEFAULT_MODEL_FINAL_SUMMARY = DEFAULT_MODEL_REASONING
DEFAULT_MODEL_QUERY_REPAIR = DEFAULT_MODEL_QUERY_WRITER
CONSTRAINED_MODEL_QUERY_WRITER = "hf.co/ornith-ai/Ornith-1.5-9B-GGUF:Q4_K_M"

MODEL_PROFILE_QUALITY = "QUALITY"
MODEL_PROFILE_BALANCED = "BALANCED"
MODEL_PROFILE_CONSTRAINED = "CONSTRAINED"
MODEL_PROFILE_CUSTOM = "CUSTOM"
MODEL_PROFILE_ENV_KEY = "AGTSMITH_MODEL_PROFILE"
MODEL_PROFILE_ASSIGNMENTS: dict[str, dict[str, str]] = {
    MODEL_PROFILE_QUALITY: {
        "OLLAMA_MODEL_QUERY_WRITER": QUALITY_MODEL_QUERY_WRITER,
        "OLLAMA_MODEL_QUERY_REPAIR": QUALITY_MODEL_QUERY_WRITER,
    },
    MODEL_PROFILE_BALANCED: {
        "OLLAMA_MODEL_QUERY_WRITER": DEFAULT_MODEL_QUERY_WRITER,
        "OLLAMA_MODEL_QUERY_REPAIR": DEFAULT_MODEL_QUERY_REPAIR,
    },
    MODEL_PROFILE_CONSTRAINED: {
        "OLLAMA_MODEL_QUERY_WRITER": CONSTRAINED_MODEL_QUERY_WRITER,
        "OLLAMA_MODEL_QUERY_REPAIR": CONSTRAINED_MODEL_QUERY_WRITER,
    },
}

MODEL_ASSIGNMENT_KEYS = [
    "OLLAMA_MODEL_QUERY_PLANNER",
    "OLLAMA_MODEL_QUERY_WRITER",
    "OLLAMA_MODEL_QUERY_REPAIR",
    "OLLAMA_MODEL_EVIDENCE_REVIEWER",
    "OLLAMA_MODEL_ANALYST_REVIEWER",
    "OLLAMA_MODEL_SECURITY_REVIEWER",
    "OLLAMA_MODEL_PEER_REVIEWER",
    "OLLAMA_MODEL_PEER_REVIEWER_2",
    "OLLAMA_MODEL_AGENTIC_CONTINUATION_REVIEWER",
    "OLLAMA_MODEL_FINAL_SUMMARY",
]

# Pulled alongside role assignments but not a separate LangGraph role key.
MODEL_PULL_EXTRA_KEYS = [
    "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK",
]

# Optional logical roles are kept outside the mandatory stack assignments.
REGEX_SME_CONFIG_KEYS = ("REGEX_SME_MODE", "REGEX_SME_MODEL", "REGEX_SME_HOST")


def validate_regex_sme_configuration(values: dict[str, str]) -> None:
    role = regex_sme_configuration(values)
    if role["mode"] == "explicit" and not role["model"]:
        raise ValueError("Regex / REX Specialist: assign a dedicated model or choose Use SPL Writer model")
    if role["mode"] == "explicit":
        model = role["model"]
        if len(model) > 512 or any(ord(c) < 32 for c in model) or (role.get("provider") == "ollama" and any(c in model for c in ('"', "'"))):
            raise ValueError("Regex / REX Specialist: invalid model tag")
        endpoint = urlparse(role["endpoint"] if role.get("assignment_explicit") else str(values.get("REGEX_SME_HOST") or values.get("OLLAMA_HOST") or role["endpoint"]))
        try:
            endpoint.port
        except ValueError:
            raise ValueError("Regex / REX Specialist: invalid endpoint port") from None
        if endpoint.scheme not in {"http", "https"} or not endpoint.hostname or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment:
            raise ValueError("Regex / REX Specialist: endpoint must be an HTTP(S) host without inline credentials or query parameters")


def regex_sme_configuration(values: dict[str, str] | None = None, *, writer_model: str | None = None) -> dict[str, str]:
    """Resolve the optional role without ever substituting an explicit model."""
    frozen = _INVESTIGATION_MODELS.get() if values is None else None
    source = values if values is not None else frozen

    def value(key: str, default: str = "") -> str:
        return str(source.get(key, default) if source is not None else _get_config_value(key, default)).strip()

    mode = value("REGEX_SME_MODE", "inherit") or "inherit"
    if mode not in {"inherit", "explicit"}:
        raise ValueError("regex_sme_invalid_mode")
    from model_provider_config import resolve_role_assignment
    resolved = resolve_role_assignment("REGEX_SME_MODEL", values)
    if writer_model is not None and mode == "inherit" and not resolved.get("assignment_explicit"):
        resolved["model"] = writer_model
    return {**resolved, "role": "regex_sme", "mode": mode}

DEFAULT_MODEL_ASSIGNMENTS: dict[str, str] = {
    "OLLAMA_MODEL_QUERY_PLANNER": DEFAULT_MODEL_QUERY_PLANNER,
    "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": DEFAULT_MODEL_QUERY_PLANNER_FALLBACK,
    "OLLAMA_MODEL_QUERY_WRITER": DEFAULT_MODEL_QUERY_WRITER,
    "OLLAMA_MODEL_QUERY_REPAIR": DEFAULT_MODEL_QUERY_REPAIR,
    "OLLAMA_MODEL_EVIDENCE_REVIEWER": DEFAULT_MODEL_EVIDENCE_REVIEWER,
    "OLLAMA_MODEL_ANALYST_REVIEWER": DEFAULT_MODEL_ANALYST_REVIEWER,
    "OLLAMA_MODEL_SECURITY_REVIEWER": DEFAULT_MODEL_SECURITY_REVIEWER,
    "OLLAMA_MODEL_PEER_REVIEWER": DEFAULT_MODEL_PEER_REVIEWER,
    "OLLAMA_MODEL_PEER_REVIEWER_2": DEFAULT_MODEL_PEER_REVIEWER_2,
    "OLLAMA_MODEL_AGENTIC_CONTINUATION_REVIEWER": DEFAULT_MODEL_AGENTIC_CONTINUATION_REVIEWER,
    "OLLAMA_MODEL_FINAL_SUMMARY": DEFAULT_MODEL_FINAL_SUMMARY,
}

class InvestigationTimeout(TimeoutError):
    """No new inference or search may start after the run's finite deadline."""


def bound_investigation_timeout(requested_seconds: float) -> float:
    check_investigation_cancelled()
    deadline = _INVESTIGATION_DEADLINE.get()
    if deadline is None:
        return requested_seconds
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise InvestigationTimeout("investigation_timeout_budget_exhausted")
    return min(requested_seconds, remaining)


@contextmanager
def investigation_model_assignments():
    """Freeze routing for a run; a later UI save affects only subsequent runs."""
    started = time.monotonic()
    from inference_nodes import _REGISTRY_LOCK
    with _REGISTRY_LOCK:
        inherited_assignments = _INVESTIGATION_MODELS.get()
        assignments = dict(inherited_assignments) if inherited_assignments is not None else {
            key: get_model_assignment(key) for key in (*MODEL_ASSIGNMENT_KEYS, *MODEL_PULL_EXTRA_KEYS)
        }
        if inherited_assignments is None:
            assignments["_LEGACY_PLANNER_FALLBACK"] = get_runtime_setting("OLLAMA_MODEL_QUERY_PLANNER_FALLBACK", "")
            assignments.update({key: get_runtime_setting(key, "inherit" if key == "REGEX_SME_MODE" else "")
                                for key in REGEX_SME_CONFIG_KEYS})
            assignments["OLLAMA_HOST"] = get_ollama_host()
            # Writer and inherited Regex SME must use the same runtime controls
            # even if another request saves settings between their two calls.
            for key, default in {
                "OLLAMA_KEEP_ALIVE": DEFAULT_OLLAMA_KEEP_ALIVE,
                "AGTSMITH_OLLAMA_REQUEST_TIMEOUT_SEC": DEFAULT_OLLAMA_REQUEST_TIMEOUT_SEC,
                "OLLAMA_NUM_CTX": "16384", "OLLAMA_NUM_PREDICT": "2048",
                "OLLAMA_STRUCTURED_TEMPERATURE": "0", "OLLAMA_STRUCTURED_SEED": "17",
            }.items():
                assignments[key] = get_runtime_setting(key, default)
            for role in ("WRITER", "REGEX_SME"):
                for suffix in ("NUM_CTX", "NUM_PREDICT"):
                    key = f"OLLAMA_{role}_{suffix}"
                    assignments[key] = get_runtime_setting(key, assignments[f"OLLAMA_{suffix}"])
                key = f"OLLAMA_{role}_THINKING_CONTROL"
                assignments[key] = get_runtime_setting(key, "default")
        budget = float(_get_config_value("AGTSMITH_INVESTIGATION_TIMEOUT_SEC", "600"))
        if not 0 < budget <= 21600:
            raise ValueError("invalid_investigation_timeout_budget")
        inherited = _INVESTIGATION_DEADLINE.get()
        deadline = started + budget
        from scripts.investigation_context import PROVIDERS
        from model_provider_config import freeze_role_assignments
        assignments["MODEL_ROLE_ASSIGNMENTS"] = get_runtime_setting("MODEL_ROLE_ASSIGNMENTS", "")
        provider_snapshot = PROVIDERS.get()
        provider_snapshot = provider_snapshot if provider_snapshot is not None else freeze_role_assignments(assignments)
        deadline_token = _INVESTIGATION_DEADLINE.set(min(deadline, inherited) if inherited is not None else deadline)
        provider_token = PROVIDERS.set(provider_snapshot)
    token = _INVESTIGATION_MODELS.set(assignments)
    try:
        yield dict(assignments)
    finally:
        _INVESTIGATION_MODELS.reset(token)
        PROVIDERS.reset(provider_token)
        _INVESTIGATION_DEADLINE.reset(deadline_token)


def investigation_model(name: str, default: str = "") -> str:
    assignments = _INVESTIGATION_MODELS.get()
    # Nodes can also be invoked individually by tests/diagnostics. Preserve
    # their explicit module overrides outside a complete investigation.
    return str(assignments.get(name, default)) if assignments is not None else default or get_model_assignment(name)


def apply_model_profile(profile: str, values: dict[str, str] | None = None) -> dict[str, str]:
    """Apply one named writer-quality profile through normal role assignments."""
    normalized = str(profile or "").strip().upper()
    if normalized not in MODEL_PROFILE_ASSIGNMENTS:
        raise ValueError(f"unsupported_model_profile:{normalized or 'empty'}")
    updated = {str(key): str(value).strip() for key, value in (values or {}).items()}
    updated.update(MODEL_PROFILE_ASSIGNMENTS[normalized])
    return apply_model_family_assignments(updated)


def configured_model_profile() -> str:
    """Return the named runtime profile, rejecting unknown profile names."""
    configured = str(_get_config_value(MODEL_PROFILE_ENV_KEY, MODEL_PROFILE_BALANCED)).strip().upper()
    if configured not in MODEL_PROFILE_ASSIGNMENTS:
        raise ValueError(f"unsupported_model_profile:{configured or 'empty'}")
    return configured


def detect_model_profile(values: dict[str, str] | None = None) -> str:
    """Classify effective writer/repair assignments without changing runtime behavior."""
    effective = resolve_effective_model_assignments(values)
    active = {
        key: str(effective.get(key, "")).strip()
        for key in ("OLLAMA_MODEL_QUERY_WRITER", "OLLAMA_MODEL_QUERY_REPAIR")
    }
    for profile, expected in MODEL_PROFILE_ASSIGNMENTS.items():
        if all(active.get(key) == model for key, model in expected.items()):
            return profile
    return MODEL_PROFILE_CUSTOM


def expected_ollama_models(values: dict[str, str] | None = None) -> list[str]:
    """Unique Ollama tags required by the effective active/default stack."""
    effective = resolve_effective_model_assignments(values)
    from model_provider_config import parse_role_assignments, resolve_role_assignment
    mapped = parse_role_assignments((values or {}).get("MODEL_ROLE_ASSIGNMENTS", ""))
    primary = str((values or {}).get("OLLAMA_HOST") or get_ollama_host()).rstrip("/")
    ordered: list[str] = []
    for key in (*MODEL_ASSIGNMENT_KEYS, *MODEL_PULL_EXTRA_KEYS):
        if key in mapped:
            try:
                role = resolve_role_assignment(key, values)
            except ValueError:
                continue
            if role["provider"] != "ollama" or role["endpoint"].rstrip("/") != primary:
                continue
        model = str(effective.get(key, "")).strip()
        if model and model not in ordered:
            ordered.append(model)
    # Dedicated models on the primary endpoint participate in its inventory;
    # separate endpoints are checked by the ordinary saved-health host probe.
    if values and values.get("REGEX_SME_MODE") == "explicit":
        role = regex_sme_configuration(values)
        if role["provider"] == "ollama" and role["endpoint"].rstrip("/") == str(values.get("OLLAMA_HOST") or get_ollama_host()).rstrip("/") and role["model"] and role["model"] not in ordered:
            ordered.append(role["model"])
    return ordered


MODEL_ROLE_FAMILIES: list[dict[str, object]] = [
    {
        "id": "planning",
        "title": "Planning",
        "description": "Interpret analyst intent and search strategy before SPL generation.",
        "accent": "#38bdf8",
        "stage_count": 3,
        "stages": ["Reasoning Planner", "Analyst Reviewer", "Planner Fallback"],
        "core": True,
        "assignments": [
            {
                "env_key": "OLLAMA_MODEL_QUERY_PLANNER",
                "label": "Reasoning Planner",
                "primary": True,
                "mirror_keys": ["OLLAMA_MODEL_ANALYST_REVIEWER"],
            },
            {
                "env_key": "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK",
                "label": "Planner Fallback",
                "optional": True,
                "required_for_readiness": True,
            },
        ],
    },
    {
        "id": "generation",
        "title": "Generation",
        "description": "Write and repair bounded read-only SPL.",
        "accent": "#14b8a6",
        "stage_count": 2,
        "stages": ["SPL Writer", "Query Repair"],
        "core": True,
        "assignments": [
            {
                "env_key": "OLLAMA_MODEL_QUERY_WRITER",
                "label": "SPL Writer & Repair",
                "primary": True,
                "mirror_keys": ["OLLAMA_MODEL_QUERY_REPAIR"],
            },
        ],
    },
    {
        "id": "peer_review",
        "title": "Peer Review",
        "description": "Adjudicate writer vs security reviewer when queries stay contested.",
        "accent": "#f59e0b",
        "stage_count": 2,
        "stages": ["Peer Reviewer 1", "Peer Reviewer 2"],
        "core": True,
        "assignments": [
            {
                "env_key": "OLLAMA_MODEL_PEER_REVIEWER",
                "label": "Peer Reviewers 1 & 2",
                "primary": True,
                "mirror_keys": ["OLLAMA_MODEL_PEER_REVIEWER_2"],
            },
        ],
    },
    {
        "id": "analysis",
        "title": "Analysis & Summary",
        "description": "Security review, evidence checks, continuation, and final narrative.",
        "accent": "#a78bfa",
        "stage_count": 4,
        "stages": ["Security Reviewer", "Evidence Reviewer", "Continuation Reviewer", "Final Summary"],
        "core": False,
        "assignments": [
            {
                "env_key": "OLLAMA_MODEL_SECURITY_REVIEWER",
                "label": "Review & Summary",
                "primary": True,
                "mirror_keys": [
                    "OLLAMA_MODEL_EVIDENCE_REVIEWER",
                    "OLLAMA_MODEL_AGENTIC_CONTINUATION_REVIEWER",
                    "OLLAMA_MODEL_FINAL_SUMMARY",
                ],
            },
        ],
    },
]


def _family_env_keys(family: dict[str, object]) -> list[str]:
    keys: list[str] = []
    for assignment in family.get("assignments", []):
        if not isinstance(assignment, dict):
            continue
        env_key = str(assignment.get("env_key", "")).strip()
        if env_key:
            keys.append(env_key)
        for mirror in assignment.get("mirror_keys", []):
            mirror_key = str(mirror).strip()
            if mirror_key:
                keys.append(mirror_key)
    return keys


def apply_model_family_assignments(values: dict[str, str]) -> dict[str, str]:
    """Fill blank child stages from their family while preserving explicit overrides."""
    updated = {str(key): str(value).strip() for key, value in values.items()}
    effective = resolve_effective_model_assignments(updated, include_defaults=False)
    updated.update(effective)
    return updated


def resolve_effective_model_assignments(
    values: dict[str, str] | None = None,
    *,
    include_defaults: bool = True,
) -> dict[str, str]:
    """Resolve every runtime role using override > family > canonical default precedence."""
    source = {str(key): str(value).strip() for key, value in (values or {}).items()}
    effective: dict[str, str] = {}
    covered: set[str] = set()
    for family in MODEL_ROLE_FAMILIES:
        for assignment in family.get("assignments", []):
            if not isinstance(assignment, dict):
                continue
            env_key = str(assignment.get("env_key", "")).strip()
            if not env_key:
                continue
            covered.add(env_key)
            family_model = str(source.get(env_key, "")).strip()
            if not family_model and include_defaults:
                family_model = str(DEFAULT_MODEL_ASSIGNMENTS.get(env_key, "")).strip()
            if family_model:
                effective[env_key] = family_model
            for mirror in assignment.get("mirror_keys", []):
                mirror_key = str(mirror).strip()
                if not mirror_key:
                    continue
                covered.add(mirror_key)
                # Distinct reviewer recommendations apply to the built-in stack.
                # Custom families retain their legacy inheritance behavior.
                model = str(source.get(mirror_key, "")).strip()
                if not model and family_model == DEFAULT_MODEL_ASSIGNMENTS.get(env_key):
                    model = DEFAULT_MODEL_ASSIGNMENTS.get(mirror_key, "")
                model = model or family_model
                if not model and include_defaults:
                    model = str(DEFAULT_MODEL_ASSIGNMENTS.get(mirror_key, "")).strip()
                if model:
                    effective[mirror_key] = model

    for key in (*MODEL_ASSIGNMENT_KEYS, *MODEL_PULL_EXTRA_KEYS):
        if key in covered:
            continue
        model = str(source.get(key, "")).strip()
        if not model and include_defaults:
            model = str(DEFAULT_MODEL_ASSIGNMENTS.get(key, "")).strip()
        if model:
            effective[key] = model
    from model_provider_config import parse_role_assignments
    for key, assignment in parse_role_assignments(source.get("MODEL_ROLE_ASSIGNMENTS", "")).items():
        if key != "REGEX_SME_MODEL":
            effective[key] = assignment["model_id"]
    return effective


def auto_assign_recommended_model_stack(
    values: dict[str, str],
    available_models: list[str] | None = None,
) -> tuple[dict[str, str], list[str]]:
    """Fill blank family choices when their tested defaults are installed."""
    before = {str(key): str(value).strip() for key, value in values.items()}
    updated = dict(before)
    installed = {str(model).strip() for model in (available_models or []) if str(model).strip()}
    for family in MODEL_ROLE_FAMILIES:
        for assignment in family.get("assignments", []):
            if not isinstance(assignment, dict):
                continue
            env_key = str(assignment.get("env_key", "")).strip()
            if not env_key or str(updated.get(env_key, "")).strip():
                continue
            default_model = str(DEFAULT_MODEL_ASSIGNMENTS.get(env_key, "")).strip()
            if default_model and default_model in installed:
                updated[env_key] = default_model
    updated = apply_model_family_assignments(updated)
    applied = [
        key
        for key in (*MODEL_ASSIGNMENT_KEYS, *MODEL_PULL_EXTRA_KEYS)
        if not str(before.get(key, "")).strip() and str(updated.get(key, "")).strip()
    ]
    return updated, applied


def model_assignment_readiness(
    values: dict[str, str] | None = None,
    available_models: list[str] | None = None,
) -> dict[str, object]:
    """Report family and runtime readiness from the same effective assignment map."""
    effective = resolve_effective_model_assignments(values)
    installed = None if available_models is None else {
        str(model).strip() for model in available_models if str(model).strip()
    }
    family_states: list[dict[str, object]] = []
    for family in MODEL_ROLE_FAMILIES:
        required_keys: list[str] = []
        for assignment in family.get("assignments", []):
            if not isinstance(assignment, dict):
                continue
            if bool(assignment.get("optional")) and not bool(assignment.get("required_for_readiness")):
                continue
            env_key = str(assignment.get("env_key", "")).strip()
            if env_key:
                required_keys.append(env_key)
            required_keys.extend(
                str(key).strip() for key in assignment.get("mirror_keys", []) if str(key).strip()
            )
        models = [str(effective.get(key, "")).strip() for key in required_keys]
        missing_roles = [key for key in required_keys if not str(effective.get(key, "")).strip()]
        missing_models: list[str] = []
        if installed is not None:
            for model in models:
                if model and model not in installed and model not in missing_models:
                    missing_models.append(model)
        assigned = not missing_roles
        family_states.append(
            {
                "id": str(family.get("id", "")),
                "title": str(family.get("title", "")),
                "assigned": assigned,
                "ready": assigned and not missing_models,
                "missing_roles": missing_roles,
                "missing_models": missing_models,
            }
        )
    missing_assignments = [
        key for key in MODEL_ASSIGNMENT_KEYS if not str(effective.get(key, "")).strip()
    ]
    missing_models: list[str] = []
    if installed is not None:
        for model in expected_ollama_models(values):
            if model not in installed and model not in missing_models:
                missing_models.append(model)
    assigned_families = sum(1 for family in family_states if bool(family["assigned"]))
    ready_families = sum(1 for family in family_states if bool(family["ready"]))
    try:
        regex_role = regex_sme_configuration(values)
        regex_ready = bool(regex_role["model"])
        same_host = regex_role["endpoint"].rstrip("/") == str((values or {}).get("OLLAMA_HOST") or get_ollama_host()).rstrip("/")
        if installed is not None and same_host:
            regex_ready = regex_ready and regex_role["model"] in installed
        regex_role["ready"] = regex_ready
    except ValueError:
        regex_role = {"role": "regex_sme", "mode": str((values or {}).get("REGEX_SME_MODE", "")), "ready": False}
    return {
        "assessment": "assignment_and_installation_only",
        "accuracy_validated": False,
        "family_count": len(family_states),
        "assigned_family_count": assigned_families,
        "ready_family_count": ready_families,
        "families": family_states,
        "effective_assignments": effective,
        "regex_sme": regex_role,
        "missing_assignments": missing_assignments,
        "missing_models": missing_models,
        "complete": ready_families == len(family_states) and not missing_assignments and bool(regex_role["ready"]),
    }


def model_stack_summary(values: dict[str, str] | None = None) -> dict[str, object]:
    """Summarize unique tags, role count, and core vs optional pulls."""
    source = resolve_effective_model_assignments(values)
    expected = expected_ollama_models(values)
    core_tags: list[str] = []
    optional_tags: list[str] = []
    for family in MODEL_ROLE_FAMILIES:
        family_tags: list[str] = []
        for env_key in _family_env_keys(family):
            tag = str(source.get(env_key, "")).strip() or str(DEFAULT_MODEL_ASSIGNMENTS.get(env_key, "")).strip()
            if tag and tag in expected and tag not in family_tags:
                family_tags.append(tag)
        if bool(family.get("core")):
            core_tags.extend(tag for tag in family_tags if tag not in core_tags)
        else:
            optional_tags.extend(tag for tag in family_tags if tag not in optional_tags and tag not in core_tags)
    role_count = len(MODEL_ASSIGNMENT_KEYS) + len(MODEL_PULL_EXTRA_KEYS)
    return {
        "profile": detect_model_profile(source),
        "unique_tag_count": len(expected),
        "role_count": role_count,
        "core_tags": core_tags,
        "optional_tags": optional_tags,
        "families": MODEL_ROLE_FAMILIES,
    }

# v1.4.x legacy defaults (documented for rollback / upstream parity).
LEGACY_V14_MODEL_QUERY_PLANNER = "hf.co/MaziyarPanahi/Qwen3-30B-A3B-Instruct-2507-GGUF:Q4_K_M"
LEGACY_V14_MODEL_QUERY_WRITER = "deepseek-coder-v2:lite"
LEGACY_V14_MODEL_PEER_REVIEWER = LEGACY_V14_MODEL_QUERY_PLANNER

PROJECT_ROOT = Path(__file__).resolve().parent.parent
UI_ENV_PATH = PROJECT_ROOT / "config" / "ui.env"

# Persisted operator selections and credentials take precedence over inherited environment values.
UI_ENV_PREFERRED_KEYS = frozenset(
    {
        "ASK_MODEL_ASSIGNMENT",
        "SPLUNK_LAB_BEARER_TOKEN",
        "SPLUNK_REST_BEARER_TOKEN",
        "SPLUNK_HEC_TOKEN",
        "SPLUNK_PASS",
        "SPLUNK_PASSWORD",
    }
)


def display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(PROJECT_ROOT.resolve()))
    except Exception:
        return str(path)


def get_ollama_host() -> str:
    value = _get_config_value("OLLAMA_HOST", DEFAULT_OLLAMA_HOST)
    return str(value).strip().rstrip("/")


def get_ollama_keep_alive() -> str | int:
    """Ollama model retention after each request (0 = unload immediately)."""
    raw = str(_get_config_value("OLLAMA_KEEP_ALIVE", DEFAULT_OLLAMA_KEEP_ALIVE)).strip()
    if not raw:
        return 0
    lowered = raw.lower()
    if lowered in {"0", "false", "no", "off", "immediate"}:
        return 0
    if lowered.isdigit():
        return int(lowered)
    return raw


def get_runtime_routing_mode() -> str:
    """Phase 6 conditional-model routing rollout (observe/prefer/enforce)."""
    raw = str(
        _get_config_value("AGTSMITH_RUNTIME_ROUTING_MODE", DEFAULT_RUNTIME_ROUTING_MODE)
    ).strip().lower()
    return raw if raw in {"observe", "prefer", "enforce"} else DEFAULT_RUNTIME_ROUTING_MODE


def get_semantic_disposition_mode() -> str:
    """Reasoning-first semantic recovery rollout (observe/prefer/enforce)."""
    raw = str(
        _get_config_value(
            "AGTSMITH_SEMANTIC_DISPOSITION_MODE",
            DEFAULT_SEMANTIC_DISPOSITION_MODE,
        )
    ).strip().lower()
    return (
        raw
        if raw in {"observe", "prefer", "enforce"}
        else DEFAULT_SEMANTIC_DISPOSITION_MODE
    )


def get_ollama_warm_keep_alive() -> str | int:
    """Ollama keep_alive used when the UI keep-warm toggle is enabled."""
    raw = str(_get_config_value("OLLAMA_WARM_KEEP_ALIVE", DEFAULT_OLLAMA_WARM_KEEP_ALIVE)).strip()
    if not raw:
        return DEFAULT_OLLAMA_WARM_KEEP_ALIVE
    lowered = raw.lower()
    if lowered in {"0", "false", "no", "off", "immediate"}:
        return 0
    if lowered.isdigit():
        return int(lowered)
    return raw


def is_local_ollama_host(host: str | None = None) -> bool:
    """True when Ollama is reachable on the same machine as the UI sidecar."""
    from urllib.parse import urlparse

    raw = str(host or get_ollama_host()).strip()
    if not raw:
        return False
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    hostname = str(parsed.hostname or "").strip().lower()
    return hostname in LOCAL_OLLAMA_HOSTNAMES


def ollama_warm_model_names(values: dict[str, str] | None = None) -> list[str]:
    """Primary models to preload when keep-warm is enabled."""
    names: list[str] = []
    for key in ("OLLAMA_MODEL_QUERY_PLANNER", "OLLAMA_MODEL_QUERY_WRITER"):
        if isinstance(values, dict) and key in values:
            model = str(values.get(key, "")).strip()
        else:
            model = str(_get_config_value(key, "")).strip()
        if model and model not in names:
            names.append(model)
    return names


def get_mcp_request_timeout_sec() -> float:
    """Return the total timeout budget for one MCP request including retries."""
    raw = str(
        _get_config_value(
            "AGTSMITH_MCP_REQUEST_TIMEOUT_SEC",
            DEFAULT_MCP_REQUEST_TIMEOUT_SEC,
        )
    ).strip()
    try:
        return max(0.1, float(raw))
    except (TypeError, ValueError):
        return float(DEFAULT_MCP_REQUEST_TIMEOUT_SEC)


def get_ollama_request_timeout_sec() -> float:
    """Return the timeout budget for one non-streaming Ollama request."""
    raw = str(
        _get_config_value(
            "AGTSMITH_OLLAMA_REQUEST_TIMEOUT_SEC",
            DEFAULT_OLLAMA_REQUEST_TIMEOUT_SEC,
        )
    ).strip()
    try:
        return max(0.1, float(raw))
    except (TypeError, ValueError):
        return float(DEFAULT_OLLAMA_REQUEST_TIMEOUT_SEC)


def get_edge_llm_enabled() -> bool:
    return str(_get_config_value("EDGE_LLM_ENABLED", "0")).strip() == "1"


def get_edge_llm_host() -> str:
    value = _get_config_value("EDGE_LLM_HOST", "")
    return str(value).strip().rstrip("/")


def get_edge_llm_model() -> str:
    return str(_get_config_value("EDGE_LLM_MODEL", DEFAULT_EDGE_LLM_MODEL)).strip() or DEFAULT_EDGE_LLM_MODEL


def get_edge_llm_role() -> str:
    return str(_get_config_value("EDGE_LLM_ROLE", DEFAULT_EDGE_LLM_ROLE)).strip() or DEFAULT_EDGE_LLM_ROLE


def get_edge_llm_timeout_sec() -> str:
    return str(_get_config_value("EDGE_LLM_TIMEOUT_SEC", DEFAULT_EDGE_LLM_TIMEOUT_SEC)).strip() or DEFAULT_EDGE_LLM_TIMEOUT_SEC


def mcp_pipeline_router_enabled() -> bool:
    return str(_get_config_value("MCP_PIPELINE_ROUTER_ENABLED", "1")).strip() == "1"


def mcp_deterministic_auto_route() -> bool:
    return str(_get_config_value("MCP_DETERMINISTIC_AUTO_ROUTE", "1")).strip() == "1"


def mcp_deterministic_min_confidence() -> float:
    raw = str(_get_config_value("MCP_DETERMINISTIC_MIN_CONFIDENCE", "0.90")).strip()
    try:
        return max(0.0, min(1.0, float(raw)))
    except (TypeError, ValueError):
        return 0.90


def get_soc_ui_session_timeout_min() -> str:
    return (
        str(_get_config_value("SOC_UI_SESSION_TIMEOUT_MIN", DEFAULT_SOC_UI_SESSION_TIMEOUT_MIN)).strip()
        or DEFAULT_SOC_UI_SESSION_TIMEOUT_MIN
    )


def get_soc_ui_session_remember_timeout_min() -> str:
    return (
        str(_get_config_value("SOC_UI_SESSION_REMEMBER_TIMEOUT_MIN", DEFAULT_SOC_UI_SESSION_REMEMBER_TIMEOUT_MIN)).strip()
        or DEFAULT_SOC_UI_SESSION_REMEMBER_TIMEOUT_MIN
    )


def get_env_profile_auto_refresh_enabled() -> bool:
    """Whether the background Data Domains scheduler should run at all."""
    raw = str(
        _get_config_value("ENV_PROFILE_AUTO_REFRESH_ENABLED", DEFAULT_ENV_PROFILE_AUTO_REFRESH_ENABLED)
    ).strip()
    return raw != "0"


def get_env_profile_refresh_interval_minutes() -> int:
    """Cadence, in minutes, for the Data Domains auto-refresh scheduler.

    Configure page offers 60 minutes (default), 4 hours, or once a day, but
    any positive integer supplied directly via env/config is honored so
    operators can fine-tune it outside the UI if needed.
    """
    raw = str(
        _get_config_value(
            "ENV_PROFILE_REFRESH_INTERVAL_MINUTES", DEFAULT_ENV_PROFILE_REFRESH_INTERVAL_MINUTES
        )
    ).strip()
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return int(DEFAULT_ENV_PROFILE_REFRESH_INTERVAL_MINUTES)
    return value if value > 0 else int(DEFAULT_ENV_PROFILE_REFRESH_INTERVAL_MINUTES)


def get_splunk_mcp_url() -> str:
    return str(_get_config_value("SPLUNK_MCP_URL", DEFAULT_SPLUNK_MCP_URL)).strip()


def get_splunk_base_url() -> str:
    explicit = str(_get_config_value("SPLUNK_BASE_URL", "")).strip()
    if explicit:
        return explicit.rstrip("/")
    parsed = urlparse(get_splunk_mcp_url())
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return DEFAULT_SPLUNK_BASE_URL


def get_runtime_setting(name: str, default: str = "") -> str:
    """Read ordinary runtime settings with the same env/saved-file precedence as roles."""
    return str(_get_config_value(name, default)).strip()


def get_runtime_secret(name: str, default: str = "") -> str:
    return str(_get_config_value(name, default)).strip()


def get_model_assignment(name: str, default: str = "") -> str:
    from model_provider_config import ASSIGNMENTS_KEY, parse_role_assignments
    assigned = parse_role_assignments(_get_config_value(ASSIGNMENTS_KEY, ""))
    if name in assigned and name not in {"regex_sme", "REGEX_SME_MODEL"}:
        return assigned[name]["model_id"]
    if name in {"regex_sme", "REGEX_SME_MODEL"}:
        return regex_sme_configuration()["model"]
    explicit = {
        key: str(_get_config_value(key, "")).strip()
        for key in (*MODEL_ASSIGNMENT_KEYS, *MODEL_PULL_EXTRA_KEYS)
    }
    configured = {key: value for key, value in explicit.items() if value}
    if str(_get_config_value(MODEL_PROFILE_ENV_KEY, "")).strip():
        # An explicitly selected named profile is authoritative for the roles it
        # controls, so stale per-role values cannot silently defeat the profile.
        configured.update(MODEL_PROFILE_ASSIGNMENTS[configured_model_profile()])
    mirror_keys = {
        str(mirror).strip()
        for family in MODEL_ROLE_FAMILIES
        for assignment in family.get("assignments", [])
        if isinstance(assignment, dict)
        for mirror in assignment.get("mirror_keys", [])
        if str(mirror).strip()
    }
    if name not in mirror_keys and not configured.get(name, "") and str(default).strip():
        configured[name] = str(default).strip()
    effective = resolve_effective_model_assignments(configured)
    return str(effective.get(name, "")).strip() or default


def parse_env_file(path: Path | None = None) -> tuple[list[str], dict[str, str]]:
    target = path or UI_ENV_PATH
    if not target.exists():
        return [], {}
    lines = target.read_text(encoding="utf-8").splitlines()
    values: dict[str, str] = {}
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        name, value = key.strip(), value.strip()
        # python-dotenv producers quote values. Decode only model/profile
        # settings; secret and unrelated configuration semantics are unchanged.
        if (name in MODEL_ASSIGNMENT_KEYS or name in REGEX_SME_CONFIG_KEYS or name in {MODEL_PROFILE_ENV_KEY, "MODEL_ROLE_ASSIGNMENTS"}) and len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            from dotenv import dotenv_values
            from io import StringIO
            value = dotenv_values(stream=StringIO(name + '=' + value), interpolate=False).get(name) or ''
        values[name] = value
    return lines, values


def _get_config_value(name: str, default: str = "") -> str:
    frozen = _INVESTIGATION_MODELS.get()
    if frozen is not None and name in frozen:
        return str(frozen[name])
    env_val = str(os.getenv(name, "")).strip()
    _lines, values = parse_env_file()
    file_val = str(values.get(name, "")).strip()

    if name in UI_ENV_PREFERRED_KEYS and file_val:
        # Inherited variables can retain an old model assignment or a partial token after restart.
        return file_val

    if env_val:
        return env_val
    if file_val:
        return file_val
    return default


def get_time_semantics_settings() -> dict[str, str | int]:
    """Return validated, bounded non-secret enterprise calendar settings."""
    timezone_name = _get_config_value("AGTSMITH_TIMEZONE", DEFAULT_TIMEZONE)
    try:
        ZoneInfo(timezone_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(
            f"invalid AGTSMITH_TIMEZONE IANA name: {timezone_name}"
        ) from exc

    weekday_names = {
        "sunday": 0,
        "monday": 1,
        "tuesday": 2,
        "wednesday": 3,
        "thursday": 4,
        "friday": 5,
        "saturday": 6,
    }
    raw_week = _get_config_value(
        "AGTSMITH_WEEK_START",
        DEFAULT_WEEK_START,
    ).casefold()
    if raw_week.isdigit() and int(raw_week) in range(7):
        week_start = int(raw_week)
    elif raw_week in weekday_names:
        week_start = weekday_names[raw_week]
    else:
        raise ValueError(
            "AGTSMITH_WEEK_START must be Sunday-Saturday or 0-6"
        )

    date_order = _get_config_value(
        "AGTSMITH_DATE_ORDER",
        DEFAULT_DATE_ORDER,
    ).upper()
    if date_order not in {"MDY", "DMY"}:
        raise ValueError("AGTSMITH_DATE_ORDER must be MDY or DMY")

    try:
        fiscal_month = int(
            _get_config_value(
                "AGTSMITH_FISCAL_YEAR_START_MONTH",
                DEFAULT_FISCAL_YEAR_START_MONTH,
            )
        )
    except ValueError as exc:
        raise ValueError(
            "AGTSMITH_FISCAL_YEAR_START_MONTH must be an integer from 1 to 12"
        ) from exc
    if fiscal_month not in range(1, 13):
        raise ValueError(
            "AGTSMITH_FISCAL_YEAR_START_MONTH must be an integer from 1 to 12"
        )
    fiscal_label = _get_config_value(
        "AGTSMITH_FISCAL_YEAR_LABEL",
        DEFAULT_FISCAL_YEAR_LABEL,
    ).casefold()
    if fiscal_label not in {"start", "end"}:
        raise ValueError("AGTSMITH_FISCAL_YEAR_LABEL must be start or end")

    return {
        "timezone": timezone_name,
        "week_start": week_start,
        "date_order": date_order,
        "fiscal_year_start_month": fiscal_month,
        "fiscal_year_label": fiscal_label,
    }


def write_env_file(updates: dict[str, str], path: Path | None = None) -> Path:
    target = path or UI_ENV_PATH
    lines, current = parse_env_file(target)
    normalized = {str(k).strip(): str(v).strip() for k, v in updates.items() if str(k).strip()}
    if not lines:
        lines = ["# Lab-only, temporary values. Not production-safe."]

    seen: set[str] = set()
    new_lines: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            new_lines.append(line)
            continue
        key, _value = line.split("=", 1)
        key = key.strip()
        if key in normalized:
            new_lines.append(f"{key}={normalized[key]}")
            seen.add(key)
        else:
            new_lines.append(line)
            seen.add(key)

    missing = [k for k in normalized.keys() if k not in seen]
    if missing:
        if new_lines and new_lines[-1].strip():
            new_lines.append("")
        for key in missing:
            new_lines.append(f"{key}={normalized[key]}")

    target.parent.mkdir(parents=True, exist_ok=True)
    payload = "\n".join(new_lines).rstrip() + "\n"
    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    temp_path = Path(temp_name)
    try:
        os.fchmod(fd, 0o600)
        file_obj = os.fdopen(fd, "w", encoding="utf-8")
        fd = -1
        with file_obj as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, target)
        target.chmod(0o600)
    finally:
        if fd >= 0:
            os.close(fd)
        if temp_path.exists():
            temp_path.unlink()
    return target


DEFAULT_SAVED_QUERY_SAVE_REQUIRES_APPROVAL = "0"
DEFAULT_SAVED_QUERY_SHORTCUT_ENABLED = "1"
DEFAULT_SAVED_QUERY_AUTO_THRESHOLD = "0.92"
DEFAULT_SAVED_QUERY_SUGGEST_THRESHOLD = "0.80"
DEFAULT_SAVED_QUERY_INCLUDE_OPTIMIZATION_ASSETS = "0"


def _env_flag(name: str, default: str = "0") -> bool:
    value = _get_config_value(name, default).strip().lower()
    return value not in {"0", "false", "no", ""}


def _env_float(name: str, default: str) -> float:
    raw = _get_config_value(name, default).strip()
    try:
        return float(raw)
    except Exception:
        return float(default)


def saved_query_save_requires_approval() -> bool:
    return _env_flag("SPL_SAVED_QUERY_SAVE_REQUIRES_APPROVAL", DEFAULT_SAVED_QUERY_SAVE_REQUIRES_APPROVAL)


def saved_query_shortcut_enabled() -> bool:
    return _env_flag("SPL_SAVED_QUERY_SHORTCUT_ENABLED", DEFAULT_SAVED_QUERY_SHORTCUT_ENABLED)


def saved_query_include_optimization_assets() -> bool:
    return _env_flag(
        "SPL_SAVED_QUERY_INCLUDE_OPTIMIZATION_ASSETS",
        DEFAULT_SAVED_QUERY_INCLUDE_OPTIMIZATION_ASSETS,
    )


def saved_query_auto_threshold() -> float:
    return _env_float("SPL_SAVED_QUERY_AUTO_THRESHOLD", DEFAULT_SAVED_QUERY_AUTO_THRESHOLD)


def saved_query_suggest_threshold() -> float:
    return _env_float("SPL_SAVED_QUERY_SUGGEST_THRESHOLD", DEFAULT_SAVED_QUERY_SUGGEST_THRESHOLD)
