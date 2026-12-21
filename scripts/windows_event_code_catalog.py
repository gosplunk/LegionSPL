#!/usr/bin/env python3
"""Load Tier-1 Windows Security and Sysmon event code catalog for RAG and reviewers."""

from __future__ import annotations

import json
import hashlib
import os
import re
from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None  # type: ignore

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CATALOG_PATH = PROJECT_ROOT / "config" / "windows_event_code_catalog.yaml"
PACKAGED_CATALOG_PATH = PROJECT_ROOT / "data" / "windows_event_codes" / "catalog.yaml"
MANIFEST_PATH = PACKAGED_CATALOG_PATH.with_name("manifest.json")
OVERRIDE_ENV = "AGTSMITH_WINDOWS_EVENT_CATALOG_PATH"
RAG_DOC_PATH = PROJECT_ROOT / "docs" / "reference" / "rag_sources" / "windows_event_code_catalog.md"


def _resource_path(path: Path) -> str:
    path = path.resolve()
    return str(path.relative_to(PROJECT_ROOT)) if path.is_relative_to(PROJECT_ROOT) else str(path)


@lru_cache(maxsize=16)
def _parse_catalog(content: bytes) -> dict[str, Any]:
    if yaml is None:
        raise RuntimeError("PyYAML required to load windows event code catalog")
    class UniqueMappingLoader(yaml.SafeLoader):
        pass

    def mapping(loader, node, deep=False):
        keys = [loader.construct_object(key, deep=deep) for key, _ in node.value]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate_catalog_key")
        return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)

    UniqueMappingLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    payload = yaml.load(content.decode("utf-8"), Loader=UniqueMappingLoader)
    if (not isinstance(payload, dict) or type(payload.get("version")) not in {str, int}
            or not str(payload["version"]).strip() or not isinstance(payload.get("entries"), list)
            or not all(isinstance(entry, dict) for entry in payload["entries"])
            or not isinstance(payload.get("intent_index", {}), dict)):
        raise ValueError("invalid_catalog_structure")
    return payload


def _selection() -> tuple[dict[str, Any], dict[str, Any]]:
    """Select shipped knowledge without writing to the persistent config volume.

    Only byte-identical historical shipped files are superseded automatically.
    Any other legacy file is a complete operator override, including removals.
    An explicit override path can deliberately pin even a historical version.
    Reads are content keyed so same-process configuration changes are visible.
    """
    identity: dict[str, Any] = {"status": "unavailable", "selected_path": "",
        "selected_sha256": "", "selected_version": "", "source_kind": "",
        "packaged": {"path": _resource_path(PACKAGED_CATALOG_PATH)},
        "legacy": {"path": _resource_path(CATALOG_PATH), "present": CATALOG_PATH.exists()}}
    try:
        packaged = PACKAGED_CATALOG_PATH.read_bytes()
        packaged_sha = hashlib.sha256(packaged).hexdigest()
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        identity["packaged"].update(sha256=packaged_sha, version=manifest.get("resource_version"))
        if (manifest.get("schema_version") != 1 or manifest.get("packaged_sha256") != packaged_sha
                or not isinstance(manifest.get("legacy_shipped_files"), list)):
            raise ValueError("packaged_catalog_manifest_mismatch")
        original = CATALOG_PATH.read_bytes() if CATALOG_PATH.exists() else None
        original_sha = hashlib.sha256(original).hexdigest() if original is not None else ""
        historical = next((row for row in manifest["legacy_shipped_files"]
            if isinstance(row, dict) and row.get("sha256") == original_sha), None)
        identity["legacy"].update(sha256=original_sha, known_shipped=historical is not None)
        if historical:
            identity["legacy"].update(version=historical.get("version"), git_commit=historical.get("git_commit"))
        explicit = os.environ.get(OVERRIDE_ENV, "").strip()
        if explicit:
            selected = Path(explicit).expanduser()
            if not selected.is_absolute():
                selected = PROJECT_ROOT / selected
            identity.update(selected_path=_resource_path(selected), source_kind="explicit_operator_override")
            content = selected.read_bytes()
        elif original is not None and not historical:
            identity.update(selected_path=_resource_path(CATALOG_PATH), source_kind="legacy_operator_override")
            content = original
        else:
            identity.update(selected_path=_resource_path(PACKAGED_CATALOG_PATH), source_kind="packaged")
            content = packaged
        identity["selected_sha256"] = hashlib.sha256(content).hexdigest()
        catalog = deepcopy(_parse_catalog(content))
        identity["selected_version"] = str(catalog["version"])
        if identity["source_kind"] == "packaged" and identity["selected_version"] != str(manifest["resource_version"]):
            raise ValueError("packaged_catalog_version_mismatch")
        if identity["source_kind"] == "legacy_operator_override":
            identity["legacy"]["version"] = identity["selected_version"]
        identity["status"] = "available"
        catalog["provenance"] = deepcopy(identity)
        return catalog, identity
    except (OSError, ValueError, TypeError, RuntimeError, yaml.YAMLError if yaml else ValueError) as exc:
        # Never replace a broken operator override with different shipped meaning.
        # Optional enrichment can remain unavailable while valid searches finish.
        identity["error"] = "catalog_unavailable:" + type(exc).__name__
        return {"version": "unavailable", "entries": [], "intent_index": {},
                "provenance": deepcopy(identity)}, identity


def load_catalog() -> dict[str, Any]:
    return _selection()[0]


# Preserve the old maintenance/test hook; selection itself is never cached.
load_catalog.cache_clear = _parse_catalog.cache_clear


def catalog_provenance() -> dict[str, Any]:
    """Read-only selected and packaged identities; never return file contents."""
    return _selection()[1]


def catalog_entries() -> list[dict[str, Any]]:
    raw = load_catalog().get("entries", [])
    return [row for row in raw if isinstance(row, dict)]


def lookup_by_intent(intent: str) -> dict[str, Any] | None:
    intent_name = str(intent or "").strip()
    if not intent_name:
        return None
    for entry in catalog_entries():
        if str(entry.get("intent", "")).strip() == intent_name:
            return entry
    if intent_name == "failed_login_activity":
        return lookup_by_intent("windows_auth_failures")
    return None


def lookup_by_event_code(code: str | int) -> dict[str, Any] | None:
    token = str(code or "").strip()
    if not token:
        return None
    for entry in catalog_entries():
        codes = [str(item).strip() for item in entry.get("event_codes", []) if str(item).strip()]
        if token in codes:
            return entry
    return None


def authentication_outcome_entries() -> list[dict[str, Any]]:
    """Return only catalog entries with explicit canonical auth semantics."""
    return [
        entry
        for entry in catalog_entries()
        if str(entry.get("authentication_outcome", "")).strip().casefold()
        in {"success", "failure"}
    ]


def intents_for_question(question: str) -> list[str]:
    q = str(question or "").lower()
    matched: list[str] = []
    for entry in catalog_entries():
        intent = str(entry.get("intent", "")).strip()
        if not intent:
            continue
        name = str(entry.get("name", "")).lower()
        codes = [str(c) for c in entry.get("event_codes", [])]
        channel = str(entry.get("channel", "")).lower()
        tokens = [
            intent.replace("_", " "),
            name,
            f"eventcode {codes[0]}" if codes else "",
            f"event id {codes[0]}" if codes else "",
            f"eventid {codes[0]}" if codes else "",
            channel,
        ]
        if any(tok and tok in q for tok in tokens):
            matched.append(intent)
        elif codes and any(re.search(rf"\b{re.escape(code)}\b", q) for code in codes):
            matched.append(intent)
    if "failed logon" in q or "failed login" in q:
        if "windows_auth_failures" not in matched:
            matched.append("windows_auth_failures")
    if "sysmon" in q and "dns" in q and "windows_sysmon_dns_activity" not in matched:
        matched.append("windows_sysmon_dns_activity")
    if "sysmon" in q and "network" in q and "windows_sysmon_network_activity" not in matched:
        matched.append("windows_sysmon_network_activity")
    if "sysmon" in q and "process" in q and "windows_process_activity" not in matched:
        matched.append("windows_process_activity")
    return list(dict.fromkeys(matched))


def rag_tokens_for_intent(intent: str) -> set[str]:
    entry = lookup_by_intent(intent)
    tokens: set[str] = set()
    if not entry:
        return tokens
    tokens.add(str(entry.get("intent", "")).lower())
    for code in entry.get("event_codes", []):
        tokens.add(str(code).lower())
    tokens.update(str(field).lower() for field in entry.get("key_fields", []) if str(field).strip())
    channel = str(entry.get("channel", "")).strip().lower()
    if channel:
        tokens.add(channel)
        if "sysmon" in channel:
            tokens.update({"sysmon", "xmlwineventlog", "eventcode", "eventid"})
    tokens.update({"xmlwineventlog", "wineventlog", "windows"})
    return tokens


def build_event_code_rag_context(
    question: str,
    *,
    intent: str = "",
    max_entries: int = 3,
    max_chars: int = 1400,
) -> str:
    intents = []
    if str(intent or "").strip():
        intents.append(str(intent).strip())
    intents.extend(intents_for_question(question))
    intents = list(dict.fromkeys(intents))[: max(1, max_entries)]

    lines = ["[WINDOWS_EVENT_CODE_CATALOG]"]
    for intent_name in intents:
        entry = lookup_by_intent(intent_name)
        if not entry:
            continue
        codes = ", ".join(str(c) for c in entry.get("event_codes", []))
        fields = ", ".join(str(f) for f in entry.get("key_fields", [])[:8])
        anti = entry.get("anti_patterns", [])
        anti_text = "; ".join(str(a) for a in anti[:2]) if isinstance(anti, list) else ""
        lines.append(
            f"- intent={entry.get('intent')} codes={codes} name={entry.get('name')} "
            f"channel={entry.get('channel')} mitre={','.join(entry.get('mitre', []) or [])}"
        )
        lines.append(f"  filter={entry.get('spl_filter', '')}")
        lines.append(f"  key_fields={fields}")
        if anti_text:
            lines.append(f"  anti_patterns={anti_text}")
    text = "\n".join(lines).strip()
    if len(text) > max_chars:
        return text[: max_chars - 3].rstrip() + "..."
    return text


def build_event_code_reviewer_context(
    *,
    question: str = "",
    intent: str = "",
    query: str = "",
    max_chars: int = 900,
) -> dict[str, Any]:
    intent_name = str(intent or "").strip()
    entry = lookup_by_intent(intent_name)
    if entry is None and query:
        for match in re.finditer(r"(?:EventCode|EventID)\s*=\s*(\d+)", query, flags=re.IGNORECASE):
            entry = lookup_by_event_code(match.group(1))
            if entry:
                break
    if entry is None:
        for candidate in intents_for_question(question):
            entry = lookup_by_intent(candidate)
            if entry:
                break
    if entry is None:
        return {}
    payload = {
        "event_code": entry.get("event_codes", [""])[0],
        "event_name": entry.get("name", ""),
        "channel": entry.get("channel", ""),
        "intent": entry.get("intent", ""),
        "mitre_techniques": entry.get("mitre", []),
        "expected_key_fields": entry.get("key_fields", []),
        "spl_filter": entry.get("spl_filter", ""),
        "anti_patterns": entry.get("anti_patterns", []),
    }
    text = json.dumps(payload, sort_keys=True)
    if len(text) > max_chars:
        payload["anti_patterns"] = list(payload.get("anti_patterns", []))[:1]
    return payload


def benchmark_cases_from_catalog() -> list[str]:
    cases: list[str] = []
    for entry in catalog_entries():
        case = str(entry.get("lab_benchmark_case", "")).strip()
        if case:
            cases.append(case)
    return cases
