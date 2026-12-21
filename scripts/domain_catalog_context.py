"""Project customer domain definitions into a request-authorized planner field catalog."""

from __future__ import annotations

import fcntl
import os
import sqlite3
from pathlib import Path

from domain_field_catalog import FORMAT, catalog_revision, refresh_catalog, search_catalog
from domain_investigation import FIELD, load_domain_settings
from environment_profile import KNOWN_SOURCETYPE_SEMANTICS, PROFILE_PATH_DEFAULT
from investigation_discovery import permitted_candidates
from retrieval_eligibility import inference_record_eligible
from source_selection import digest


def _permitted_sources(question, inventory, *, allowed_pairs=None):
    # Follow the same candidate policy as the native discovery and frequency paths.
    rows = [
        {"dataset": {"index": row["index"], "sourcetype": st}}
        for row in inventory.get("indexes", [])
        if isinstance(row, dict) and isinstance(row.get("index"), str)
        and isinstance(row.get("sourcetypes"), list) and inference_record_eligible(row)
        for st in row["sourcetypes"] if isinstance(st, str) and (allowed_pairs is None or (row["index"], st) in allowed_pairs)
    ]
    decision = permitted_candidates(question, {"discovery": {"candidates": rows}},
                                    profile=inventory, candidate_limit=None)
    return decision["candidates"]


def _authorized_inventory(inventory):
    receipt = inventory.get("inventory_receipt") if isinstance(inventory, dict) else None
    return (isinstance(receipt, dict) and receipt.get("status") == "observed"
            and receipt.get("authorization_refreshed") is True
            and isinstance(receipt.get("identity"), str) and bool(receipt["identity"]))


def operator_source_aliases(question, inventory, *, allowed_pairs=None):
    """Approved names for an entire source, scoped to currently permitted visible pairs."""
    if not isinstance(question, str) or not _authorized_inventory(inventory):
        return {}
    pairs = {(s["dataset"]["index"], s["dataset"]["sourcetype"])
             for s in _permitted_sources(question, inventory)}
    if allowed_pairs is not None:
        pairs.intersection_update(allowed_pairs)
    return {(r["index"], r["sourcetype"]): list(r["source_aliases"])
            for r in load_domain_settings()
            if (r["index"], r["sourcetype"]) in pairs and r["enabled"]
            and not r["context"] and not r["outcomes"] and r.get("source_aliases")}


# Bump this version when projection semantics change without changing their
# source data. Bundled alias sets and descriptions are hashed as live inputs.
PROJECTION_VERSION = "source-qualified-projection/1"
FORMAT_DESCRIPTIONS = {"event_id": "Possible numeric Windows event identifier.",
                       "channel": "Possible Windows event log channel name.",
                       "provider": "Possible Windows event producer or provider name."}


def _source_inputs(pairs, inventory, settings):
    from domain_catalog_probe import observed_fields
    from frequency_source_binding import population_hint
    active = {(s["index"], s["sourcetype"]): {k: v for k, v in s.items() if k != "source_aliases"}
              for s in settings if s["enabled"]}
    sources = []
    for index, st in sorted(pairs):
        names = set()
        # Re-verify receipt, field names and eligibility even for a warm catalog.
        block = inventory.get("index_sourcetype_field_inventory", {}).get(index, {}).get(st, {})
        if isinstance(block, dict) and inference_record_eligible(block):
            for item in observed_fields(index, st, block, inventory["inventory_receipt"]):
                if isinstance(item, dict) and inference_record_eligible(item):
                    name = item.get("field")
                    if isinstance(name, str) and name and len(name) <= 256 and name.isprintable():
                        names.add(name)
        vendor = KNOWN_SOURCETYPE_SEMANTICS.get(st.casefold(), {})
        sources.append({"index": index, "sourcetype": st, "names": sorted(names),
                        "field_aliases": vendor.get("field_aliases", {}),
                        "vendor_description": vendor.get("description", ""),
                        "format_hint": population_hint(inventory, index, st),
                        "setting": active.get((index, st))})
    return sources


def _cards(sources, dimensions):
    # The complete set of inputs here is also the set hashed before a warm lookup.
    for source in sources:
        index, st = source["index"], source["sourcetype"]
        fields = {name: {"provenance": "observed_schema"} for name in source["names"]}
        # Publicly bundled alias proposals have vendor lineage, even when the name
        # is also observed. They do not assert that the role is valid for this source.
        for role, aliases in source["field_aliases"].items():
            if not isinstance(aliases, list):
                continue
            for name in aliases:
                if not isinstance(name, str) or not FIELD.fullmatch(name):
                    continue
                entry = fields.setdefault(name, {})
                entry.update(provenance="vendor_alias_hint", description=source["vendor_description"])
                entry.setdefault("roles", []).append(role)

        setting = source["setting"]
        if setting:
            roles = {physical: semantic for semantic, physical in setting["bindings"].items()}
            notes = setting.get("field_notes", {})
            for name in sorted(set(roles) | set(notes)):
                # Operators describe their configured event population. A vendor can
                # propose a broader or different meaning for the same physical field.
                # Keep the facets separate, including their scope and author.
                previous = fields.get(name, {})
                note = notes.get(name, {})
                fields[name] = {
                    "provenance": "operator_domain_setting" if name in roles else "operator_field_note",
                    "roles": [roles[name]] if name in roles else [],
                    "description": note.get("description", ""),
                    "aliases": note.get("aliases", []),
                    "context": setting["context"],
                    "capability": setting["capability"],
                    "outcomes": setting["outcomes"] if roles.get(name) == "outcome" else {},
                }
                if previous.get("provenance") == "vendor_alias_hint":
                    fields[name]["vendor_meaning"] = {
                        "provenance": "vendor_alias_hint",
                        "roles": previous["roles"],
                        "description": previous["description"],
                    }
        # Source labels propose a format. The existing native verifier owns the
        # format-specific aliases and establishes their applicability per window.
        if source["format_hint"]:
            for role, names in dimensions.items():
                for name in names:
                    hint = {"provenance": "native_format_hint", "roles": [role],
                            "description": FORMAT_DESCRIPTIONS[role]}
                    if name in fields:
                        fields[name]["format_meaning"] = hint
                    else:
                        fields[name] = hint
        for name, card in fields.items():
            yield {"index": index, "sourcetype": st, "field": name, **card}


def planner_field_candidates(question, inventory, *, limit=12, allowed_pairs=None, retrieval_query=None):
    """Refresh before retrieval, using only current policy and visible source pairs.

    The durable sources of truth are the existing settings, current visible inventory,
    and bundled definitions. The index is a disposable derivative for one credential
    and policy scope. Failed refreshes never return an older candidate set.
    """
    unavailable = {"status": "unavailable", "revision": "", "candidates": []}
    if not isinstance(question, str) or not _authorized_inventory(inventory):
        return {**unavailable, "reason": "current_inventory_required"}
    receipt = inventory["inventory_receipt"]
    try:
        pairs = {(s["dataset"]["index"], s["dataset"]["sourcetype"])
                 for s in _permitted_sources(question, inventory)}
        root = Path(os.getenv("AGTSMITH_DOMAIN_FIELD_CATALOG_DIR",
                              str(Path(PROFILE_PATH_DEFAULT).parent / "domain_field_catalog")))
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        # A scope-specific file avoids even indirect lexical-ranking disclosure via
        # other users' corpus statistics. Recompute policy and visibility every call.
        path = root / (digest(["customer-domain-fields/v1", receipt["identity"]]) + ".sqlite")
        with path.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            from frequency_source_binding import DIMENSIONS
            sources = _source_inputs(pairs, inventory, load_domain_settings())
            inputs_revision = digest([PROJECTION_VERSION, FORMAT, FIELD.pattern,
                                      DIMENSIONS, FORMAT_DESCRIPTIONS, sources])
            revision = catalog_revision(path, inputs_revision=inputs_revision)
            if not revision:
                revision = refresh_catalog(path, _cards(sources, DIMENSIONS),
                                           inputs_revision=inputs_revision)["revision"]
            searchable = pairs if allowed_pairs is None else pairs.intersection(allowed_pairs)
            candidates = search_catalog(path, retrieval_query or question, allowed_pairs=searchable, limit=limit,
                                        expected_revision=revision, include_small_source=True)
        return {"status": "available" if candidates else "empty",
                "revision": revision, "candidates": candidates}
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError):
        # This is optional planner context. Leave the existing native investigation
        # available without disclosing paths, field values, or a stale catalog.
        return {**unavailable, "reason": "domain_catalog_unavailable"}
