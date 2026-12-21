"""Operator field meanings are hypotheses until a request-local source probe verifies them.

Persist one setting per exact index/sourcetype pair, outside refreshable profile
artifacts. A saved setting does not grant access to a dataset.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from environment_profile import PROFILE_PATH_DEFAULT, _environment_profile_snapshot
from query_policy import validate_query_args
from source_selection import digest

SETTINGS_PATH = Path(PROFILE_PATH_DEFAULT).parent / "domain_settings.json"
CAPABILITIES = {"authentication", "network", "process", "application"}
FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_.:-]{0,127}")
DATASET = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}")
MAX_PROBED = 8
MAX_GROUPED_PROBED = 100
MCP_QUERY_CHARACTER_LIMIT = 5000


def _pairs(profile):
    return {
        (r["index"], st)
        for r in (profile or {}).get("indexes", [])
        if isinstance(r, dict) and isinstance(r.get("index"), str)
        for st in r.get("sourcetypes", [])
        if isinstance(st, str)
    }


def _literal(v):
    if not isinstance(v, str) or not re.fullmatch(r"""[A-Za-z0-9 _.'"/:@+=-]{1,160}""", v):
        raise ValueError("Setting values must be bounded literal values")
    return v


def _field_notes(notes):
    """Normalize operator-authored metadata; notes supply hints, never native proof."""
    if not isinstance(notes, dict) or len(notes) > 256:
        raise ValueError("Specify at most 256 field notes per source")
    result = {}
    for field, entry in notes.items():
        if not isinstance(field, str) or not FIELD.fullmatch(field):
            raise ValueError("A field note must identify one exact field")
        if not isinstance(entry, dict) or set(entry) - {"description", "aliases"}:
            raise ValueError("A field note accepts a description and aliases")
        description = entry.get("description", "")
        aliases = entry.get("aliases", [])
        if not isinstance(description, str) or len(description) > 512 or any(
            not c.isprintable() and c not in "\n\t\r" for c in description
        ):
            raise ValueError("Field descriptions must be text of at most 512 characters")
        if not isinstance(aliases, list) or len(aliases) > 12 or not all(
            isinstance(alias, str) and alias.strip() and len(alias) <= 80
            and alias.isprintable() for alias in aliases
        ):
            raise ValueError("A field note accepts up to 12 short nonempty aliases")
        aliases = [alias.strip() for alias in aliases]
        if len(aliases) != len(set(aliases)):
            raise ValueError("A field note's aliases must be distinct")
        if not description.strip() and not aliases:
            raise ValueError("Give each field note a description or alias")
        result[field] = {"description": description.strip(), "aliases": aliases}
    return result


def _source_aliases(values):
    if not isinstance(values, list) or len(values) > 12:
        raise ValueError("Enter at most 12 names for this source")
    normalized = []
    for value in values:
        if (not isinstance(value, str) or len(value) > 80 or not value.isprintable()
                or not any(c.isalnum() for c in value)):
            raise ValueError("Each source name must be printable text of at most 80 characters")
        normalized.append(" ".join(value.split()))
    if len(normalized) != len({v.casefold() for v in normalized}):
        raise ValueError("Each name for this source must be distinct")
    return normalized


def _setting(row):
    if not isinstance(row, dict) or set(row) - {
        "index",
        "sourcetype",
        "enabled",
        "capability",
        "bindings",
        "outcomes",
        "context",
        "field_notes",
        "source_aliases",
    }:
        raise ValueError("Unexpected domain setting")
    if not all(isinstance(row.get(k), str) and DATASET.fullmatch(row[k]) for k in ("index", "sourcetype")):
        raise ValueError("Specify an exact index and sourcetype")
    if (
        type(row.get("enabled")) is not bool
        or not isinstance(row.get("capability"), str)
        or row["capability"] not in CAPABILITIES
    ):
        raise ValueError("Select an enabled state and supported domain capability")
    bindings, outcomes, context = row.get("bindings", {}), row.get("outcomes", {}), row.get("context", [])
    if (
        not isinstance(bindings, dict)
        or set(bindings) - {"account", "destination", "outcome", "realm"}
        or not all(isinstance(v, str) and FIELD.fullmatch(v) for v in bindings.values())
        or len(set(bindings.values())) != len(bindings)
    ):
        raise ValueError("Role fields must be distinct field identifiers")
    if not isinstance(outcomes, dict) or set(outcomes) - {"failure", "success"}:
        raise ValueError("Invalid outcome names")
    for v in outcomes.values():
        _literal(v)
    if len(set(outcomes.values())) != len(outcomes):
        raise ValueError("Failure and success require different values")
    if not isinstance(context, list) or len(context) > 8:
        raise ValueError("Too many event context filters")
    for term in context:
        if (
            not isinstance(term, dict)
            or set(term) != {"field", "value"}
            or not isinstance(term["field"], str)
            or not FIELD.fullmatch(term["field"])
        ):
            raise ValueError("Context filters require a field name and literal value")
        _literal(term["value"])
    if len({v["field"] for v in context}) != len(context):
        raise ValueError("Specify only one value per context field")
    return {
        **row,
        **({"field_notes": _field_notes(row["field_notes"])} if "field_notes" in row else {}),
        **({"source_aliases": _source_aliases(row["source_aliases"])} if "source_aliases" in row else {}),
        "bindings": dict(bindings),
        "outcomes": dict(outcomes),
        "context": [dict(v) for v in context],
    }


def load_domain_settings(path=None):
    path = Path(path or SETTINGS_PATH)
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    if (
        not isinstance(stored, dict)
        or stored.get("version") != 1
        or not isinstance(stored.get("domains"), list)
    ):
        raise ValueError("Unsupported domain settings file")
    return [_setting(row) for row in stored["domains"]]


def save_domain_setting(row, profile, *, path=None):
    """Serialize concurrent changes and preserve unrelated domain settings."""
    before = {}
    validators = {"field_notes": _field_notes, "source_aliases": _source_aliases}
    if isinstance(row, dict):
        row = dict(row)
        for key, validate in validators.items():
            expected = "expected_" + key
            if expected in row:
                if key not in row:
                    raise ValueError("Send the edited value along with its previous value")
                before[key] = validate(row.pop(expected))
    row = _setting(row)
    pair = (row["index"], row["sourcetype"])
    if pair not in _pairs(profile):
        raise ValueError("Select a domain present in the current Data Domains profile")
    path = Path(path or SETTINGS_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        rows = {(r["index"], r["sourcetype"]): r for r in load_domain_settings(path)}
        previous = rows.get(pair, {})
        for key, prior in before.items():
            if previous.get(key, {} if key == "field_notes" else []) != prior:
                raise ValueError("This definition changed since you opened this source. Reload the mapping and review your edits.")
        for key in validators:
            if key not in row and key in previous:
                row[key] = previous[key]
        rows[pair] = row
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as tmp:
            json.dump({"version": 1, "domains": [rows[key] for key in sorted(rows)]}, tmp, indent=2)
            tmp.write("\n")
        try:
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    return row


def question_capability(question):
    text = question.casefold()
    for capability, vocabulary in (
        ("authentication", r"\b(?:sign[ -]?ins?|log[ -]?(?:ins?|ons?)|authenticat\w*)\b"),
        ("network", r"\b(?:network|connections?|destinations?|dns|firewall)\b"),
        ("process", r"\b(?:process(?:es)?|executables?|parent image)\b"),
        ("application", r"\b(?:application|http|web)\b"),
    ):
        if re.search(vocabulary, text):
            return capability
    return ""


def _binding_setting(row):
    # Source notes qualify lexical retrieval. Keep them outside existing verification
    # fingerprints, model packets and receipts for the independent mapping contract.
    return {k: v for k, v in row.items() if k not in {"field_notes", "source_aliases"}}


def visible_settings(question, inventory, settings=None):
    from question_intelligence import extract_explicit_dataset_locks
    from fnmatch import fnmatchcase

    capability = question_capability(question)
    visible = _pairs(inventory)
    if not capability or not visible:
        return []
    locks = extract_explicit_dataset_locks(question)
    return [
        _binding_setting(r)
        for r in (load_domain_settings() if settings is None else settings)
        if (r["index"], r["sourcetype"]) in visible
        and r["capability"] == capability
        and all(
            not locks[key] or any(fnmatchcase(r[field], pat) for pat in locks[key])
            for field, key in [("index", "indexes"), ("sourcetype", "sourcetypes")]
        )
    ]


def sequence_candidates(question, profile, inventory, *, settings=None):
    """Expose only MCP-visible pairs. Team mappings lead, profile semantics nominate gaps."""
    if question_capability(question) != "authentication":
        return []
    stored = profile if profile is not None else (_environment_profile_snapshot(PROFILE_PATH_DEFAULT) or {})
    semantics = stored.get("sourcetype_semantics", {})
    mapped = {(v["index"], v["sourcetype"]): v for v in visible_settings(question, inventory, settings)}
    candidates = []
    for idx, st in sorted(_pairs(inventory)):
        setup = mapped.get((idx, st))
        info = semantics.get(st) or (inventory.get("sourcetype_semantics") or {}).get(st, {})
        exact = (inventory.get("index_sourcetype_semantics") or {}).get(idx, {}).get(st, {})
        hints = " ".join(
            [st, *info.get("use_cases", []), *exact.get("use_cases", []), info.get("description", "")]
        ).casefold()
        if not setup and not re.search(r"auth|log[ -]?(?:in|on)|sign[ -]?in|sshd|security-auditing", hints):
            continue
        dataset = {"index": idx, "sourcetype": st}
        candidates.append(
            {
                "dataset": dataset,
                "mapping": setup or {},
                "provenance": "operator_domain_setting" if setup else "profile_candidate",
                "account_hints": (info.get("field_aliases") or {}).get("username", [])[:5],
                "persisted": settings is None and bool(setup),
                "discovery": "observed_in_request_inventory",
            }
        )
    return sorted(
        candidates,
        key=lambda r: (
            not bool(r["mapping"] and r["mapping"]["enabled"]),
            r["dataset"]["index"],
            r["dataset"]["sourcetype"],
        ),
    )


def _probe_args(selected, earliest, latest, context_earliest, *, group_role=None):
    """One exact-window native census; individual witnesses stay out of role prompts."""
    q = json.dumps
    pairs = []
    valid_groups = []
    role_expressions = {name: [] for name in ("account", "destination", "realm", "outcome", "kind")}
    programs = {}
    for item in selected:
        row = item["mapping"]
        dataset = f"(index={q(row['index'])} sourcetype={q(row['sourcetype'])})"
        pairs.append(dataset)
        # Equivalent mappings share one field projection. The base scan still
        # enumerates every authorized dataset and returns a witness per pair.
        key = digest([row["bindings"], row["context"], row["outcomes"]]) if group_role else dataset
        if key not in programs:
            programs[key] = row, []
        programs[key][1].append(f"index={q(row['index'])} AND sourcetype={q(row['sourcetype'])}")
    for row, selectors in programs.values():
        scope = [selectors[0]] if len(selectors) == 1 else []
        if len(selectors) > 1 and len(programs) > 1:
            scope = ["(" + " OR ".join("(" + term + ")" for term in selectors) + ")"]
        match = " AND ".join([*scope, *(f"'{term['field']}'={q(term['value'])}" for term in row["context"])]) or "1=1"
        refs = {role: f"'{field}'" for role, field in row["bindings"].items()}
        # No realm is required for a source-local identity scoped by its destination.
        refs["realm"] = refs.get("realm", '"__local_scope__"')
        for role in ("account", "destination", "realm", "outcome"):
            role_expressions[role].extend((match, refs.get(role, '""')))
        kind = "case(" + ",".join(
            f'{refs["outcome"]}={q(row["outcomes"][key])},{q(key)}'
            for key in ("failure", "success") if key in row["outcomes"]
        ) + ")"
        if group_role:
            required = [refs[group_role]]
            if group_role == "account":
                required.append(refs["realm"] if "realm" in row["bindings"] else refs["destination"])
            valid_groups.append("(" + " AND ".join([match, *(f'len(trim({f}))>0 AND trim({f})!="-"' for f in required)]) + ")")
        role_expressions["kind"].extend((match, kind))
    if group_role and len(selected) > 1:
        by_sourcetype = {}
        for item in selected:
            dataset = item["dataset"]
            by_sourcetype.setdefault(dataset["sourcetype"], []).append(dataset["index"])
        pairs = ["((" + " OR ".join("index=" + q(index) for index in indexes) + ") AND sourcetype=" + q(st) + ")"
                 for st, indexes in by_sourcetype.items()]
    query = "search (" + " OR ".join(pairs) + ")"
    query += f" | eval lg_answer=if(_time>={int(earliest)},1,0)"
    for role, terms in role_expressions.items():
        query += f" | eval lg_{role}=case({','.join(terms)})"
    if group_role:
        query += ' | eval lg_valid=if(isnotnull(lg_kind) AND (' + ' OR '.join(valid_groups) + '),1,0)'
    else:
        query += (' | eval lg_valid=if(isnotnull(lg_kind) AND len(trim(lg_account))>0 AND trim(lg_account)!="-"'
                  ' AND len(trim(lg_destination))>0 AND trim(lg_destination)!="-"'
                  ' AND len(trim(lg_realm))>0 AND trim(lg_realm)!="-",1,0)')
    query += (
        ' | eval lg_sample=if(lg_valid=1 AND lg_answer=1,json_object("account",lg_account,"destination",lg_destination,"realm",lg_realm,'
        '"outcome",lg_outcome,"source",source,"host",host,"raw",substr(_raw,1,16384)),null())'
        ' | stats count(eval(lg_answer=1)) as records count(eval(lg_answer=1 AND lg_kind="failure")) as failure_count'
        ' count(eval(lg_answer=1 AND lg_kind="success")) as success_count count(eval(lg_answer=1 AND lg_valid=1)) as bound_count'
        ' count(eval(lg_answer=0 AND lg_kind="failure")) as context_failures'
        ' count(eval(lg_answer=0 AND lg_valid=1 AND lg_kind="failure")) as context_bound_failures'
        " latest(lg_sample) as witness by index sourcetype"
    )
    return {
        "query": query,
        "earliest_time": str(context_earliest),
        "latest_time": str(latest),
        "row_limit": len(selected),
    }


def _witness(row, sample, group_role=None):
    """Cross-check known native log formats. Unrecognized formats retain admin provenance."""
    from native_authentication_evidence import native_fields, PROVIDER, NS
    import xml.etree.ElementTree as ET

    if not isinstance(sample, dict) or not isinstance(sample.get("raw"), str) or not sample["raw"]:
        return ""
    required = ("account", "destination", "realm")
    if group_role == "destination":
        required = ("destination",)
    elif group_role == "account":
        required = ("account", "realm" if "realm" in row["bindings"] else "destination")
    for role in required:
        if role in row["bindings"] and (
            not isinstance(sample.get(role), str) or sample[role].strip() in {"", "-"}
        ):
            return ""
    if str(sample.get("outcome")) not in row["outcomes"].values():
        return ""
    observed = native_fields(sample["raw"])
    if observed:
        if observed["provider"] != PROVIDER or observed["channel"] != "Security":
            return ""
        root = ET.fromstring(sample["raw"])
        data = {v.get("Name"): v.text for v in root.findall(NS + "EventData/" + NS + "Data")}
        if (
            row["bindings"]["account"] != "TargetUserName"
            or row["bindings"]["destination"] != "Computer"
            or row["bindings"]["outcome"] not in ("EventCode", "EventID")
            or row["bindings"].get("realm") != "TargetDomainName"
            or data.get("TargetUserName") != sample["account"]
            or root.findtext(NS + "System/" + NS + "Computer") != sample["destination"]
            or ("realm" in row["bindings"] and data.get("TargetDomainName") != sample["realm"])
            or observed["event_id"] != str(sample["outcome"])
            or row["outcomes"] != {"failure": "4625", "success": "4624"}
        ):
            return ""
        scope = {p["field"]: p["value"] for p in row["context"]}
        if not (
            any(scope.get(f) == "Security" for f in ("Channel", "LogName"))
            and any(
                scope.get(f, "").strip("'\"") == PROVIDER
                for f in ("Provider_Name", "ProviderName", "Provider", "Name")
            )
        ):
            return ""
        return "Windows Security Auditing native XML and saved domain mapping"
    raw = str(sample.get("raw") or "")
    if raw.lstrip().startswith(("<Event", "<?xml")):
        # Truncated or contradictory event XML cannot establish these field meanings.
        return ""
    if "type=USER_AUTH " in raw or "msg=audit(" in raw:
        pairs = dict(re.findall(r"""\b(type|exe|acct|terminal|op|res)=["']?([^\s"'\x00]+)""", raw))
        if (
            pairs.get("type") != "USER_AUTH"
            or pairs.get("op") != "PAM:authentication"
            or pairs.get("exe") != "/usr/sbin/sshd"
            or pairs.get("terminal") != "ssh"
            or row["bindings"]["destination"] != "host"
            or row["bindings"]["account"] != "acct"
            or row["bindings"]["outcome"] != "res"
            or sample.get("host") != sample["destination"]
            or pairs.get("acct") != sample["account"]
            or pairs.get("res") != sample["outcome"]
            or row["outcomes"] != {"failure": "failed", "success": "success"}
        ):
            return ""
        scopes = {(x["field"], x["value"]) for x in row["context"]}
        if not {("type", "USER_AUTH"), ("exe", "/usr/sbin/sshd"), ("terminal", "ssh")} <= scopes:
            return ""
        return "Native Linux Audit SSH/PAM record and configured emitting host"
    return "Operator-defined field roles and outcome meanings observed in native records"


def _bind(setting, result, earliest, latest, proof, context_earliest):
    if (
        (result["index"], result["sourcetype"]) != (setting["index"], setting["sourcetype"])
        or proof["answer_earliest"] != str(earliest)
        or proof["earliest"] != str(context_earliest)
        or proof["latest"] != str(latest)
        or digest(setting) not in proof["settings"]
        or digest(result) not in proof["rows"]
    ):
        raise ValueError("Domain probe identity, bounds or mapping changed")
    n_failure = int(result["failure_count"])
    n_success = int(result["success_count"])
    bound = int(result["bound_count"])
    if not 0 < bound <= n_failure + n_success <= int(result["records"]) or min(n_failure, n_success) < 0:
        raise ValueError("No mapped outcome with complete entity fields observed")
    before = int(result.get("context_failures", 0))
    before_bound = int(result.get("context_bound_failures", 0))
    if not 0 <= before_bound <= before:
        raise ValueError("Invalid lookback entity counts")
    sample = json.loads(result["witness"])
    meaning = _witness(setting, sample, proof.get("group_role"))
    if not meaning:
        raise ValueError("Native record contradicted configured field or context mapping")
    fields = setting["bindings"]
    evidence = {
        "basis": meaning,
        "dataset": {"index": setting["index"], "sourcetype": setting["sourcetype"]},
        "earliest": str(earliest),
        "latest": str(latest),
        "query_sha256": proof["query_sha256"],
        "response_sha256": digest(result),
        "operation_id": proof.get("operation_id"),
        "failure_records": n_failure,
        "success_records": n_success,
        "bound_records": bound,
        "context_earliest": str(context_earliest),
        "context_failure_records": before,
        "context_bound_failure_records": before_bound,
        "incomplete_entity_records": n_failure + n_success - bound + before - before_bound,
        "setting_sha256": digest(setting),
    }
    return {
        "dataset": evidence["dataset"],
        "account_field": fields.get("account", ""),
        "destination_field": fields.get("destination", ""),
        "realm_field": fields.get("realm", ""),
        "outcome_field": fields["outcome"],
        "failure_value": setting["outcomes"].get("failure", ""),
        "success_value": setting["outcomes"].get("success", ""),
        "context_predicates": [
            {"field": v["field"], "value": v["value"], "operator": "eq"} for v in setting["context"]
        ],
        "evidence": evidence,
        "verification": {"setting": setting, "result": result, "query_receipt": proof},
    }


def validate_sequence_source(source, earliest, latest, *, context_earliest=None, group_role=None):
    try:
        context_earliest = earliest if context_earliest is None else context_earliest
        verifier = source["verification"]
        from scripts.mcp_dispatch_ledger import dispatch_snapshot

        proof = verifier["query_receipt"]
        if proof.get("group_role") != group_role:
            return False
        setting_hash = digest(verifier["setting"])
        if setting_hash in proof.get("persisted", []) and not any(
            digest(_binding_setting(row)) == setting_hash for row in load_domain_settings()
        ):
            return False
        live = dispatch_snapshot()
        if live:

            def matches(call):
                return (
                    call.get("purpose") == "domain_mapping_verification"
                    and call.get("status") == "completed"
                    and call.get("response_received")
                    and call.get("query_sha256") == proof["query_sha256"]
                    and call.get("operation_id") == proof["operation_id"]
                    and call.get("earliest_time") == str(context_earliest)
                    and call.get("latest_time") == str(latest)
                )

            if not any(map(matches, live["calls"])):
                # A resumed graph can use its recorded probe without dispatching again.
                from investigation_checkpoint import current_run

                run = current_run()
                if run is None or not any(map(matches, run.receipts("mcp"))):
                    return False
        return (
            _bind(
                _setting(verifier["setting"]),
                verifier["result"],
                earliest,
                latest,
                verifier["query_receipt"],
                context_earliest,
            )
            == source
        )
    except (TypeError, ValueError, KeyError, IndexError):
        return False


def verify_sequence_sources(candidates, earliest, latest, runner, *, context_earliest=None, group_role=None, outcome=None):
    from mcp_result_status import mcp_backend_failure
    from scripts.mcp_dispatch_ledger import dispatch_snapshot
    from scripts.investigation_context import InvestigationCancelled
    from scripts.runtime_config import InvestigationTimeout

    context_earliest = earliest if context_earliest is None else context_earliest
    if not all(re.fullmatch(r"[0-9]{1,12}", str(t)) for t in (context_earliest, earliest, latest)) or not (
        int(context_earliest) <= int(earliest) < int(latest)
    ):
        raise ValueError("Verification requires exact ordered epoch bounds")
    if group_role is not None and (group_role not in {"account", "destination"} or outcome not in {"failure", "success"}):
        raise ValueError("Unsupported grouped observation")
    selected = []
    verified = []
    gaps = []
    for item in candidates:
        d = item["dataset"]
        setting = item["mapping"]
        reason = ""
        if not setting:
            reason = "Observed authentication candidate has no verified domain mapping"
        elif not setting["enabled"]:
            reason = "Domain mapping disabled"
        elif group_role and (not {group_role, "outcome"} <= setting["bindings"].keys() or outcome not in setting["outcomes"]
                             or (group_role == "account" and not {"realm", "destination"} & setting["bindings"].keys())):
            reason = "Domain mapping lacks the requested event class, grouping field or identity namespace"
        elif not group_role and (not {"account", "destination", "outcome"} <= set(setting["bindings"])
                                 or set(setting["outcomes"]) != {"success", "failure"}):
            reason = "Domain mapping lacks required role or outcome"
        elif len(selected) >= (MAX_GROUPED_PROBED if group_role else MAX_PROBED):
            reason = "Mapping verification source bound reached"
        if reason:
            gap = {"dataset": d, "reason": reason}
            if group_role and reason == "Mapping verification source bound reached":
                gap["deferred"] = True
            gaps.append(gap)
        else:
            selected.append(item)
    if selected:
        args = _probe_args(selected, earliest, latest, context_earliest, group_role=group_role)
        if group_role and len(args["query"]) > MCP_QUERY_CHARACTER_LIMIT:
            lo, hi = 0, len(selected)
            while hi - lo > 1:
                size = (hi + lo) // 2
                trial = _probe_args(selected[:size], earliest, latest, context_earliest, group_role=group_role)
                if len(trial["query"]) <= MCP_QUERY_CHARACTER_LIMIT:
                    lo, args = size, trial
                else:
                    hi = size
            for i, item in enumerate(selected[lo:]):
                gaps.append({"dataset": item["dataset"], "reason": "Source verification exceeded the native query size limit",
                             "deferred": bool(lo or i)})
            selected = selected[:lo]
            if not selected:
                return {"verified_sources": verified, "unverified_sources": gaps}
        try:
            allowed, why = validate_query_args(args)
            if not allowed:
                raise ValueError("Domain probe denied by query policy: " + why)
            reply = runner(args, intent="domain_mapping_verification", max_attempts=1)
            data = reply.get("structured") or {}
            if (
                mcp_backend_failure(reply)
                or not isinstance(data.get("results"), list)
                or data.get("truncated") is not False
            ):
                raise ValueError("Domain verification response was incomplete")
            by_pair = {(r["index"], r["sourcetype"]): r for r in data["results"]}
            sha = hashlib.sha256(args["query"].encode()).hexdigest()
            operation = next(
                (
                    c.get("operation_id")
                    for c in reversed(dispatch_snapshot().get("calls", []))
                    if c.get("purpose") == "domain_mapping_verification"
                    and c.get("query_sha256") == sha
                    and c.get("status") == "completed"
                ),
                None,
            )
            proof = {
                "query_sha256": sha,
                "operation_id": operation,
                "earliest": str(context_earliest),
                "answer_earliest": str(earliest),
                "latest": str(latest),
                "settings": [digest(item["mapping"]) for item in selected],
                "persisted": [digest(item["mapping"]) for item in selected if item.get("persisted")],
                "rows": [digest(row) for row in by_pair.values()],
            }
            if group_role:
                proof["group_role"] = group_role
            for item in selected:
                d = item["dataset"]
                result = by_pair.get((d["index"], d["sourcetype"]))
                if result is None or int(result.get("records", 0)) == 0:
                    gaps.append(
                        {"dataset": d, "reason": "No source records observed in the verification window"}
                    )
                    continue
                try:
                    source = _bind(item["mapping"], result, earliest, latest, proof, context_earliest)
                except (ValueError, TypeError, KeyError):
                    gaps.append(
                        {
                            "dataset": d,
                            "reason": "Native records did not verify the required field and outcome mapping",
                        }
                    )
                    continue
                verified.append(source)
                if source["evidence"]["incomplete_entity_records"]:
                    gaps.append(
                        {
                            "dataset": d,
                            "reason": ("Some mapped records lack the requested grouping identity" if group_role
                                       else "Some mapped records lack complete account or destination identity"),
                        }
                    )
        except (InvestigationCancelled, InvestigationTimeout):
            raise
        except Exception as exc:
            gaps.extend(
                {
                    "dataset": item["dataset"],
                    "reason": "Domain verification unavailable (" + type(exc).__name__ + ")",
                }
                for item in selected
            )
    return {"verified_sources": verified, "unverified_sources": gaps}
