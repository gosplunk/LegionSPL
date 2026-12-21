"""Native Synthetic Data administration backed by the preserved 2.2 factory."""
from __future__ import annotations

import json
import hashlib
import os
import re
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

SOURCE = Path(__file__).resolve().parent / "upstream"
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))
from legionlab.factory.engine import Definition, realize, VERSION
from legionlab.factory.service import Consumer
from legionlab.sources.registry import load as load_profiles
from legionlab.sources.factory import compile_profile
from legionlab.sources.renderers import RECIPES
from legionlab.fidelity.adapters import ADAPTERS
from legionlab.canonical import digest, write_json
from . import jobs
from .target import CredentialStore, TargetError, TargetPolicy, preflight

ROOT = Path(__file__).resolve().parents[2]
STATE = Path(os.environ.get("LEGION_SYNTHETIC_STATE", ROOT / "artifacts" / "synthetic_data"))
LOCK = threading.RLock()
ID = re.compile(r"factory2_[0-9a-f]{24}\Z")
PROFILE_ID = re.compile(r"profile1_[0-9a-f]{24}\Z")
SUPPORTED_REAL = {r.sourcetype for r in RECIPES} | {a.sourcetype for a in ADAPTERS}


class SyntheticRequestError(ValueError):
    pass


@contextmanager
def db(state=None):
    root = Path(state) if state is not None else STATE
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn = sqlite3.connect(root / "admin.sqlite3", timeout=5)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE IF NOT EXISTS actions (id INTEGER PRIMARY KEY, at REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS destinations (id TEXT PRIMARY KEY, connection_url TEXT NOT NULL, classification TEXT NOT NULL, approved_indexes TEXT NOT NULL, approved_by TEXT NOT NULL, approved_at REAL NOT NULL, enabled INTEGER NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS destination_policies (connection_id TEXT PRIMARY KEY, policy_json TEXT NOT NULL, updated_at REAL NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS capability_receipts (connection_id TEXT PRIMARY KEY, environment_id TEXT NOT NULL, policy_approved_at REAL NOT NULL, observed_at REAL NOT NULL, result_json TEXT NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS hec_scope_receipts (connection_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, endpoint TEXT NOT NULL, index_name TEXT NOT NULL, observed_at REAL NOT NULL, verdict TEXT NOT NULL)")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def audit(actor, action, detail):
    with LOCK, db() as conn:
        conn.execute("INSERT INTO actions(at,actor,action,detail) VALUES(?,?,?,?)", (time.time(), actor, action, json.dumps(detail, sort_keys=True)))


def consumer():
    return Consumer(STATE, {"retention": {"seconds": 172800, "run_ttl_seconds": 7200}})


def connection():
    from scripts.runtime_config import get_splunk_base_url
    return {"id": "primary", "name": "Configured Splunk connection", "url": get_splunk_base_url(), "classification": "unknown", "connection_status": "unverified", "ingestion_authorized": False}


def destinations():
    with LOCK, db() as conn:
        rows = conn.execute("SELECT policy_json FROM destination_policies").fetchall()
    return [{"id": p["connection_id"], "connection_url": p["search_url"], "classification": p["classification"], "approved_indexes": p["approved_indexes"], "approved_by": p["approved_by"], "approved_at": p["approved_at"], "enabled": True, "ingestion_ready": False, "risk_reviewed_by": p.get("risk_reviewed_by", "")} for (raw,) in rows for p in [json.loads(raw)]]


def credential_store():
    key = Path(os.environ.get("LEGION_SYNTHETIC_KEY_FILE", "/app/config/synthetic_data/fernet.key"))
    return CredentialStore(key, STATE / "credential.enc")


def hec_store():
    from .hec_settings import HecSettingsStore
    key = Path(os.environ.get("LEGION_SYNTHETIC_KEY_FILE", "/app/config/synthetic_data/fernet.key"))
    return HecSettingsStore(key, STATE)


def hec_settings(connection_id="primary"):
    selected = connection()
    if connection_id != selected["id"]:
        raise SyntheticRequestError("Unknown connected Splunk environment")
    try:
        policy = load_policy(STATE, connection_id)
        indexes = policy.approved_indexes
    except (SyntheticRequestError, TargetError):
        indexes = ()
    return {"connections": [selected], "selected": hec_store().summary(connection_id, selected["url"], indexes)}


def _hec_policy(connection_id):
    selected = connection()
    if connection_id != selected["id"]:
        raise SyntheticRequestError("Unknown connected Splunk environment")
    try:
        return selected, load_policy(STATE, connection_id)
    except (SyntheticRequestError, TargetError):
        return selected, None


def save_hec(payload, actor):
    if not isinstance(payload, dict) or set(payload) - {"connection_id", "endpoint", "index", "token", "ca_pem"} or not {"connection_id", "endpoint", "index"} <= set(payload):
        raise SyntheticRequestError("Exact HEC settings required")
    selected, policy = _hec_policy(payload["connection_id"])
    approved_url = policy.hec_url if policy else ""
    result = hec_store().save(payload["connection_id"], selected["url"], payload["endpoint"], payload["index"],
                              payload.get("token"), approved_url=approved_url, ca_pem=payload.get("ca_pem"))
    with LOCK, db() as conn:
        conn.execute("DELETE FROM capability_receipts WHERE connection_id=?", (payload["connection_id"],))
        conn.execute("DELETE FROM hec_scope_receipts WHERE connection_id=?", (payload["connection_id"],))
    audit(actor, "hec_settings_saved", {"connection_id": payload["connection_id"], "index": payload["index"],
                                       "token_replaced": payload.get("token") is not None})
    result["approved_destination"] = bool(policy and result["endpoint"] == policy.hec_url and result["index"] in policy.approved_indexes)
    return result


def remove_hec(payload, actor):
    if not isinstance(payload, dict) or set(payload) != {"connection_id"}:
        raise SyntheticRequestError("Exact connection ID required")
    selected, _ = _hec_policy(payload["connection_id"])
    result = hec_store().remove(payload["connection_id"], selected["url"])
    with LOCK, db() as conn:
        conn.execute("DELETE FROM capability_receipts WHERE connection_id=?", (payload["connection_id"],))
        conn.execute("DELETE FROM hec_scope_receipts WHERE connection_id=?", (payload["connection_id"],))
    audit(actor, "hec_token_removed", {"connection_id": payload["connection_id"]})
    return result


def test_hec(payload, actor):
    from .hec_settings import _hec_endpoint, test_connection
    if not isinstance(payload, dict) or set(payload) - {"connection_id", "endpoint", "index", "token", "ca_pem"} or "connection_id" not in payload:
        raise SyntheticRequestError("Exact HEC test request required")
    selected, policy = _hec_policy(payload["connection_id"])
    if "token" in payload:
        from .hec_settings import TOKEN
        token = payload["token"]
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise SyntheticRequestError("HEC token format invalid")
        record = {"endpoint": _hec_endpoint(payload.get("endpoint", ""), selected["url"], policy.hec_url if policy else ""),
                  "index": payload.get("index", ""), "token": token, "ca_pem": payload.get("ca_pem", "")}
        if not record["ca_pem"]:
            try: record["ca_pem"] = hec_store().load(payload["connection_id"], selected["url"]).get("ca_pem", "")
            except TargetError: pass
        if record["ca_pem"]:
            import ssl
            if not isinstance(record["ca_pem"], str) or len(record["ca_pem"]) > 32768:
                raise SyntheticRequestError("Trusted CA certificate invalid")
            try: ssl.create_default_context(cadata=record["ca_pem"])
            except (ssl.SSLError, ValueError): raise SyntheticRequestError("Trusted CA certificate invalid") from None
    else:
        record = hec_store().load(payload["connection_id"], selected["url"])
    result = test_connection(record)
    result["destination_approved"] = bool(policy and record["endpoint"] == policy.hec_url and record["index"] in policy.approved_indexes)
    result["selected_index"] = record["index"]
    result["token_scope"] = "UNVERIFIED"
    if policy and result["destination_approved"]:
        try:
            import urllib.parse
            from .target import NativeSplunk, _entry_named
            inspector = NativeSplunk(policy, credential_store().load(), configured_connection_url=selected["url"])
            path = "/servicesNS/nobody/splunk_httpinput/data/inputs/http/" + urllib.parse.quote(policy.hec_input_name, safe="")
            metadata = _entry_named(inspector.rest(path), policy.hec_input_name)
            indexes = metadata.get("indexes", [])
            if isinstance(indexes, str): indexes = [name.strip() for name in indexes.split(",") if name.strip()]
            observed_token = metadata.get("token")
            if isinstance(observed_token, str) and len(observed_token) >= 20 and "*" not in observed_token:
                exclusive = (isinstance(indexes, list) and indexes == [record["index"]]
                             and metadata.get("index") == record["index"]
                             and observed_token == record["token"]
                             and str(metadata.get("useACK", "0")).lower() in {"1", "true"}
                             and str(metadata.get("disabled", "1")).lower() in {"0", "false"})
                result["token_scope"] = "VERIFIED_EXCLUSIVE" if exclusive else "SCOPE_MISMATCH"
        except (TargetError, KeyError, TypeError, ValueError):
            pass
    with LOCK, db() as conn:
        conn.execute("INSERT OR REPLACE INTO hec_scope_receipts(connection_id,token_hash,endpoint,index_name,observed_at,verdict) VALUES(?,?,?,?,?,?)",
                     (payload["connection_id"], hashlib.sha256(record["token"].encode()).hexdigest(),
                      record["endpoint"], record["index"], time.time(), result["token_scope"]))
    audit(actor, "hec_connection_tested", {"connection_id": payload["connection_id"], "status": result["status"]})
    return result


def send_hec_test(payload, actor):
    from .hec_settings import send_test_event
    if not isinstance(payload, dict) or set(payload) != {"connection_id", "confirmation"} or payload["confirmation"] != "SEND ONE SYNTHETIC TEST EVENT":
        raise SyntheticRequestError("Explicit one-event confirmation required")
    selected, policy = _hec_policy(payload["connection_id"])
    if policy is None:
        raise SyntheticRequestError("A separately approved lab destination is required")
    record = hec_store().load(payload["connection_id"], selected["url"])
    if record["endpoint"] != policy.hec_url or record["index"] not in policy.approved_indexes:
        raise SyntheticRequestError("HEC settings differ from approved lab destination")
    if state_size() > 512 * 1024 * 1024:
        raise SyntheticRequestError("Synthetic Data state quota exceeded")
    from . import jobs
    jobs.resource_gate(STATE)
    result = send_test_event(record)
    audit(actor, "hec_test_event_attempted", {"connection_id": payload["connection_id"], "index": record["index"],
                                             "status": result["status"], "marker": result.get("event_marker", "")})
    return result


def load_policy(state, connection_id):
    if connection_id != "primary":
        raise SyntheticRequestError("Unknown Splunk connection")
    with LOCK, db(state) as conn:
        row = conn.execute("SELECT policy_json FROM destination_policies WHERE connection_id=?", (connection_id,)).fetchone()
    if row is None:
        raise SyntheticRequestError("No separately approved synthetic destination")
    data = json.loads(row[0])
    data["approved_indexes"] = tuple(data["approved_indexes"])
    data["indexer_urls"] = tuple(data.get("indexer_urls", ()))
    policy = TargetPolicy(**data)
    policy.validate(connection()["url"])
    return policy


def source_plan(environment_id):
    if PROFILE_ID.fullmatch(environment_id):
        doc = detail(environment_id)["metadata"]
        catalog = {p["profile_id"]: p for p in all_profiles()}
        selected = [catalog[i] for i in doc["profile_ids"]]
        apps = tuple(sorted({p["provider"]["app_id"] for p in selected if p.get("provider", {}).get("app_id") not in (None, "SPLUNK_BUILTIN")}))
        return tuple(doc["sourcetypes"]), apps
    if ID.fullmatch(environment_id):
        doc = detail(environment_id)["metadata"]
        return tuple(s["sourcetype"] for s in doc["sources"]), tuple(sorted({s["provider"] for s in doc["sources"] if s.get("provider")}))
    raise SyntheticRequestError("Invalid environment ID")


def state_size():
    return sum(p.stat().st_size for p in STATE.rglob("*") if p.is_file()) if STATE.exists() else 0


def status():
    with LOCK, db() as conn:
        recent = conn.execute("SELECT at,actor,action,detail FROM actions ORDER BY id DESC LIMIT 12").fetchall()
    definitions = len(list((STATE / "factory" / "definitions").glob("*.json"))) + len(list((STATE / "profile-definitions").glob("*.json")))
    worker = jobs.worker_status(STATE)
    aggregate = jobs.aggregate(STATE)
    with LOCK, db() as conn:
        cached = conn.execute("SELECT result_json,observed_at FROM capability_receipts WHERE connection_id='primary'").fetchone()
    capability = json.loads(cached[0]) if cached and time.time() - cached[1] < 120 else None
    return {"api_version": "legionspl.synthetic-admin/1", "generator_version": VERSION,
            "health": ("WORKER_BLOCKED" if worker["state"].startswith("BLOCKED") else "WORKER_ONLINE") if worker["alive"] else "WORKER_OFFLINE",
            "connections": [connection()], "destinations": destinations(),
            "environment_definitions": definitions, "cataloged_profiles": len(all_profiles()),
            "native_qualified_on_this_host": aggregate["qualified_runs"],
            "indexed_events_on_this_host": aggregate["events_validated"],
            "hec_acknowledged_events_on_this_host": aggregate["events_acknowledged"],
            "active_runs": worker["active_runs"], "worker": worker,
            "can_start_live": bool(worker["alive"] and capability and (capability.get("ready") or capability.get("ingestion_ready"))),
            "retention_target_seconds": 172800,
            "retention_physical_verification": "NOT_OBSERVED",
            "effective_retention_seconds": min((v["retention_seconds"] for rows in capability.get("indexes", {}).values() for v in rows.values()), default=None) if capability else None,
            "storage_bytes": state_size(), "storage_limit_bytes": jobs.STATE_LIMIT_BYTES,
            "recent_actions": [{"at": r[0], "actor": r[1], "action": r[2], "detail": json.loads(r[3])} for r in recent]}


def all_profiles():
    return load_profiles(SOURCE / "registry" / "real.v1.json") + load_profiles(SOURCE / "registry" / "fictional.v1.json")


def profiles(query="", limit=40, offset=0, kind=""):
    if len(query) > 120 or not 1 <= limit <= 100 or offset < 0 or kind not in {"", "REAL", "FICTIONAL"}:
        raise SyntheticRequestError("Invalid source search")
    rows = [p for p in all_profiles() if (not kind or (p["kind"] == "REAL" if kind == "REAL" else p["kind"] != "REAL")) and query.lower() in " ".join(str(p.get(k, "")) for k in ("vendor", "product", "family", "canonical_sourcetype")).lower()]
    return {"total": len(rows), "profiles": [{"profile_id": p["profile_id"], "kind": p["kind"], "vendor": p["vendor"], "product": p["product"], "family": p["family"], "sourcetype": p["canonical_sourcetype"], "raw_format": p["raw_format"], "native_status": p["statuses"].get("native", "UNVERIFIED"), "ta_status": p["statuses"].get("ta", "UNKNOWN"), "available": p["kind"] != "REAL" or p["canonical_sourcetype"] in SUPPORTED_REAL} for p in rows[offset:offset + limit]]}


def profile_plan(payload):
    if not isinstance(payload, dict) or set(payload) - {"seed", "mode", "profile_ids", "connection_id"}:
        raise SyntheticRequestError("Unknown profile generation fields")
    mode = payload.get("mode")
    if mode not in {"REAL", "FICTIONAL"} or payload.get("connection_id", "primary") != "primary":
        raise SyntheticRequestError("Invalid profile mode or connection")
    seed = payload.get("seed", 810000)
    if type(seed) is not int or not 0 <= seed < 2**63:
        raise SyntheticRequestError("Invalid deterministic seed")
    ids = payload.get("profile_ids")
    if not isinstance(ids, list) or not 1 <= len(ids) <= 10 or len(set(ids)) != len(ids) or any(not isinstance(i, str) or not re.fullmatch(r"sp1_[0-9a-f]{24}", i) for i in ids):
        raise SyntheticRequestError("Choose one to ten distinct source profiles")
    catalog = {p["profile_id"]: p for p in all_profiles()}
    if any(i not in catalog for i in ids):
        raise SyntheticRequestError("Unknown source profile")
    selected = [catalog[i] for i in ids]
    if mode == "REAL" and any(p["kind"] != "REAL" for p in selected):
        raise SyntheticRequestError("Real Vendor Data requires real profiles")
    if mode == "FICTIONAL" and any(p["kind"] == "REAL" for p in selected):
        raise SyntheticRequestError("Fictional Data requires fictional or custom profiles")
    if any(p["kind"] == "REAL" and p["canonical_sourcetype"] not in SUPPORTED_REAL for p in selected):
        raise SyntheticRequestError("A selected real profile is cataloged but has no renderer")
    if len({p["canonical_sourcetype"] for p in selected}) != len(selected):
        raise SyntheticRequestError("Selected sourcetypes must be distinct")
    return {"schema_version": "legionspl.synthetic-profile-definition/1", "generator_version": VERSION, "mode": mode, "seed": seed, "profile_ids": ids, "sourcetypes": [p["canonical_sourcetype"] for p in selected]}, selected


def profile_preview(payload):
    plan, selected = profile_plan(payload)
    anchor = int(time.time()) - 120
    fixtures = [compile_profile(p, plan["seed"] + n, anchor) for n, p in enumerate(selected)]
    raw_bytes = sum(len(e["raw"].encode()) for f in fixtures for e in f["events"])
    return {"status": "PREVIEW_ONLY", "indexed": False, "environment_id": "profile1_" + digest(plan)[:24], "definition_hash": digest(plan), "generator_version": VERSION,
            "connection": connection(), "planned_indexes": [], "requested_mode": plan["mode"], "realization_anchor": anchor,
            "sources": [{"profile_id": p["profile_id"], "role": p["family"], "sourcetype": f["sourcetype"], "format": f["raw_format"], "raw": f["events"][0]["raw"][:1000], "expected_fields": f["fields"], "event_count": len(f["events"]), "fixture_hash": f["fixture_hash"], "ta_status": "UNVERIFIED_ON_DESTINATION"} for p, f in zip(selected, fixtures)],
            "entity_graph": None, "scenario_count": 0, "event_count": sum(len(f["events"]) for f in fixtures), "raw_bytes": raw_bytes,
            "estimated_license_bytes": raw_bytes, "storage_estimate_bytes": None, "retention_target_seconds": 172800,
            "warnings": ["No destination has been qualified for this plan", "Native TA extraction is unverified on the selected connection", "Profile fixtures are not coherent cross-source scenarios"], "native_qualification": "NOT_RUN"}


def definitions(limit=25, offset=0, query=""):
    if not 1 <= limit <= 100 or offset < 0 or len(query) > 120:
        raise SyntheticRequestError("Invalid library filter")
    data = consumer().list(limit=500, offset=0)
    rows = data["environments"]
    for path in sorted((STATE / "profile-definitions").glob("*.json")):
        doc = json.loads(path.read_text())
        rows.append({"environment_id": path.stem, "complexity": "SOURCE_PROFILES", "sources": [{"sourcetype": s} for s in doc["sourcetypes"]], "generation_parameters": {"mode": doc["mode"], "seed": doc["seed"], "profile_ids": doc["profile_ids"]}, "qualification_status": "NOT_RUN"})
    rows = [e for e in rows if query.lower() in (e["environment_id"] + " " + " ".join(s["sourcetype"] for s in e["sources"])).lower()]
    return {"total": len(rows), "environments": rows[offset:offset + limit]}


def definition(payload):
    if not isinstance(payload, dict) or set(payload) - {"seed", "complexity", "source_count", "variant", "task_limit", "mode", "connection_id"}:
        raise SyntheticRequestError("Unknown generation fields")
    if payload.get("connection_id", "primary") != "primary" or payload.get("mode", "MIXED") not in {"MIXED", "ADVERSARIAL"}:
        raise SyntheticRequestError("Invalid generation mode or connection")
    complexity = payload.get("complexity", "MODERATE")
    if payload.get("mode") == "ADVERSARIAL" and complexity != "ADVERSARIAL":
        raise SyntheticRequestError("Adversarial mode requires adversarial complexity")
    if complexity not in {"SIMPLE", "MODERATE", "COMPLEX", "ADVERSARIAL"}:
        raise SyntheticRequestError("Invalid complexity")
    for key in ("seed", "source_count", "variant", "task_limit"):
        if key in payload and type(payload[key]) is not int:
            raise SyntheticRequestError("Integer required: " + key)
    d = Definition(seed=payload.get("seed", 810000), complexity=complexity, source_count=payload.get("source_count", 6), variant=payload.get("variant", 0), task_limit=payload.get("task_limit", 0))
    d.validate()
    return d


def preview(payload):
    if isinstance(payload, dict) and payload.get("mode") in {"REAL", "FICTIONAL"}:
        return profile_preview(payload)
    d = definition(payload)
    doc = d.document(VERSION)
    env = realize(d, int(time.time()) - 120, version=VERSION)
    samples = [{"role": s["role"], "sourcetype": s["sourcetype"], "format": s["format"], "raw": s["fixture"]["events"][0]["raw"][:1000], "expected_fields": s["fixture"]["fields"], "event_count": len(s["fixture"]["events"]), "ta_status": "UNVERIFIED_ON_DESTINATION"} for s in env["sources"]]
    raw_bytes = sum(len(e["raw"].encode()) for s in env["sources"] for e in s["fixture"]["events"])
    return {"status": "PREVIEW_ONLY", "indexed": False, "environment_id": doc["environment_id"], "definition_hash": doc["definition_hash"], "generator_version": VERSION, "connection": connection(), "planned_indexes": [], "requested_mode": payload.get("mode", "MIXED"), "sources": samples, "entity_graph": {"hosts": len(env["entities"].get("hosts", [])), "network_segments": len(env["entities"].get("networks", [])), "cloud_accounts": len(env["entities"].get("cloud_accounts", []))}, "scenario_count": len(env["tasks"]), "event_count": sum(s["event_count"] for s in samples), "raw_bytes": raw_bytes, "estimated_license_bytes": raw_bytes, "storage_estimate_bytes": None, "retention_target_seconds": 172800, "warnings": ["No destination has been qualified for this plan", "Native TA extraction is unverified on the selected connection"], "native_qualification": "NOT_RUN"}


def create(payload, actor):
    if isinstance(payload, dict) and payload.get("mode") in {"REAL", "FICTIONAL"}:
        plan, _ = profile_plan(payload)
        if state_size() > 512 * 1024 * 1024:
            raise SyntheticRequestError("Synthetic Data state quota exceeded")
        environment_id = "profile1_" + digest(plan)[:24]
        saved = dict(plan, environment_id=environment_id, definition_hash=digest(plan))
        with LOCK:
            path = STATE / "profile-definitions" / (environment_id + ".json")
            if path.exists() and json.loads(path.read_text()) != saved:
                raise SyntheticRequestError("Immutable profile definition conflict")
            write_json(path, saved)
        audit(actor, "profile_definition_created", {"environment_id": environment_id, "definition_hash": saved["definition_hash"]})
        return saved
    d = definition(payload)
    if state_size() > 512 * 1024 * 1024:
        raise SyntheticRequestError("Synthetic Data state quota exceeded")
    result = consumer().register(d, version=VERSION)
    audit(actor, "definition_created", {"environment_id": result["environment_id"], "definition_hash": result["definition_hash"]})
    return result


def detail(environment_id):
    if PROFILE_ID.fullmatch(environment_id):
        path = STATE / "profile-definitions" / (environment_id + ".json")
        if not path.exists():
            raise SyntheticRequestError("Unknown profile definition")
        doc = json.loads(path.read_text())
        plan = {k: doc[k] for k in ("schema_version", "generator_version", "mode", "seed", "profile_ids", "sourcetypes")}
        if doc["definition_hash"] != digest(plan) or environment_id != "profile1_" + digest(plan)[:24]:
            raise SyntheticRequestError("Profile definition integrity failed")
        return {"metadata": doc, "schemas": [], "qualification": {"status": "NOT_RUN", "scenarios": []}}
    if not ID.fullmatch(environment_id):
        raise SyntheticRequestError("Invalid environment ID")
    c = consumer()
    return {"metadata": c.metadata(environment_id), "schemas": c.schemas(environment_id), "qualification": c.qualified(environment_id)}


def authorize_destination(payload, actor):
    fields = {"connection_id", "classification", "approved_indexes", "hec_url", "hec_input_name", "confirmation", "retention_ceiling_seconds", "indexer_urls", "manager_url", "tls_server_names", "tls_leaf_pins", "max_events_per_second", "max_search_seconds"}
    if not isinstance(payload, dict) or set(payload) - fields or not {"connection_id", "classification", "approved_indexes", "hec_url", "hec_input_name", "confirmation"} <= set(payload):
        raise SyntheticRequestError("Exact destination policy and administrator confirmation required")
    if payload["connection_id"] != "primary" or payload["classification"] != "dedicated_lab":
        raise SyntheticRequestError("A production or unknown connection needs a separately approved dedicated lab destination")
    if payload["confirmation"] != "APPROVE LAB INGESTION":
        raise SyntheticRequestError("Destination approval confirmation required")
    indexes = payload["approved_indexes"]
    if not isinstance(indexes, list) or not indexes or len(indexes) > 4 or any(not isinstance(i, str) or not re.fullmatch(r"legionbench_[a-z][a-z0-9_]{0,47}", i) for i in indexes) or len(set(indexes)) != len(indexes):
        raise SyntheticRequestError("Only explicit dedicated legionbench indexes can be approved")
    if not isinstance(payload.get("indexer_urls", []), list):
        raise SyntheticRequestError("Indexer endpoint list required")
    policy = TargetPolicy(connection_id="primary", search_url=connection()["url"], hec_url=payload["hec_url"], classification="dedicated_lab", approved_indexes=tuple(indexes), approved_by=actor, approved_at=time.time(), hec_input_name=payload["hec_input_name"], retention_ceiling_seconds=payload.get("retention_ceiling_seconds", 172800), indexer_urls=tuple(payload.get("indexer_urls", [])), manager_url=payload.get("manager_url", ""), tls_server_names=payload.get("tls_server_names", {}), tls_leaf_pins=payload.get("tls_leaf_pins", {}), max_events_per_second=payload.get("max_events_per_second", 100), max_search_seconds=payload.get("max_search_seconds", 30))
    policy.validate(connection()["url"])
    with LOCK, db() as conn:
        conn.execute("INSERT OR REPLACE INTO destination_policies(connection_id,policy_json,updated_at) VALUES(?,?,?)", ("primary", json.dumps(asdict(policy), sort_keys=True), time.time()))
        conn.execute("DELETE FROM capability_receipts WHERE connection_id='primary'")
    audit(actor, "destination_designated", {"connection_id": "primary", "approved_indexes": indexes, "hec_url": policy.hec_url, "retention_ceiling_seconds": policy.retention_ceiling_seconds})
    return {"status": "DESIGNATED_NOT_INGESTION_READY", "destinations": destinations()}


def capabilities(environment_id=""):
    if not environment_id:
        return {"ready": False, "blockers": ["SAVE_AND_SELECT_DEFINITION_FIRST"], "observed_at": time.time()}
    sourcetypes, apps = source_plan(environment_id)
    try:
        policy = load_policy(STATE, "primary")
    except (SyntheticRequestError, TargetError) as exc:
        return {"ready": False, "ingestion_ready": False, "blockers": [str(exc)], "observed_at": time.time()}
    try:
        bundle = credential_store().load()
        result = preflight(policy, bundle, connection()["url"], required_sourcetypes=sourcetypes, required_apps=apps)
    except TargetError:
        with LOCK, db() as conn:
            previous = conn.execute("SELECT policy_approved_at,observed_at,result_json FROM capability_receipts WHERE connection_id='primary'").fetchone()
        if previous and previous[0] == policy.approved_at and time.time() - previous[1] <= 600:
            result = json.loads(previous[2])
            result["ready"] = False
            result["blockers"] = list(dict.fromkeys([*result.get("blockers", []), "SEPARATE_DISCOVERY_CREDENTIAL_UNAVAILABLE"]))
        else:
            result = {"ready": False, "blockers": ["SEPARATE_DISCOVERY_CREDENTIAL_UNAVAILABLE"], "observed_at": time.time()}
    result["environment_id"] = environment_id
    with LOCK, db() as conn:
        conn.execute("INSERT OR REPLACE INTO capability_receipts(connection_id,environment_id,policy_approved_at,observed_at,result_json) VALUES(?,?,?,?,?)", ("primary", environment_id, policy.approved_at, result["observed_at"], json.dumps(result, sort_keys=True)))
    try:
        from .worker import HecOnlyBackend
        record = hec_store().load("primary", connection()["url"])
        ingestion = HecOnlyBackend(policy, record, connection()["url"], STATE).preflight(
            {"connection_id": "primary", "index_name": record["index"], "environment_id": environment_id}, {})
        result["ingestion_ready"] = ingestion["ready"]
        result["ingestion_blockers"] = ingestion["blockers"]
    except (TargetError, KeyError, ValueError):
        result["ingestion_ready"] = False
        result["ingestion_blockers"] = ["HEC_SETTINGS_UNAVAILABLE"]
    with LOCK, db() as conn:
        conn.execute("UPDATE capability_receipts SET result_json=? WHERE connection_id='primary'", (json.dumps(result, sort_keys=True),))
    return result


def review_destination_risks(payload, actor):
    if not isinstance(payload, dict) or set(payload) != {"connection_id", "confirmation"} or payload["connection_id"] != "primary" or payload["confirmation"] != "REVIEWED SCHEDULED SEARCH AND CIM RISKS":
        raise SyntheticRequestError("Explicit risk review confirmation required")
    policy = load_policy(STATE, "primary")
    with LOCK, db() as conn:
        row = conn.execute("SELECT result_json,observed_at,policy_approved_at FROM capability_receipts WHERE connection_id='primary'").fetchone()
        if not row or time.time() - row[1] > 600 or row[2] != policy.approved_at:
            raise SyntheticRequestError("Inspect current destination capabilities before reviewing risks")
        observed = json.loads(row[0])
        if not observed.get("scheduled_search_risk") or not observed.get("cim_acceleration_risk") or not re.fullmatch(r"[0-9a-f]{64}", observed.get("risk_inventory_hash", "")):
            raise SyntheticRequestError("Scheduled search and CIM inventory unavailable")
        update = asdict(policy)
        update["risk_reviewed_by"], update["risk_reviewed_at"] = actor, time.time()
        update["risk_inventory_hash"] = observed["risk_inventory_hash"]
        conn.execute("UPDATE destination_policies SET policy_json=?,updated_at=? WHERE connection_id='primary'", (json.dumps(update, sort_keys=True), time.time()))
        conn.execute("DELETE FROM capability_receipts WHERE connection_id='primary'")
    audit(actor, "destination_risk_reviewed", {"connection_id": "primary", "scheduled_searches": observed["scheduled_search_risk"].get("active_count"), "accelerated_models": observed["cim_acceleration_risk"].get("active_count")})
    return {"status": "RISK_REVIEW_RECORDED_RECHECK_REQUIRED"}


def start_run(payload, actor):
    if not isinstance(payload, dict) or set(payload) != {"environment_id", "connection_id", "index_name"}:
        raise SyntheticRequestError("Exact run request required")
    environment_id, connection_id, index_name = payload["environment_id"], payload["connection_id"], payload["index_name"]
    source_plan(environment_id)
    policy = load_policy(STATE, connection_id)
    if index_name not in policy.approved_indexes:
        raise SyntheticRequestError("Index outside approved synthetic destination")
    with LOCK, db() as conn:
        row = conn.execute("SELECT environment_id,policy_approved_at,observed_at,result_json FROM capability_receipts WHERE connection_id=?", (connection_id,)).fetchone()
    if not row or row[0] != environment_id or row[1] != policy.approved_at or time.time() - row[2] > 120 or not (json.loads(row[3]).get("ready") or json.loads(row[3]).get("ingestion_ready")):
        audit(actor, "live_attempt_rejected", {"environment_id": environment_id, "reason": "current destination preflight required"})
        return {"status": "BLOCKED", "reason": "Current destination preflight is required before a live run", "indexed_events": 0}
    if not jobs.worker_status(STATE)["alive"]:
        return {"status": "BLOCKED", "reason": "Synthetic worker is offline", "indexed_events": 0}
    job = jobs.enqueue(STATE, environment_id, actor, connection_id, index_name)
    audit(actor, "run_queued", {"job_id": job["id"], "environment_id": environment_id, "connection_id": connection_id, "index_name": index_name})
    return job


def runs(limit=25):
    return jobs.list_jobs(STATE, limit=limit)


def run_detail(job_id):
    return jobs.job_detail(STATE, job_id)


def control_run(job_id, action, actor):
    result = jobs.control(STATE, job_id, action.upper(), actor)
    audit(actor, "run_" + action.lower(), {"job_id": job_id, "result_id": result["id"]})
    return result
