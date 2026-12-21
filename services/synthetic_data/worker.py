"""Single bounded Synthetic Data worker, separate from the web request path.

Transport is deliberately injected. A process without a verified target
backend stays idle; it cannot turn an ordinary LegionSPL connection into
synthetic ingestion authority.
"""
from __future__ import annotations

import json
import hashlib
import os
import resource
import re
import signal
import sqlite3
import threading
import time
import uuid
from collections import Counter
from decimal import Decimal
from pathlib import Path

from . import admin, jobs
from .upstream.legionlab.canonical import digest, write_json

MAX_EVENTS = 1000
MAX_RAW_BYTES = 2 * 1024 * 1024
MAX_WIRE_BYTES = 4 * 1024 * 1024
BATCH_EVENTS = 50
BATCH_BYTES = 128 * 1024
MAX_RUN_SECONDS = 600


class Cancelled(Exception):
    pass


class Stopping(Exception):
    pass


def _safe_error_code(exc: BaseException) -> str:
    if isinstance(exc, jobs.JobError):
        code = str(exc).split(":", 1)[0]
        return code if re.fullmatch(r"[A-Z][A-Z0-9_]{2,80}", code) else "JOB_CONTRACT_FAILED"
    return "TARGET_OR_WORKER_FAILURE"


def _checked_definition(state: Path, environment_id: str) -> tuple[str, dict]:
    if admin.ID.fullmatch(environment_id):
        path = state / "factory" / "definitions" / (environment_id + ".json")
        if not path.exists():
            raise jobs.JobError("Unknown factory definition")
        doc = json.loads(path.read_text())
        definition = admin.Definition(**doc["parameters"])
        if doc != definition.document(doc["generator_version"]):
            raise jobs.JobError("Factory definition integrity failed")
        if doc["use_class"] != "DEVELOPMENT" or doc["generator_version"] != admin.VERSION:
            raise jobs.JobError("Only current development definitions may be run")
        return "FACTORY", doc
    if admin.PROFILE_ID.fullmatch(environment_id):
        path = state / "profile-definitions" / (environment_id + ".json")
        if not path.exists():
            raise jobs.JobError("Unknown profile definition")
        doc = json.loads(path.read_text())
        base = {k: doc[k] for k in ("schema_version", "generator_version", "mode",
                                    "seed", "profile_ids", "sourcetypes")}
        if doc.get("definition_hash") != digest(base) or doc.get("environment_id") != "profile1_" + digest(base)[:24]:
            raise jobs.JobError("Profile definition integrity failed")
        if doc["mode"] not in {"REAL", "FICTIONAL"}:
            raise jobs.JobError("Unsupported source profile mode")
        rebuilt, _ = admin.profile_plan({"mode": doc["mode"], "seed": doc["seed"],
                                         "profile_ids": doc["profile_ids"], "connection_id": "primary"})
        if rebuilt != base:
            raise jobs.JobError("Profile registry changed after definition was saved")
        return "PROFILES", doc
    raise jobs.JobError("Invalid environment ID")


def _realize(state: Path, job: dict) -> dict:
    kind, doc = _checked_definition(state, job["environment_id"])
    # The most complex environment spans almost 50 minutes of event time.
    # Keep every timestamp in the recent past without silently rewriting the
    # original relative-time semantics.
    anchor = job["anchor"] if job["anchor"] is not None else int(time.time()) - 3600
    if kind == "FACTORY":
        env = admin.realize(admin.Definition(**doc["parameters"]), anchor, version=doc["generator_version"])
        source_manifests = [s["fixture"] for s in env["sources"]]
        realization_id = env["environment_id"]
        fixture_hash = env["fixture_hash"]
        source_hash = env["environment_hash"]
    else:
        catalog = {p["profile_id"]: p for p in admin.all_profiles()}
        source_manifests = [
            admin.compile_profile(catalog[profile_id], doc["seed"] + n, anchor)
            for n, profile_id in enumerate(doc["profile_ids"])
        ]
        if any(source.get("safety", {}).get("native_approved") is not True
               for source in source_manifests):
            raise jobs.JobError("PROFILE_NOT_NATIVE_APPROVED")
        env = None
        realization_id = "profile_run_" + digest([doc["definition_hash"], anchor])[:24]
        fixture_hash = digest([s["fixture_hash"] for s in source_manifests])
        source_hash = doc["definition_hash"]
    total = sum(len(s["events"]) for s in source_manifests)
    raw_bytes = sum(len(event["raw"].encode()) for source in source_manifests for event in source["events"])
    if not 1 <= total <= MAX_EVENTS or raw_bytes > MAX_RAW_BYTES:
        raise jobs.JobError("Fixture exceeds bounded event or byte quota")
    manifest = {
        "schema_version": "legionspl.synthetic-run/1",
        "job_id": job["id"], "environment_id": job["environment_id"],
        "connection_id": job["connection_id"], "index_name": job["index_name"],
        "generator_version": admin.VERSION, "kind": kind,
        "anchor": anchor, "realization_id": realization_id,
        "definition_hash": doc["definition_hash"], "source_hash": source_hash,
        "fixture_hash": fixture_hash, "source_manifest": env if env is not None else source_manifests,
        "event_count": total, "raw_bytes": raw_bytes,
    }
    path = state / "jobs" / "manifests" / (job["id"] + ".json")
    if path.exists():
        if json.loads(path.read_text()) != manifest:
            raise jobs.JobError("Immutable run manifest changed after restart")
    else:
        write_json(path, manifest)
    jobs._update(state, job["id"], anchor=anchor, realization_id=realization_id,
                 manifest_hash=digest(manifest), events_total=total, raw_bytes=raw_bytes)
    return manifest


def _sources(manifest: dict):
    if manifest["kind"] == "FACTORY":
        for source in manifest["source_manifest"]["sources"]:
            yield source["fixture"], source["fixture"]["host"]
    else:
        for source in manifest["source_manifest"]:
            yield source, "legionlab-profile-sensor"


def _envelopes(manifest: dict):
    for source, host in _sources(manifest):
        source_name = "legionlab/" + manifest["job_id"] + "/" + source["scenario_id"]
        for event in source["events"]:
            yield {
                "time": event["time"], "event": event["raw"],
                "index": manifest["index_name"], "sourcetype": source["sourcetype"],
                "host": host, "source": source_name,
            }


def _batches(manifest: dict):
    batch, size, sequence, total_bytes = [], 0, 0, 0
    for envelope in _envelopes(manifest):
        wire = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
        if len(wire) > BATCH_BYTES:
            raise jobs.JobError("Single event exceeds wire byte limit")
        if batch and (len(batch) >= BATCH_EVENTS or size + len(wire) > BATCH_BYTES):
            yield sequence, batch, size
            sequence += 1
            batch, size = [], 0
        batch.append(envelope)
        size += len(wire)
        total_bytes += len(wire)
        if total_bytes > MAX_WIRE_BYTES:
            raise jobs.JobError("Run exceeds wire byte limit")
    if batch:
        yield sequence, batch, size


def _receipt(state: Path, job_id: str, status: str, *, qualification: dict | None = None,
             error_code: str | None = None) -> None:
    job = jobs.job_detail(state, job_id)
    receipt = {
        "schema_version": "legionspl.synthetic-job-receipt/1",
        "job_id": job_id, "environment_id": job["environment_id"],
        "connection_id": job["connection_id"], "index_name": job["index_name"],
        "actor": job["actor"], "status": status, "stage": job["stage"],
        "realization_id": job["realization_id"], "manifest_hash": job["manifest_hash"],
        "events_total": job["events_total"], "events_acknowledged": job["events_acked"],
        "wire_bytes_acknowledged": job["wire_bytes_acked"],
        "qualification": qualification or {"status": "NOT_RUN"},
        "error_code": error_code, "finished_at": job["finished_at"],
    }
    jobs._receipt(state, job_id, receipt)


def _control_point(state: Path, job_id: str, stop_event: threading.Event, deadline: float) -> None:
    if stop_event.is_set():
        raise Stopping()
    if time.monotonic() >= deadline:
        raise jobs.JobError("RUN_TIMEOUT")
    while True:
        job = jobs.job_detail(state, job_id)
        if job["control"] == "CANCEL":
            raise Cancelled()
        if job["control"] != "PAUSE":
            return
        if job["state"] != "PAUSED":
            jobs._update(state, job_id, state="PAUSED")
        if stop_event.wait(0.5):
            raise Stopping()
        if time.monotonic() >= deadline:
            raise jobs.JobError("RUN_TIMEOUT")


def _preflight(backend, job: dict, manifest: dict) -> dict:
    result = backend.preflight(job, manifest)
    if not isinstance(result, dict) or result.get("ready") is not True:
        raise jobs.JobError("TARGET_PREFLIGHT_BLOCKED")
    return result


class LiveBackend:
    """Target adapter with original independent oracles and trusted SPL."""

    def __init__(self, policy, credentials, configured_connection_url: str):
        from .target import NativeSplunk
        self.policy = policy
        self.credentials = credentials
        self.configured_connection_url = configured_connection_url
        self.native = NativeSplunk(policy, credentials,
                                   configured_connection_url=configured_connection_url)
        self._initial_empty_checked: set[str] = set()

    def _base(self, index_name: str, source: str) -> str:
        return "search index=" + index_name + " source=" + json.dumps(source)

    def preflight(self, job: dict, manifest: dict) -> dict:
        from .target import preflight
        if job["connection_id"] != self.policy.connection_id or job["index_name"] not in self.policy.approved_indexes:
            raise jobs.JobError("Destination differs from administrator approval")
        self.native.bind_query_scope(job["id"], job["index_name"])
        sources = [source for source, _ in _sources(manifest)]
        required_apps = []
        if manifest["kind"] == "FACTORY":
            from legionlab.composition.sources import APP
            required_apps.append(APP)
            required_apps.extend(sorted({source["provider"] for source in manifest["source_manifest"]["sources"]
                                         if source.get("provider") and source["provider"] != APP}))
        else:
            catalog = {p["profile_id"]: p for p in admin.all_profiles()}
            for source in sources:
                profile = catalog[source["profile_id"]]
                app = profile["provider"].get("app_id")
                if app and app not in ("SPLUNK_BUILTIN",) and app not in required_apps:
                    required_apps.append(app)
        result = preflight(self.policy, self.credentials, self.configured_connection_url,
                           required_sourcetypes=tuple(s["sourcetype"] for s in sources),
                           required_apps=tuple(required_apps), client=self.native)
        if result.get("ready") is not True:
            return result
        if job["id"] not in self._initial_empty_checked and job["events_acked"] == 0:
            rows = self.native.search(self._base(job["index_name"], "legionlab/" + job["id"] + "/*")
                                      + " | stats count AS n",
                                      timeout_seconds=self.policy.max_search_seconds)
            if len(rows) != 1 or int(rows[0].get("n", -1)) != 0:
                raise jobs.JobError("Owned source is not empty before initial ingestion")
            self._initial_empty_checked.add(job["id"])
        return result

    def hec_batch(self, envelopes: list[dict], channel: str) -> dict:
        return self.native.hec_batch(envelopes, channel)

    def _context_for_fixture(self, manifest: dict, fixture: dict) -> str | None:
        if manifest["kind"] == "FACTORY":
            from legionlab.composition.sources import APP
            return APP
        catalog = {p["profile_id"]: p for p in admin.all_profiles()}
        app = catalog[fixture["profile_id"]]["provider"].get("app_id")
        return app if app and app != "SPLUNK_BUILTIN" else None

    def _native_rows(self, base: str, fields: dict, expected: int, stop_cb,
                     app_context: str | None) -> list[dict]:
        from legionlab.sources.qualification import field
        query = base + " | eval legionlab_epoch=_time | table _raw legionlab_epoch index source sourcetype host splunk_server " + " ".join(field(name) for name in fields)
        deadline = time.monotonic() + 90
        rows: list[dict] = []
        while time.monotonic() < deadline:
            stop_cb()
            rows = self.native.search(query, timeout_seconds=self.policy.max_search_seconds,
                                      app_context=app_context)
            if len(rows) >= expected:
                break
            time.sleep(1)
        return rows

    def _source_checks(self, manifest: dict, fixture: dict, host: str, stop_cb) -> dict:
        from legionlab.sources.qualification import field, fields_match_events, rows_equal
        name = "legionlab/" + manifest["job_id"] + "/" + fixture["scenario_id"]
        context = self._context_for_fixture(manifest, fixture)
        fields = {**fixture["fields"], **fixture.get("cim_expectations", {})}
        rows = self._native_rows(self._base(manifest["index_name"], name), fields,
                                 len(fixture["events"]), stop_cb,
                                 context)
        raw = Counter(r.get("_raw") for r in rows) == Counter(e["raw"] for e in fixture["events"])
        expected = {e["raw"]: e for e in fixture["events"]}
        timestamps = raw and all(Decimal(str(r["legionlab_epoch"])) == Decimal(str(expected[r["_raw"]]["time"]))
                                 for r in rows)
        checks = {
            "event_boundaries": len(rows) == len(fixture["events"]),
            "exact_raw": raw,
            "metadata": bool(rows) and all(
                r.get("index") == manifest["index_name"] and r.get("source") == name
                and r.get("sourcetype") == fixture["sourcetype"] and r.get("host") == host
                and bool(r.get("splunk_server")) for r in rows),
            "event_time": timestamps,
            "native_fields": fields_match_events(fixture["events"], rows, fixture["fields"]),
        }
        if manifest["kind"] == "PROFILES":
            checks["raw_format"] = fixture.get("raw_format_validated") is True
            cim = fixture.get("cim_expectations") or {}
            if cim:
                checks["cim"] = rows_equal(
                    [{key: event["fields"][key] for key in cim} for event in fixture["events"]],
                    [{key: row.get(key) for key in cim} for row in rows], cim)
            if fixture.get("cim_eventtype"):
                stop_cb()
                query = (self._base(manifest["index_name"], name) + " eventtype="
                         + field(fixture["cim_eventtype"]) + " tag=authentication | stats count AS count")
                tag_rows = self.native.search(query, timeout_seconds=self.policy.max_search_seconds,
                                              app_context=context)
                checks["cim_tags"] = len(tag_rows) == 1 and int(tag_rows[0].get("count", -1)) == len(fixture["events"])
        if fixture.get("timestamp_contract"):
            contract = fixture["timestamp_contract"]
            checks["timestamp_contract"] = (contract.get("mode") == "EVENT_TIME"
                                            and contract.get("maximum_skew_seconds") == 0)
        return {"scenario_id": fixture["scenario_id"], "sourcetype": fixture["sourcetype"],
                "expected_events": len(fixture["events"]), "observed_events": len(rows),
                "checks": checks, "native_rows_hash": digest(rows)}

    def _factory_qualification(self, manifest: dict, stop_cb) -> tuple[list[dict], bool]:
        from legionlab.composition.compiler import normalize
        from legionlab.composition.qualification import compute
        from legionlab.factory.semantics import pipeline, mutations
        from legionlab.sources.qualification import rows_equal
        env = manifest["source_manifest"]
        from legionlab.composition.sources import APP
        prefix = "legionlab/" + manifest["job_id"] + "/" + env["environment_id"] + "_*"
        base = self._base(manifest["index_name"], prefix) + " | " + normalize(env["sources"])
        results = []
        for task in env["tasks"]:
            stop_cb()
            expected = compute(env, task["operation"])
            if expected != task["oracle"] or digest(expected) != task["oracle_hash"]:
                raise jobs.JobError("Independent factory oracle changed")
            actual = self.native.search(base + " | " + pipeline(task["operation"]),
                                        timeout_seconds=self.policy.max_search_seconds,
                                        app_context=APP)
            agreement = rows_equal(expected, actual, task["operation"]["output"], True)
            mutation_results = []
            if agreement:
                for mutation in mutations(task["operation"]):
                    stop_cb()
                    wrong = self.native.search(base + " | " + mutation["pipeline"],
                                               timeout_seconds=self.policy.max_search_seconds,
                                               app_context=APP)
                    killed = not rows_equal(expected, wrong, task["operation"]["output"], True)
                    mutation_results.append({"id": mutation["id"], "status": "KILLED" if killed else "SURVIVED",
                                             "native_result_hash": digest(wrong)})
            admitted = agreement and len(mutation_results) == 2 and all(x["status"] == "KILLED" for x in mutation_results)
            results.append({"scenario_id": task["scenario_id"], "status": "ADMITTED" if admitted else "REJECTED",
                            "oracle_hash": task["oracle_hash"], "native_result_hash": digest(actual),
                            "oracle_agreement": agreement, "mutations": mutation_results})
        return results, all(r["status"] == "ADMITTED" for r in results)

    def _profile_qualification(self, manifest: dict, stop_cb) -> tuple[list[dict], bool]:
        from legionlab.sources.qualification import field, oracle, rows_equal
        results = []
        for fixture, _host in _sources(manifest):
            stop_cb()
            expected = oracle(fixture)
            if expected != fixture["oracle"] or digest(expected) != fixture["oracle_hash"]:
                raise jobs.JobError("Independent profile oracle changed")
            entity = field(fixture["entity_field"])
            source = "legionlab/" + manifest["job_id"] + "/" + fixture["scenario_id"]
            base = self._base(manifest["index_name"], source)
            reference = "stats count AS value by " + entity + " | rename " + entity + " AS entity | sort 0 entity"
            actual = self.native.search(base + " | " + reference,
                                        timeout_seconds=self.policy.max_search_seconds,
                                        app_context=self._context_for_fixture(manifest, fixture))
            contract = {"entity": "string", "value": "integer"}
            agreement = rows_equal(expected, actual, contract, True)
            mutations = []
            if agreement:
                for mutation_id, wrong in (
                    ("distinct_not_total", reference.replace("count AS value", "dc(" + entity + ") AS value")),
                    ("wrong_sort_direction", reference.replace("sort 0 entity", "sort 0 -entity"))):
                    stop_cb()
                    result = self.native.search(base + " | " + wrong,
                                                timeout_seconds=self.policy.max_search_seconds,
                                                app_context=self._context_for_fixture(manifest, fixture))
                    killed = not rows_equal(expected, result, contract, True)
                    mutations.append({"id": mutation_id, "status": "KILLED" if killed else "SURVIVED",
                                      "native_result_hash": digest(result)})
            ready = agreement and len(mutations) == 2 and all(m["status"] == "KILLED" for m in mutations)
            results.append({"scenario_id": fixture["scenario_id"], "status": "READY" if ready else "REJECTED",
                            "oracle_hash": fixture["oracle_hash"], "native_result_hash": digest(actual),
                            "oracle_agreement": agreement, "mutations": mutations})
        return results, all(r["status"] == "READY" for r in results)

    def qualify(self, job: dict, manifest: dict, stop_cb) -> dict:
        checks = []
        for fixture, host in _sources(manifest):
            stop_cb()
            checks.append(self._source_checks(manifest, fixture, host, stop_cb))
        sources_ok = all(all(value for value in item["checks"].values()) for item in checks)
        scenarios: list[dict] = []
        qualified = False
        if sources_ok:
            scenarios, qualified = (
                self._factory_qualification(manifest, stop_cb)
                if manifest["kind"] == "FACTORY" else self._profile_qualification(manifest, stop_cb))
        return {
            "schema_version": "legionspl.synthetic-native-qualification/1",
            "status": ("ADMITTED" if qualified else "REJECTED") if manifest["kind"] == "FACTORY"
                      else ("READY" if qualified else "REJECTED"),
            "execution": "NATIVE_INDEXED", "manual_raw_parsing": False,
            "environment_id": manifest["environment_id"], "realization_id": manifest["realization_id"],
            "environment_hash": manifest["source_hash"], "fixture_hash": manifest["fixture_hash"],
            "source_checks": checks, "scenarios": scenarios,
            "qualified_scenarios": sum(s["status"] in {"ADMITTED", "READY"} for s in scenarios),
            "rejected_scenarios": sum(s["status"] == "REJECTED" for s in scenarios),
            "physical_expiration_verified": False,
        }


def load_live_backend(state: str | Path):
    """Return a live backend only after separate policy and credentials exist."""
    from .target import CredentialStore, TargetError
    loader = getattr(admin, "load_policy", None)
    if loader is None:
        return None
    try:
        from scripts.runtime_config import get_splunk_base_url
        policy = loader(Path(state), "primary")
        try:
            from .hec_settings import HecSettingsStore
            record = HecSettingsStore(
                Path(os.environ.get("LEGION_SYNTHETIC_KEY_FILE", "/app/config/synthetic_data/fernet.key")),
                Path(state)).load(policy.connection_id, get_splunk_base_url())
        except TargetError:
            record = None
        if record is not None:
            return HecOnlyBackend(policy, record, get_splunk_base_url(), Path(state))
        credentials = CredentialStore(
            Path(os.environ.get("LEGION_SYNTHETIC_KEY_FILE", "/app/config/synthetic_data/fernet.key")),
            Path(state) / "credential.enc").load()
        return LiveBackend(policy, credentials, get_splunk_base_url())
    except (TargetError, jobs.JobError, ValueError, OSError):
        return None


class HecOnlyBackend:
    """Bounded ingestion without search credentials; completion is never native qualification."""

    def __init__(self, policy, record: dict, connection_url: str, state: Path):
        from .target import NativeSplunk
        from types import SimpleNamespace
        self.policy, self.record, self.connection_url, self.state = policy, record, connection_url, state
        self.native = object.__new__(NativeSplunk)
        self.native.policy = policy
        self.native.credentials = SimpleNamespace(hec_token=record["token"], ca_pem=record.get("ca_pem") or None)
        self.native._preflight_ready = False
        self.native._next_hec_send_at = 0.0

    def preflight(self, job: dict, manifest: dict) -> dict:
        from .hec_settings import test_connection
        self.native._preflight_ready = False
        blockers = []
        try: self.policy.validate(self.connection_url)
        except ValueError: blockers.append("DESTINATION_POLICY_INVALID")
        if (job["connection_id"] != self.policy.connection_id or job["index_name"] not in self.policy.approved_indexes
                or self.record["connection_id"] != self.policy.connection_id
                or self.record["connection_url"] != self.connection_url
                or self.record["endpoint"] != self.policy.hec_url or self.record["index"] != job["index_name"]):
            blockers.append("HEC_DESTINATION_BINDING_INVALID")
        if not self.policy.risk_reviewed_by or not self.policy.risk_inventory_hash:
            blockers.append("SCHEDULED_SEARCH_AND_CIM_RISKS_UNREVIEWED")
        try:
            with admin.db(self.state) as conn:
                row = conn.execute("SELECT environment_id,policy_approved_at,observed_at,result_json FROM capability_receipts WHERE connection_id=?",
                                   (job["connection_id"],)).fetchone()
                scope_row = conn.execute("SELECT token_hash,endpoint,index_name,observed_at,verdict FROM hec_scope_receipts WHERE connection_id=?",
                                         (job["connection_id"],)).fetchone()
            receipt = json.loads(row[3]) if row else {}
            observations = receipt.get("indexes", {}).get(job["index_name"], {})
            expected_peers = set(self.policy.indexer_urls or (self.policy.search_url,))
            retained = set(observations) == expected_peers and all(
                isinstance(value, dict) and value.get("compatible") is True and value.get("enabled") is True
                and value.get("archive_enabled") is False and int(value.get("max_total_mib", 0)) > 0
                and 0 < int(value.get("retention_seconds", 0)) <= self.policy.retention_ceiling_seconds
                for value in observations.values())
            if not row or row[0] != job.get("environment_id") or row[1] != self.policy.approved_at or time.time() - row[2] > 600 or not retained:
                blockers.append("EFFECTIVE_RETENTION_UNVERIFIED")
            if self.policy.indexer_urls:
                cluster = receipt.get("cluster_health", {})
                if not all(cluster.get(key) is True for key in ("healthy", "peer_count_matches", "peer_identities_match")):
                    blockers.append("CLUSTER_HEALTH_UNVERIFIED")
            if (receipt.get("risk_inventory_hash") != self.policy.risk_inventory_hash
                    or receipt.get("scheduled_search_risk", {}).get("reviewed") is not True
                    or receipt.get("cim_acceleration_risk", {}).get("reviewed") is not True):
                blockers.append("CURRENT_RISK_REVIEW_UNVERIFIED")
            if manifest:
                observed_sources = receipt.get("sourcetype_capabilities", {})
                planned = {source["sourcetype"] for source, _ in _sources(manifest)}
                if any(observed_sources.get(source) not in {"available_configured", "builtin_auto_kv_pending_native"} for source in planned):
                    blockers.append("SOURCE_PLAN_UNVERIFIED")
                _, required_apps = admin.source_plan(job["environment_id"])
                installed = {item.get("name") for item in receipt.get("apps", []) if isinstance(item, dict)}
                if any(app not in installed for app in required_apps):
                    blockers.append("REQUIRED_TA_MISSING")
            if (scope_row and scope_row[0] == hashlib.sha256(self.record["token"].encode()).hexdigest()
                    and scope_row[1] == self.record["endpoint"] and scope_row[2] == self.record["index"]
                    and time.time() - scope_row[3] <= 600 and scope_row[4] == "SCOPE_MISMATCH"):
                blockers.append("HEC_TOKEN_SCOPE_MISMATCH")
        except (ValueError, TypeError, KeyError, OSError):
            blockers.append("EFFECTIVE_RETENTION_UNVERIFIED")
        try:
            check = test_connection(self.record)
            if not check["authenticated"]:
                blockers.append(check["status"])
        except Exception:
            blockers.append("HEC_CONNECTION_UNAVAILABLE")
        self.native._preflight_ready = not blockers
        return {"ready": not blockers, "mode": "HEC_ONLY", "blockers": blockers,
                "native_qualification": "NOT_RUN", "token_index_scope": "UNVERIFIED",
                "index_approval": "EXPLICIT_ADMIN_POLICY"}

    def hec_batch(self, envelopes: list[dict], channel: str) -> dict:
        return self.native.hec_batch(envelopes, channel)

    def qualify(self, job: dict, manifest: dict, stop_cb) -> dict:
        stop_cb()
        return {"schema_version": "legionspl.synthetic-hec-receipt/1", "status": "NOT_RUN",
                "execution": "HEC_ACKNOWLEDGED_NATIVE_UNVERIFIED",
                "environment_id": manifest["environment_id"], "realization_id": manifest["realization_id"],
                "fixture_hash": manifest["fixture_hash"], "source_checks": [], "scenarios": [],
                "qualified_scenarios": 0, "rejected_scenarios": 0,
                "physical_expiration_verified": False}


def run_once(state: str | Path, backend=None, *, worker_id: str | None = None,
             stop_event: threading.Event | None = None) -> dict | None:
    """Process at most one queued run. Backend must implement all live gates."""
    root = jobs._root(state)
    worker_id = worker_id or ("synthetic-" + uuid.uuid4().hex)
    stop_event = stop_event or threading.Event()
    jobs._heartbeat(root, worker_id, "IDLE")
    jobs.recover(root)
    if backend is None or not all(hasattr(backend, name) for name in ("preflight", "hec_batch", "qualify")):
        jobs._heartbeat(root, worker_id, "BLOCKED_NO_SCOPED_TARGET")
        return None
    try:
        jobs.resource_gate(root)
    except jobs.JobError:
        jobs._heartbeat(root, worker_id, "BLOCKED_RESOURCE_PRESSURE")
        return None
    job = jobs._claim(root, worker_id)
    if job is None:
        return None
    job_id = job["id"]
    deadline = time.monotonic() + MAX_RUN_SECONDS
    pulse_stop = threading.Event()
    def pulse():
        while not pulse_stop.wait(2):
            try:
                with jobs._db(root) as conn:
                    row = conn.execute("SELECT state FROM jobs WHERE id=?", (job_id,)).fetchone()
                if row and row["state"] in jobs.ACTIVE:
                    jobs._heartbeat(root, worker_id, row["state"], job_id)
            except (OSError, jobs.JobError, sqlite3.OperationalError):
                # A missed pulse makes the worker visibly stale; the next pulse
                # retries. It never grants another worker an ingestion lease.
                pass
    pulse_thread = threading.Thread(target=pulse, name="synthetic-lease-pulse", daemon=True)
    pulse_thread.start()
    jobs._heartbeat(root, worker_id, "PREPARING", job_id)
    try:
        jobs.resource_gate(root)
        manifest = _realize(root, job)
        _control_point(root, job_id, stop_event, deadline)
        _preflight(backend, jobs.job_detail(root, job_id), manifest)
        rate = backend.policy.max_events_per_second if isinstance(backend, LiveBackend) else None
        if rate is not None and manifest["event_count"] / rate > 300:
            raise jobs.JobError("RATE_BUDGET_EXCEEDS_RUN_LIMIT")
        jobs._update(root, job_id, state="INGESTING", stage="INGESTING")
        jobs._heartbeat(root, worker_id, "INGESTING", job_id)
        channel = str(uuid.uuid5(uuid.NAMESPACE_URL, "legionspl/" + job_id))
        next_delivery = time.monotonic()
        for sequence, batch, wire_bytes in _batches(manifest):
            _control_point(root, job_id, stop_event, deadline)
            jobs.resource_gate(root)
            _preflight(backend, jobs.job_detail(root, job_id), manifest)
            if rate is not None:
                while time.monotonic() < next_delivery:
                    _control_point(root, job_id, stop_event, deadline)
                    stop_event.wait(min(0.25, max(0, next_delivery - time.monotonic())))
            identity = digest(batch)
            prior = jobs._batch(root, job_id, sequence, identity, len(batch), wire_bytes)
            if prior == "ACKED":
                continue
            try:
                result = backend.hec_batch(batch, channel)
                if not isinstance(result, dict) or result.get("acknowledged") is not True or result.get("events") != len(batch):
                    raise jobs.JobError("HEC_ACK_INCOMPLETE")
                jobs._ack(root, job_id, sequence, str(result.get("ack_id", "")))
                if rate is not None:
                    next_delivery = max(next_delivery, time.monotonic()) + len(batch) / rate
            except BaseException:
                jobs._ambiguous(root, job_id, sequence)
                raise
            jobs._heartbeat(root, worker_id, "INGESTING", job_id)
        _control_point(root, job_id, stop_event, deadline)
        jobs._update(root, job_id, state="VALIDATING", stage="VALIDATING")
        jobs._heartbeat(root, worker_id, "VALIDATING", job_id)
        _preflight(backend, jobs.job_detail(root, job_id), manifest)
        qualification = backend.qualify(jobs.job_detail(root, job_id), manifest,
            lambda: _control_point(root, job_id, stop_event, deadline))
        if not isinstance(qualification, dict) or qualification.get("status") not in {"ADMITTED", "READY", "REJECTED", "NOT_RUN"}:
            raise jobs.JobError("NATIVE_QUALIFICATION_MISSING")
        now = time.time()
        jobs._update(root, job_id, state="COMPLETE", stage="COMPLETE",
                     finished_at=now, qualification_status=qualification["status"])
        _receipt(root, job_id, "COMPLETE", qualification=qualification)
    except Cancelled:
        jobs._update(root, job_id, state="CANCELLED", stage="CANCELLED",
                     finished_at=time.time(), error_code="CANCELLED_BY_ADMIN")
        _receipt(root, job_id, "CANCELLED", error_code="CANCELLED_BY_ADMIN")
    except Stopping:
        uncertain = any(b["state"] in {"SENDING", "ACK_PENDING", "AMBIGUOUS"}
                        for b in jobs.job_detail(root, job_id)["batches"])
        state_name = "NEEDS_RECONCILIATION" if uncertain else "QUEUED"
        jobs._update(root, job_id, state=state_name, stage=state_name,
                     error_code="WORKER_STOPPED" if not uncertain else "AMBIGUOUS_DELIVERY",
                     finished_at=time.time() if uncertain else None)
        if uncertain:
            _receipt(root, job_id, state_name, error_code="AMBIGUOUS_DELIVERY")
    except BaseException as exc:
        uncertain = any(b["state"] in {"SENDING", "ACK_PENDING", "AMBIGUOUS"}
                        for b in jobs.job_detail(root, job_id)["batches"])
        state_name = "NEEDS_RECONCILIATION" if uncertain else "FAILED"
        code = "AMBIGUOUS_DELIVERY" if uncertain else _safe_error_code(exc)
        jobs._update(root, job_id, state=state_name, stage=state_name,
                     finished_at=time.time(), error_code=code)
        _receipt(root, job_id, state_name, error_code=code)
    finally:
        pulse_stop.set()
        pulse_thread.join(timeout=3)
        jobs._heartbeat(root, worker_id, "IDLE")
    return jobs.job_detail(root, job_id)


def run_forever(state: str | Path, backend=None, *, interval: float = 1.0,
                backend_factory=None) -> None:
    root = jobs._root(state)
    worker_id = "synthetic-" + uuid.uuid4().hex
    stop = threading.Event()
    def handle_signal(_signum, _frame):
        stop.set()
    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    jobs.recover(root)
    while not stop.is_set():
        selected_backend = backend_factory(root) if backend_factory is not None else backend
        run_once(root, selected_backend, worker_id=worker_id, stop_event=stop)
        if stop.wait(interval):
            break
    jobs._heartbeat(root, worker_id, "STOPPED")


def main() -> int:
    # Older Pi kernels can discard Docker's memory cgroup setting. Apply an
    # in-process address-space limit before loading any live target secrets.
    memory_limit = 384 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (memory_limit, memory_limit))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.nice(10)
    state = Path(os.environ.get("LEGION_SYNTHETIC_STATE",
                                Path(__file__).resolve().parents[2] / "artifacts" / "synthetic_data"))
    # Re-read separate approval and encrypted credentials each idle cycle, so
    # provisioning takes effect without a process restart. Missing authority
    # leaves the worker visibly blocked and the queue untouched.
    run_forever(state, backend_factory=load_live_backend)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
