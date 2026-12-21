"""First-install discovery uses the activated local connection and one recoverable build."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import io
import json
import threading
import time
from unittest.mock import Mock

import pytest

from scripts.ollama_log_stream import role_allowed
from scripts.tests.test_web_ui_layout import wus

MCP = {"SPLUNK_MCP_URL": "http://fixture.local/mcp", "SPLUNK_LAB_BEARER_TOKEN": "local-fixture"}
VALID = {"checks": [{"name": "splunk_mcp", "status": "ok"}]}


@pytest.fixture
def site(tmp_path, monkeypatch):
    for key, name in (("ENV_PROFILE_PATH", "sources.json"), ("ENV_PROFILE_REFRESH_STATE", "state.json"),
                       ("ENV_PROFILE_REFRESH_LOCK", "refresh.lock"), ("ENV_PROFILE_REFRESH_LOG", "refresh.log")):
        monkeypatch.setattr(wus, key, tmp_path / name)
    monkeypatch.setattr(wus, "_saved_splunk_probe_values", lambda: dict(MCP))
    monkeypatch.setattr(wus, "_config_snapshot", lambda: {"values": {**MCP, "SPLUNK_LAB_BEARER_TOKEN": wus.TOKEN_MASK_SENTINEL}})
    monkeypatch.setattr(wus, "_validate_runtime_config", lambda vals, scope: {"checks": list(VALID["checks"])})
    return tmp_path


def post(data=None, *, admin=True, method="_api_config_validate_post"):
    body = json.dumps(data or {}).encode()
    handler = object.__new__(wus.Handler)
    handler.headers = {"Content-Length": str(len(body))}
    handler.rfile = io.BytesIO(body)
    handler._require_ops_role = lambda _: admin
    handler._json = Mock()
    getattr(handler, method)()
    return handler._json.call_args


@contextmanager
def blocking_build(monkeypatch, *, fail=False):
    items = []
    entered = threading.Event()
    finish = threading.Event()

    def build(*, connection=None):
        items.append(connection)
        entered.set()
        finish.wait(5)
        if fail:
            raise RuntimeError("temporary native issue")
        wus.ENV_PROFILE_PATH.write_text(json.dumps({"indexes": []}))
        wus._set_env_refresh_state("ready", "Completed discovery.", 100, "complete")

    monkeypatch.setattr(wus, "_run_environment_profile_refresh", build)
    try:
        yield items, entered
    finally:
        finish.set()
        until = time.monotonic() + 5
        while wus._environment_profile_refresh_in_progress() and time.monotonic() < until:
            time.sleep(0.01)
        assert not wus._environment_profile_refresh_in_progress()


def test_saved_full_and_splunk_validations_start_only_one_first_build(site, monkeypatch):
    with blocking_build(monkeypatch) as (calls, entered):
        def validate(scope):
            return post({"use_saved": True, "scope": scope}).args[1]["environment_profile_status"]
        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(validate, ["splunk", "full", "full", "splunk"]))
        assert statuses == ["in_progress"] * 4
        assert entered.wait(1) and calls == [MCP]
        assert wus._queue_environment_refresh() == wus._queue_environment_refresh(wipe=True) == "in_progress"
    assert post({"scope": "splunk"}).args[1]["environment_profile_status"] == "ready"
    assert calls == [MCP]


def test_drafts_failed_non_splunk_and_analyst_checks_cannot_start_a_job(site, monkeypatch):
    queue = Mock()
    monkeypatch.setattr(wus, "_queue_environment_refresh", queue)
    assert post({"values": dict(MCP), "scope": "splunk"}).args[0] == 200
    assert post({"values": {"SPLUNK_MCP_URL": "http://other.invalid"}, "use_saved": True}).args[0] == 400
    assert post({"use_saved": True, "scope": "ollama"}).args[0] == 200
    assert post({"use_saved": True}, admin=False) is None
    assert post(admin=False, method="_api_config_env_refresh_post") is None
    monkeypatch.setattr(wus, "_validate_runtime_config", lambda vals, scope: {"checks": [{"name":"splunk_mcp","status":"error"}]})
    assert post({"scope": "splunk"}).args[1]["environment_profile_status"] == "pending"
    queue.assert_not_called()


def test_different_activated_endpoint_during_validation_never_starts_old_profile(site, monkeypatch):
    queue = Mock()
    monkeypatch.setattr(wus, "_queue_environment_refresh", queue)
    def rotate(vals, scope):
        assert vals["SPLUNK_LAB_BEARER_TOKEN"] == MCP["SPLUNK_LAB_BEARER_TOKEN"]
        monkeypatch.setattr(wus, "_saved_splunk_probe_values", lambda: {**MCP, "SPLUNK_LAB_BEARER_TOKEN": "rotated"})
        return VALID.copy()
    monkeypatch.setattr(wus, "_validate_runtime_config", rotate)
    assert post({"use_saved": True, "scope": "splunk"}).args[1]["environment_profile_status"] == "pending"
    queue.assert_not_called()


def test_stopped_build_surfaces_an_action_and_can_be_retried_without_a_wipe(site, monkeypatch):
    with blocking_build(monkeypatch, fail=True) as (_, entered):
        assert post({"scope":"splunk"}).args[1]["environment_profile_status"] == "in_progress"
        assert entered.wait(1)
    assert wus._environment_profile_bootstrap_state() == "error"
    assert "Retry discovery" in json.loads(wus.ENV_PROFILE_REFRESH_STATE.read_text())["failure"]["detail"]
    with blocking_build(monkeypatch) as (calls, entered):
        assert post(method="_api_config_env_refresh_post").args[0] == 202
        assert entered.wait(1) and calls == [None]
    assert wus._environment_profile_bootstrap_state() == "ready"


def test_stale_file_after_restart_does_not_hold_a_lease(site):
    wus.ENV_PROFILE_REFRESH_LOCK.write_text("previous-process")
    wus._set_env_refresh_state("in_progress", "Previous discovery", 3, "starting")
    wus._reconcile_stale_env_profile_refresh()
    assert wus._read_json(wus.ENV_PROFILE_REFRESH_STATE)["failure"]["detail"].startswith("Data Domains refresh was interrupted")


def test_saved_configuration_activates_then_checks_effective_local_connection(site, monkeypatch):
    monkeypatch.setattr(wus, "write_env_file", Mock())
    monkeypatch.setattr(wus, "resolve_effective_model_assignments", lambda _: {})
    monkeypatch.setattr(wus, "_auto_detect_splunk_web_url", lambda _: "")
    monkeypatch.setattr(wus, "_model_activation_snapshot", lambda _: {"model_activation":{"status":"active"}})
    monkeypatch.setattr(wus, "_CONFIG_HEALTH", Mock(get=Mock(return_value={"hosts": []})))
    probe = Mock(return_value={"status":"pass"})
    monkeypatch.setattr(wus, "probe_mcp", probe)
    with blocking_build(monkeypatch) as (calls, entered):
        result = post({"values": {}, "initialize_data_domains": True}, method="_api_config_runtime_post")
        assert result.args[0] == 200 and result.args[1]["environment_profile_status"] == "in_progress"
        assert entered.wait(1) and calls == [MCP]
    probe.assert_called_once_with(MCP)


@pytest.mark.parametrize(("role", "can_setup"), [("ops", True), ("admin", True), ("analyst", False)])
def test_first_visit_to_data_domains_offers_a_role_appropriate_next_step(site, monkeypatch, role, can_setup):
    monkeypatch.setattr(wus, "_first_run_setup_required", lambda: False)
    monkeypatch.setattr(wus, "role_allowed", role_allowed)
    assert 'href="/environment"' in wus._global_nav("mcp", role=role)
    handler = object.__new__(wus.Handler)
    handler.path = "/environment"
    handler._require_auth = lambda **_: True
    handler._authenticated_user = lambda: {"role": role}
    handler.send_response, handler.send_header, handler.end_headers = Mock(), Mock(), Mock()
    handler._html = Mock()
    handler.do_GET()
    if can_setup:
        handler.send_header.assert_called_once_with("Location", "/configure#ground")
    else:
        assert "A Legion operator" in handler._html.call_args.args[1]
        assert "/configure" not in handler._html.call_args.args[1]


@pytest.mark.parametrize(("status", "message"), [
    ("complete", ""), ("partial", "2 of 3 listed indexes"), ("empty", "No event sources")])
def test_both_settings_and_domains_report_actual_source_discovery_coverage(site, status, message):
    profile = {"indexes": [], "discovery_coverage": {"status": status, "indexes_inspected": 2, "indexes_listed": 3}}
    wus.ENV_PROFILE_PATH.write_text(json.dumps(profile))
    settings = wus._environment_profile_summary()["discovery_coverage"]
    explorer = wus._environment_explorer_payload(profile, refresh_meta={}, splunk_search_url_base="")["summary"]
    assert settings == explorer["discovery_coverage"]
    assert settings["status"] == status and message in settings["message"]


def test_settings_keeps_published_profile_until_full_refresh_succeeds(site, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from scripts.environment_freshness import publish_json

    origin = datetime(2026, 1, 1, tzinfo=timezone.utc)

    class Clock(datetime):
        instant = origin

        @classmethod
        def now(cls, tz=None):
            return cls.instant if tz is None else cls.instant.astimezone(tz)

    monkeypatch.setattr(wus, "datetime", Clock)
    monkeypatch.setattr(wus.time, "time", lambda: Clock.instant.timestamp())
    monkeypatch.setattr(wus, "_environment_profile_refresh_in_progress", lambda: True)
    start = lambda: wus._set_env_refresh_state("in_progress", "Fixture starting.", 0, "starting")
    complete = lambda: wus._set_env_refresh_state("ready", "Fixture done.", 100, "complete", returncode=0)

    def publish(indexes):
        publish_json(wus.ENV_PROFILE_PATH, {"timestamp_utc": origin.isoformat(),
                     "published_at_utc": Clock.instant.isoformat(), "indexes": [],
                     "counts": {"index_count": indexes}, "discovery_coverage": {"status": "complete"}})

    start()
    publish(2)
    assert not wus._environment_profile_summary()["ready"]
    Clock.instant += timedelta(minutes=1)
    complete()
    first = wus._environment_profile_summary()
    assert first["refreshed_at"] == Clock.instant.isoformat()
    Clock.instant += timedelta(hours=4)
    start()
    publish(3)
    wus._update_env_refresh_progress({"stage": "build_environment_profile", "status": "running"})
    running = wus._environment_profile_refresh_status()
    assert running["state"] == "in_progress"
    assert running["summary"]["refreshed_at"] == first["refreshed_at"]
    assert running["summary"]["index_count"] == 2
    wus._fail_env_refresh("Downstream fixture failure.")
    failed = wus._environment_profile_refresh_status()
    assert failed["state"] == "error"
    assert failed["summary"] == running["summary"]
    assert failed["maintenance"]["profile_freshness"] == "fresh"
    start()
    Clock.instant += timedelta(minutes=1)
    publish(4)
    Clock.instant += timedelta(minutes=1)
    complete()
    assert wus._environment_profile_summary()["index_count"] == 4
    success = wus._environment_profile_summary()["refreshed_at"]
    assert success == Clock.instant.isoformat()
    start()
    Clock.instant += timedelta(minutes=1)
    complete()
    assert wus._environment_profile_summary()["refreshed_at"] == success
    Clock.instant += timedelta(minutes=1)
    publish(5)  # A newer, directly completed publication.
    assert wus._environment_profile_summary()["refreshed_at"] == Clock.instant.isoformat()


def test_legacy_profile_uses_matching_finished_epoch_or_direct_publication(site):
    from datetime import datetime, timezone
    profile = {"timestamp_utc": "2026-01-01T00:00:00+00:00", "indexes": []}
    wus.ENV_PROFILE_PATH.write_text(json.dumps(profile))
    end = datetime(2026, 1, 1, 0, 5, tzinfo=timezone.utc)
    wus.ENV_PROFILE_REFRESH_STATE.write_text(json.dumps({"state": "ready", "finished_epoch": int(end.timestamp())}))
    assert wus._environment_profile_summary()["refreshed_at"] == end.isoformat()
    wus.ENV_PROFILE_REFRESH_STATE.unlink()
    assert wus._environment_profile_summary()["refreshed_at"] == profile["timestamp_utc"]
