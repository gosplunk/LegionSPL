"""Profile publication must distinguish missing permission from a genuine empty window."""
import json
from pathlib import Path
import sys

import pytest

import build_environment_profile as build


def envelope(rows, **overrides):
    return {"structured": {"results": rows, "truncated": False, "total_rows": len(rows), **overrides}}


@pytest.fixture
def job(tmp_path, monkeypatch):
    latest = tmp_path / "profile.json"
    history = tmp_path / "history"
    monkeypatch.setattr(sys, "argv", ["build", "--out", str(latest), "--snapshot", "--snapshot-dir", str(history)])
    monkeypatch.setattr(build, "run_splunk_query_args", lambda *a, **kw: envelope([]))
    return latest, history


@pytest.mark.parametrize("catalog", [
    {}, {"structured": {}}, {"structured": {"results": []}},
    envelope([{"foo": "no name"}]), envelope([], total_rows=1),
    envelope([], truncated=True), {"structured": {"error": "denied"}},
])
def test_bad_initial_response_cannot_replace_last_verified_profile(job, monkeypatch, catalog):
    latest, history = job
    latest.write_text('{"prior": true}')
    monkeypatch.setattr(build, "run_splunk_get_indexes", lambda: catalog)
    with pytest.raises(RuntimeError, match="confirm the index catalog"):
        build.main()
    assert latest.read_text() == '{"prior": true}'
    assert not history.exists()


def test_all_metadata_queries_denied_are_not_empty_or_ready(job, monkeypatch, capsys):
    latest, history = job
    latest.write_text('{"prior": true}')
    monkeypatch.setattr(build, "run_splunk_get_indexes", lambda: envelope([{"title": "a"}, {"title": "a"}]))
    def denied(args):
        raise RuntimeError("untrusted connector error detail")
    monkeypatch.setattr(build, "run_splunk_get_metadata", denied)
    with pytest.raises(RuntimeError, match="no source inventory could be verified"):
        build.main()
    assert "untrusted connector error detail" not in capsys.readouterr().out
    assert latest.read_text() == '{"prior": true}'
    assert not history.exists()


@pytest.mark.parametrize(("indexes", "expected_count"), [([], 0), ([{"title":"quiet"}], 1)])
def test_explicit_successful_empty_inventory_is_published(job, monkeypatch, indexes, expected_count):
    latest, history = job
    monkeypatch.setattr(build, "run_splunk_get_indexes", lambda: envelope(indexes))
    monkeypatch.setattr(build, "run_splunk_get_metadata", lambda args: envelope([]))
    assert build.main() == 0
    profile = json.loads(latest.read_text())
    coverage = profile["discovery_coverage"]
    assert coverage == dict(status="empty", indexes_listed=expected_count, indexes_inspected=expected_count,
                            indexes_failed=0, truncated=False, field_sources_failed=0)
    assert json.loads(next(history.glob("*.json")).read_text()) == profile


def test_partial_sources_stay_visible_with_their_coverage(job, monkeypatch):
    latest, _ = job
    monkeypatch.setattr(build, "run_splunk_get_indexes", lambda: envelope([{"title": "good"}, {"title": "bad"}]))
    monkeypatch.setattr(build, "run_splunk_get_metadata", lambda a:
        envelope([{"sourcetype":"readings"}], truncated=True) if a["index"] == "good" else {"structured": {}})
    assert build.main() == 0
    p = json.loads(latest.read_text())
    assert p["discovery_coverage"] == dict(status="partial", indexes_listed=2, indexes_inspected=1,
                                           indexes_failed=1, truncated=True, field_sources_failed=0)
    assert p["sourcetype_to_indexes"] == {"readings": ["good"]}


@pytest.mark.parametrize("malformed", [False, True])
def test_field_probe_unverified_marks_the_profile_partial(job, monkeypatch, malformed):
    latest, _ = job
    monkeypatch.setattr(build, "run_splunk_get_indexes", lambda: envelope([{"title": "plant"}]))
    monkeypatch.setattr(build, "run_splunk_get_metadata", lambda a: envelope([{"sourcetype":"readings"}]))
    def queries(args, *, intent, **kwargs):
        if "field_inventory" in intent:
            if malformed:
                return {"structured": {}}
            raise RuntimeError("denied")
        return envelope([])
    monkeypatch.setattr(build, "run_splunk_query_args", queries)
    assert build.main() == 0
    coverage = json.loads(latest.read_text())["discovery_coverage"]
    assert (coverage["status"], coverage["indexes_inspected"], coverage["field_sources_failed"]) == ("partial", 1, 1)


def test_interrupted_snapshot_write_preserves_previous_bytes(tmp_path, monkeypatch):
    latest = tmp_path / "profile.json"
    latest.write_text("old bytes")
    def interrupted(obj, file, **options):
        file.write("incomplete")
        raise OSError("storage full")
    monkeypatch.setattr(build.json, "dump", interrupted)
    with pytest.raises(OSError, match="storage full"):
        build._publish_profile(latest, {"new": True})
    assert latest.read_text() == "old bytes"
    assert list(tmp_path.iterdir()) == [latest]


def test_recovered_index_clears_previous_error():
    previous = [{"index": "reading", "error": "previous discovery failed"}]
    fresh = [{"index": "reading", "sourcetypes": ["sensor"]}]
    assert build._merge_rows(previous, fresh)[0]["error"] == ""
