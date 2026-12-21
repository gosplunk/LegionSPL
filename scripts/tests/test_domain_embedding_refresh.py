"""Local-only checks for refreshing the customer domain ranking snapshot."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

import build_domain_embedding_index as builder
import domain_embedding_retrieval as retrieval


def profile(names):
    return {"indexes": [{"index": "alpha", "sourcetypes": names}],
            "sourcetype_to_indexes": {name: ["alpha"] for name in names}}


def test_incremental_refresh_deletes_scoped_out_records_and_rotates_encoder(tmp_path):
    path = tmp_path / "index.json"
    source = profile(["auth", "events"])
    with patch.object(builder, "load_environment_profile", return_value=source), \
            patch.object(builder, "observed_model_digest", return_value="a" * 64) as digest, \
            patch("spl_embedding_rag.embed_texts", side_effect=lambda texts, **kw: [[1, 0] for _ in texts]) as encode:
        result, generated = builder.refresh("profile", path, "local", False)
        assert generated == 2 and result["embedded_count"] == 2
        original_inode = path.stat().st_ino
        _, generated = builder.refresh("profile", path, "local", False)
        assert generated == 0 and encode.call_count == 1 and path.stat().st_ino == original_inode
        source.update(profile(["events", "http"]))
        result, generated = builder.refresh("profile", path, "local", False)
        assert generated == 1 and [d["sourcetype"] for d in result["documents"]] == ["events", "http"]
        assert len(encode.call_args.args[0]) == 1
        digest.return_value = "b" * 64
        result, generated = builder.refresh("profile", path, "local", False)
        assert generated == 2 and result["model_digest"] == "b" * 64
        source.update(profile([]))
        assert builder.refresh("profile", path, "local", False)[0]["documents"] == []


def test_reader_sees_atomic_replacement_without_cache_clear(tmp_path):
    path = tmp_path / "index.json"
    assert not retrieval.domain_index_available(path=path)
    builder._write_snapshot(path, {"documents": [{"embedding": [1.0], "source": "local"}]})
    assert retrieval.domain_index_available(path=path)
    builder._write_snapshot(path, {"documents": [{"embedding": [0.0, 1.0], "source": "local"}]})
    assert retrieval.load_domain_index(path=path)["documents"][0]["embedding"] == [0.0, 1.0]


def test_partial_wrong_width_and_digest_drift_do_not_replace_last_valid(tmp_path):
    path = tmp_path / "index.json"
    snapshot = {"model": "prior", "documents": []}
    builder._write_snapshot(path, snapshot)
    before = path.read_bytes()
    with patch.object(builder, "load_environment_profile", return_value=profile(["auth", "events"])), \
            patch.object(builder, "observed_model_digest", return_value="a" * 64) as digest, \
            patch("spl_embedding_rag.embed_texts") as encode:
        for partial in ([[1]], [[1], []], [[float("nan")], [1]], [[1, 0], [1]]):
            encode.return_value = partial
            with pytest.raises(ValueError):
                builder.refresh("profile", path, "local", False)
            assert path.read_bytes() == before
        digest.side_effect = ["a" * 64, "b" * 64]
        encode.return_value = [[1], [1]]
        with pytest.raises(ValueError, match="changed"):
            builder.refresh("profile", path, "local", False)
        assert path.read_bytes() == before
        with patch.object(builder, "load_environment_profile", return_value={}):
            with pytest.raises(ValueError, match="index list"):
                builder.refresh("bad-profile", path, "local", True)
            assert path.read_bytes() == before


def test_scoped_text_eligibility_and_changed_model_checked_before_queries(tmp_path):
    path = tmp_path / "index.json"
    current = profile(["events"])
    docs = retrieval.build_domain_documents(current)
    docs += retrieval.build_domain_documents(profile(["private"]))
    for doc in docs:
        doc["embedding"] = [1.0]
    builder._write_snapshot(path, {"model": "local", "model_digest": "a" * 64, "documents": docs})
    with patch.object(retrieval, "observed_model_digest", return_value="a" * 64) as digest, \
            patch("spl_embedding_rag.embed_query", return_value=[1]) as encode:
        assert retrieval.retrieve_domain_scores("activity", path=path, profile=current) == {"alpha::events": 1}
        current["sourcetype_semantics"] = {"events": {"description": "changed semantics"}}
        assert not retrieval.retrieve_domain_scores("activity", path=path, profile=current)
        current.pop("sourcetype_semantics")
        digest.return_value = "b" * 64
        assert not retrieval.retrieve_domain_scores("activity", path=path, profile=current)
        assert encode.call_count == 1


def test_dry_run_and_metadata_fallback_are_offline(tmp_path):
    path, prof = tmp_path / "index.json", tmp_path / "profile.json"
    prof.write_text(json.dumps(profile(["events"])))
    args = ["builder", "--out", str(path), "--profile-path", str(prof)]
    with patch("spl_embedding_rag.embed_texts") as embed, patch.object(builder, "observed_model_digest") as digest:
        with patch("sys.argv", args + ["--dry-run"]):
            assert builder.main() == 0
        assert not path.exists()
        with patch("sys.argv", args + ["--skip-embed"]):
            assert builder.main() == 0
        assert json.loads(path.read_text())["embedded_count"] == 0
        assert not retrieval.domain_index_available(path=path)
        embed.assert_not_called()
        digest.assert_not_called()


def test_concurrent_builders_encode_each_document_once(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    path = tmp_path / "index.json"
    entered, release = Event(), Event()

    def slow_encode(texts, **kwargs):
        entered.set()
        assert release.wait(4)
        return [[1] for _ in texts]

    with patch.object(builder, "load_environment_profile", return_value=profile(["auth"])), \
            patch.object(builder, "observed_model_digest", return_value="c" * 64), \
            patch("spl_embedding_rag.embed_texts", side_effect=slow_encode) as encode, \
            ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(builder.refresh, "profile", path, "local", False)
        assert entered.wait(4)
        second = pool.submit(builder.refresh, "profile", path, "local", False)
        release.set()
        assert [f.result()[1] for f in (first, second)] == [1, 0]
        assert encode.call_count == 1


def test_ineligible_source_and_semantics_stay_out():
    doc = profile(["events", "testfeed"])
    doc["indexes"].append({"index": "lab", "sourcetypes": ["auth"], "kind": "gold_oracle"})
    doc["sourcetype_semantics"] = {"testfeed": {"metadata": {"kind": "gold_oracle"}}}
    assert [d["sourcetype"] for d in retrieval.build_domain_documents(doc)] == ["events"]


def test_cli_with_local_ollama_protocol_reuses_changes_and_rejects_bad_digest(tmp_path):
    import os
    import subprocess
    import sys
    from threading import Thread
    from http.server import BaseHTTPRequestHandler, HTTPServer

    calls = []
    state = {"digest": "a" * 64}

    class LocalEncoder(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, data):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def do_GET(self):
            assert self.path == "/api/tags"
            self.reply({"models": [{"name": "local:latest", "digest": state["digest"]}]})

        def do_POST(self):
            assert self.path == "/api/embeddings"
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert request["model"] == "local"
            calls.append(request["prompt"])
            self.reply({"embedding": [1.0, 0.0]})

    script = Path(builder.__file__).resolve()
    profile_file = tmp_path / "environment.json"
    index_file = tmp_path / "index.json"

    with HTTPServer(("127.0.0.1", 0), LocalEncoder) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            env = {**os.environ, "OLLAMA_HOST": f"http://127.0.0.1:{server.server_port}",
                   "PYTHONPATH": os.pathsep.join((str(script.parents[1]), str(script.parent)))}
            command = [sys.executable, str(script), "--out", str(index_file),
                       "--profile-path", str(profile_file), "--model", "local"]
            for names, generated in ((["a", "b"], 2), (["a", "b"], 0), (["b", "c"], 1)):
                profile_file.write_text(json.dumps(profile(names)))
                result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=20)
                assert result.returncode == 0, result.stderr
                assert f"generated={generated}" in result.stdout
            assert len(calls) == 3
            assert {r["sourcetype"] for r in json.loads(index_file.read_text())["documents"]} == {"b", "c"}
            prior = index_file.read_bytes()
            state["digest"] = "partial"
            result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=20)
            assert result.returncode == 1 and len(calls) == 3
            assert index_file.read_bytes() == prior
        finally:
            server.shutdown()
            worker.join()


def test_scheduled_make_offline_keeps_prior_snapshot_and_bootstraps_if_absent(tmp_path):
    import os
    import shutil
    import subprocess
    import sys
    import socket

    if shutil.which("make") is None:
        pytest.skip("GNU make is not installed")
    index_file, prof = tmp_path / "index.json", tmp_path / "profile.json"
    prof.write_text(json.dumps(profile(["fresh"])))
    old = {"model": "local", "model_digest": "a" * 64,
           "documents": [{"index": "alpha", "sourcetype": "old", "text": "old", "embedding": [1.0]}]}
    index_file.write_text(json.dumps(old))
    prior = index_file.read_bytes()
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))  # Reserved local port without a listening encoder.
        env = {**os.environ, "OLLAMA_HOST": f"http://127.0.0.1:{unused.getsockname()[1]}",
               "SPL_DOMAIN_EMBEDDING_INDEX_PATH": str(index_file),
               "AGTSMITH_ENVIRONMENT_PROFILE_PATH": str(prof)}
        cmd = ["make", "--no-print-directory", "spl-domain-embedding-index-build", f"PYTHON_BIN={sys.executable}"]
        config = dict(cwd=Path(builder.__file__).resolve().parents[1], env=env, capture_output=True,
                      timeout=20, text=True)
        retained = subprocess.run(cmd, **config)
        assert retained.returncode == 0, retained.stderr
        assert "Retained prior embedding snapshot" in retained.stderr and index_file.read_bytes() == prior
        index_file.unlink()
        initial = subprocess.run(cmd, **config)
        assert initial.returncode == 0, initial.stderr
        assert "Publishing domain metadata without embeddings" in initial.stderr
        metadata = json.loads(index_file.read_text())
        assert metadata["embedded_count"] == 0
        assert [d["sourcetype"] for d in metadata["documents"]] == ["fresh"]
        # Source ingestion failures, as distinct from encoder outages, remain failures.
        before = index_file.read_bytes()
        prof.write_text("not json")
        assert subprocess.run(cmd, **config).returncode != 0
        assert index_file.read_bytes() == before


def test_embedding_route_uses_enabled_local_runner_and_preserves_explicit_override(monkeypatch):
    from types import SimpleNamespace
    from spl_embedding_rag import embedding_endpoint
    from inference_nodes import NodeRegistry
    def node(url, enabled=True, provider="ollama"):
        return SimpleNamespace(endpoint=url, enabled=enabled, provider_type=provider)
    nodes = [node("http://other-provider", provider="openai_compatible"), node("http://disabled-node", False),
             node("http://primary-ollama")]
    monkeypatch.setattr(NodeRegistry, "list", lambda self: nodes)
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    assert embedding_endpoint() == nodes[2].endpoint
    nodes.append(node("http://second-ollama"))
    assert embedding_endpoint() == ""  # The designated primary is non-Ollama, and neither runner is unique.
    nodes.insert(0, nodes.pop(2))
    assert embedding_endpoint() == "http://primary-ollama"  # Existing registry.primary() order.
    nodes[:] = [node("http://other-provider", provider="openai_compatible"), node("http://disabled-node", False),
                node("http://primary-ollama")]
    monkeypatch.setenv("OLLAMA_HOST", "http://dedicated-embedder/")
    assert embedding_endpoint() == "http://dedicated-embedder"
    monkeypatch.setenv("OLLAMA_HOST", "http://disabled-node")
    assert embedding_endpoint() == ""
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    nodes.pop()
    assert embedding_endpoint() == ""
    nodes.clear()
    assert embedding_endpoint() == ""


def test_model_digest_and_vector_query_share_one_resolved_route(tmp_path):
    import spl_embedding_rag
    path = tmp_path / "index.json"
    builder._write_snapshot(path, {"model": "nomic", "model_digest": "a" * 64,
                                   "documents": [{"index": "a", "sourcetype": "b", "embedding": [1]}]})
    with patch.object(spl_embedding_rag, "embedding_endpoint", return_value="http://primary-ollama") as resolve, \
            patch.object(retrieval, "observed_model_digest", return_value="a" * 64) as digest, \
            patch.object(spl_embedding_rag, "embed_query", return_value=[1]) as encode:
        assert retrieval.retrieve_domain_scores("question", path=path) == {"a::b": 1.0}
        resolve.assert_called_once()
        assert digest.call_args.kwargs["endpoint"] == encode.call_args.kwargs["endpoint"] == "http://primary-ollama"
