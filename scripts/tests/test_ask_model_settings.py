"""Ask Model assignments use the saved local connection without becoming investigation roles."""
from dataclasses import replace
import json

import pytest

from inference_nodes import InferenceNode, NodeRegistry
from scripts import ask_model_settings as settings
from scripts import runtime_config as runtime
from scripts.model_provider_config import ROLE_ALIASES


@pytest.fixture
def deployment(tmp_path, monkeypatch):
    registry = NodeRegistry(tmp_path / "nodes.json", tmp_path / "secrets.json")
    nodes = [InferenceNode("first", "First", True, "http://127.0.0.1:11434", model_ids=("other:1",)),
             InferenceNode("second", "Jupiter", True, "http://192.168.2.2:11434", model_ids=("winner:1",)),
             InferenceNode("remote", "Internet", True, "https://1.1.1.1", model_ids=("remote:1",))]
    registry.save(nodes)
    default_path = tmp_path / "default.json"
    default_path.write_text(json.dumps({"model_id": "winner:1"}))
    monkeypatch.setattr(settings, "DEFAULT_PATH", default_path)
    monkeypatch.setattr(runtime, "UI_ENV_PATH", tmp_path / "ui.env")
    monkeypatch.setattr(settings, "NodeRegistry", lambda: registry)
    monkeypatch.setattr(settings, "_default_cache", {})
    monkeypatch.setattr(settings, "discover_connection", lambda conn, **opts: {
        "status": "pass", "models": list(registry.get(conn["connection_id"]).model_ids)})
    monkeypatch.delenv(settings.ASSIGNMENT_KEY, raising=False)
    return registry, nodes


def test_default_uses_installed_winner_without_editing_settings_or_roles(deployment):
    ask = settings.resolve_ask_model()
    assert (ask["connection_id"], ask["model"]) == ("second", "winner:1")
    assert settings.assignment_view()["local_connections"] == ["first", "second"]
    assert len(set(ROLE_ALIASES.values())) == 12
    assert not runtime.UI_ENV_PATH.exists()


def test_stale_manual_list_and_unlisted_winner_use_actual_inventory_then_cache(deployment, monkeypatch):
    registry, nodes = deployment
    registry.save([replace(nodes[0], model_ids=("winner:1",)), replace(nodes[1], model_ids=()), nodes[2]])
    checked = []
    def discover(conn, **_options):
        checked.append(conn["connection_id"])
        return {"status":"pass", "models":["winner:1"] if conn["connection_id"] == "second" else []}
    monkeypatch.setattr(settings, "discover_connection", discover)
    assert settings.assignment_view()["connection_id"] == "second"
    assert settings.resolve_ask_model()["connection_id"] == "second"
    assert checked == ["first", "second"]
    runtime.write_env_file({settings.ASSIGNMENT_KEY: json.dumps({"connection_id":"first","model_id":"other:1"})},
                           runtime.UI_ENV_PATH)
    assert settings.resolve_ask_model()["connection_id"] == "first"
    assert checked == ["first", "second"]


def test_operator_override_persists_after_reload_and_default_upgrade(deployment, monkeypatch):
    registry, nodes = deployment
    pair = {"connection_id": "first", "model_id": "other:1"}
    monkeypatch.setattr(settings, "discover_connection", lambda conn: {"status":"pass","models":["other:1"]})
    runtime.write_env_file({settings.ASSIGNMENT_KEY:settings.assignment_update(pair)},runtime.UI_ENV_PATH)
    settings.DEFAULT_PATH.write_text(json.dumps({"model_id": "new-release"}))
    monkeypatch.setenv(settings.ASSIGNMENT_KEY, json.dumps({"connection_id":"second","model_id":"stale"}))
    assert settings.resolve_ask_model()["model"] == "other:1"
    registry.save([replace(nodes[0], enabled=False), *nodes[1:]])
    assert settings.assignment_view()["model_id"] == "other:1"
    with pytest.raises(ValueError, match="other:1 is unavailable"):
        settings.resolve_ask_model()


@pytest.mark.parametrize("cid,model", [("remote","remote:1"),("first","relay:cloud"),("first","missing:1"),("absent","other:1")])
def test_only_verified_installed_models_on_saved_local_connections(deployment, monkeypatch, cid, model):
    monkeypatch.setattr(settings,"discover_connection",lambda conn: {"status":"pass","models":["other:1"]})
    with pytest.raises(ValueError):
        settings.assignment_update({"connection_id":cid,"model_id":model})
    assert not runtime.UI_ENV_PATH.exists()
