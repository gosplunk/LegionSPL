#!/usr/bin/env python3
from __future__ import annotations

import unittest
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import ollama_client
from inference_tasks import InferenceTaskTracker
from scripts.tests.inference_capability_fixtures import declared_ollama_capabilities


class _Response:
    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return {
            "message": {"content": '{"ok":true}', "thinking": "private reasoning"},
            "done": True,
            "done_reason": "stop",
            "prompt_eval_count": 120,
            "eval_count": 15,
            "total_duration": 25_000_000,
            "load_duration": 2_000_000,
            "prompt_eval_duration": 8_000_000,
            "eval_duration": 12_000_000,
        }


class _Client:
    last_payload: dict | None = None

    def __init__(self, *args, **kwargs) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args) -> None:
        return None

    def post(self, *args, **kwargs) -> _Response:
        type(self).last_payload = kwargs.get("json")
        return _Response()


class OllamaPromptTelemetryTests(unittest.TestCase):
    def setUp(self) -> None:
        # The response boundary tests use declared model capabilities rather
        # than contacting a configured runner while mocking only /api/chat.
        capabilities = declared_ollama_capabilities(shared_budget=False)
        resolver = mock.patch('scripts.inference_capabilities.resolve_capabilities', return_value=capabilities)
        resolver.start()
        self.addCleanup(resolver.stop)

    def test_observed_thinking_is_distinct_from_requested_disabled_control(self) -> None:
        from copy import deepcopy
        body = _Response().json()
        observation = ollama_client.thinking_observation(body, 'disabled')
        self.assertEqual(observation['thinking_control_observation'], 'contradicted_by_returned_thinking')
        self.assertTrue(observation['thinking_channel_present'])
        self.assertNotIn('private reasoning', str(observation))
        without = deepcopy(body); without['message'].pop('thinking')
        self.assertEqual(ollama_client.thinking_observation(without, 'disabled')['thinking_control_observation'],
                         'not_contradicted_by_response')
        without['message']['content'] = '<think>reason</think>{"ok":true}'
        self.assertTrue(ollama_client.thinking_observation(without, 'disabled')['inline_thinking_present'])
        without['message']['content'] = '{"literal":"<think> is data"}'
        self.assertFalse(ollama_client.thinking_observation(without, 'disabled')['thinking_present'])

    def test_budget_failure_retains_observed_thinking_control_violation(self) -> None:
        body = _Response().json(); body.update(done_reason='length', eval_count=1024)
        tracker = InferenceTaskTracker()
        node = SimpleNamespace(id='node-a', ollama_url='http://ollama:11434')
        registry = mock.Mock(); registry.primary.return_value = node; registry.list.return_value = [node]
        with mock.patch.object(ollama_client, 'TASK_TRACKER', tracker), mock.patch.object(
                ollama_client, 'NodeRegistry', return_value=registry), mock.patch.object(
                ollama_client.httpx, 'Client', _Client), mock.patch.object(_Response, 'json', return_value=body):
            with self.assertRaisesRegex(ollama_client.OllamaResponseError, 'output_budget_exhausted'):
                ollama_client.call_ollama_json(model='offline', system_prompt='system', user_payload={},
                                             host=node.ollama_url, thinking_control='disabled')
        record = tracker.snapshot()['recent'][0]
        self.assertFalse(record['success'])
        self.assertEqual(record['metrics']['thinking_control_observation'], 'contradicted_by_returned_thinking')
        self.assertEqual(record['metrics']['eval_count'], 1024)

    def test_persisted_role_thinking_controls_reach_post_and_terminal_provenance(self) -> None:
        import scripts.runtime_config as runtime
        with tempfile.TemporaryDirectory() as directory:
            settings = Path(directory) / "ui.env"
            settings.write_text("OLLAMA_WRITER_THINKING_CONTROL=disabled\nOLLAMA_REPAIR_THINKING_CONTROL=disabled\n")
            tracker = InferenceTaskTracker()
            node = SimpleNamespace(id="node-a", ollama_url="http://ollama:11434")
            registry = mock.Mock(); registry.primary.return_value = node; registry.list.return_value = [node]
            with mock.patch.object(runtime, "UI_ENV_PATH", settings), mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
                ollama_client, "TASK_TRACKER", tracker
            ), mock.patch.object(ollama_client, "NodeRegistry", return_value=registry), mock.patch.object(ollama_client.httpx, "Client", _Client):
                for role in ("writer", "repair", "planner", "final_summary"):
                    result = ollama_client.call_ollama_json(model="same-local-model", system_prompt="system", user_payload={}, call_role=role, host=node.ollama_url)
                    expected = "disabled" if role in {"writer", "repair"} else "default"
                    self.assertEqual(result["_ollama_thinking_control"], expected)
                    self.assertEqual(result["_ollama_thinking_control_source"], f"OLLAMA_{role.upper()}_THINKING_CONTROL")
                    if expected == "disabled": self.assertIs(_Client.last_payload["think"], False)
                    else: self.assertNotIn("think", _Client.last_payload)
                    self.assertEqual(tracker.snapshot()["recent"][0]["metrics"]["thinking_control"], expected)
                explicit = ollama_client.call_ollama_json(model="same-local-model", system_prompt="system", user_payload={}, call_role="writer", thinking_control="default", host=node.ollama_url)
                self.assertNotIn("think", _Client.last_payload)
                self.assertEqual(explicit["_ollama_thinking_control_source"], "explicit")
                with mock.patch.dict(os.environ, {"OLLAMA_WRITER_THINKING_CONTROL": "enabled"}):
                    ollama_client.call_ollama_json(model="same-local-model", system_prompt="system", user_payload={}, call_role="writer", host=node.ollama_url)
                    self.assertIs(_Client.last_payload["think"], True)

    def test_invalid_persisted_thinking_control_never_dispatches(self) -> None:
        with mock.patch.dict(os.environ, {"OLLAMA_WRITER_THINKING_CONTROL": "sometimes"}), mock.patch.object(ollama_client.httpx, "Client") as client:
            with self.assertRaisesRegex(ValueError, "invalid_thinking_control"):
                ollama_client.call_ollama_json(model="local-model", system_prompt="system", user_payload={}, call_role="writer")
        client.assert_not_called()

    def test_backend_rejecting_thinking_is_recorded_without_retry_or_substitution(self) -> None:
        tracker = InferenceTaskTracker()
        node = SimpleNamespace(id="node-a", ollama_url="http://ollama:11434")
        registry = mock.Mock(); registry.primary.return_value = node; registry.list.return_value = [node]
        request = ollama_client.httpx.Request("POST", node.ollama_url + "/api/chat")
        error = ollama_client.httpx.HTTPStatusError("unsupported thinking control", request=request, response=ollama_client.httpx.Response(400, request=request))
        with mock.patch.dict(os.environ, {"OLLAMA_WRITER_THINKING_CONTROL": "disabled"}), mock.patch.object(
            ollama_client, "TASK_TRACKER", tracker
        ), mock.patch.object(ollama_client, "NodeRegistry", return_value=registry), mock.patch.object(
            ollama_client.httpx, "Client", _Client
        ), mock.patch.object(_Response, "raise_for_status", side_effect=error) as raised:
            with self.assertRaises(ollama_client.httpx.HTTPStatusError):
                ollama_client.call_ollama_json(model="same-local-model", system_prompt="system", user_payload={}, call_role="writer", host=node.ollama_url)
        self.assertEqual(raised.call_count, 1)
        record = tracker.snapshot()["recent"][0]
        self.assertFalse(record["success"])
        self.assertEqual(record["model"], "same-local-model")
        self.assertEqual(record["metrics"]["thinking_control"], "disabled")
        self.assertIn("HTTPStatusError", record["error"])

    def test_persisted_generation_settings_reach_actual_request_and_telemetry(self) -> None:
        import scripts.runtime_config as runtime
        with tempfile.TemporaryDirectory() as directory:
            settings = Path(directory) / "ui.env"
            settings.write_text("OLLAMA_NUM_CTX=16384\nOLLAMA_NUM_PREDICT=2048\nOLLAMA_WRITER_NUM_PREDICT=4096\nOLLAMA_STRUCTURED_TEMPERATURE=0.25\nOLLAMA_STRUCTURED_SEED=29\n")
            tracker = InferenceTaskTracker()
            node = SimpleNamespace(id="node-a", ollama_url="http://ollama:11434")
            registry = mock.Mock()
            registry.primary.return_value = node
            registry.list.return_value = [node]
            with mock.patch.object(runtime, "UI_ENV_PATH", settings), mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
                ollama_client, "TASK_TRACKER", tracker
            ), mock.patch.object(ollama_client, "NodeRegistry", return_value=registry), mock.patch.object(ollama_client.httpx, "Client", _Client):
                ollama_client.call_ollama_json(model="writer", system_prompt="system", user_payload={}, call_role="writer", host=node.ollama_url)
                expected = {"num_ctx": 16384, "num_predict": 4096, "temperature": 0.25, "seed": 29}
                self.assertEqual(_Client.last_payload["options"], expected)
                self.assertEqual(tracker.snapshot()["recent"][0]["metrics"]["generation_options"], expected)
                with mock.patch.dict(os.environ, {"OLLAMA_WRITER_NUM_PREDICT": "8192", "OLLAMA_STRUCTURED_SEED": "31"}):
                    overridden = ollama_client.bounded_generation_options("writer")
                    self.assertEqual(overridden["num_predict"], 8192)
                    self.assertEqual(overridden["seed"], 31)
                self.assertEqual(ollama_client.bounded_generation_options("peer_reviewer")["num_predict"], 2048)

    def test_inline_reasoning_draft_is_not_returned_as_final_json(self) -> None:
        for opening, closing in (("<think>", "</think>"), ("[THINK]", "[/THINK]")):
            with self.subTest(opening=opening):
                answer = ollama_client.extract_json_object(
                    opening + '{"query":"draft"}' + closing + '{"query":"final"}'
                )
                self.assertEqual(answer["query"], "final")
                with self.assertRaisesRegex(ValueError, "incomplete_reasoning"):
                    ollama_client.extract_json_object(opening + '{"query":"draft"}')

    def test_array_contract_is_not_silently_reduced_to_first_candidate(self) -> None:
        with self.assertRaisesRegex(ValueError, "expected_json_object_received_array"):
            ollama_client.extract_json_object('[{"query":"first"},{"query":"second"}]')

    def test_generation_queue_is_bounded_and_never_submits_duplicate_request(self) -> None:
        with ollama_client.serialized_ollama_request("http://busy", 0.5):
            with self.assertRaises(ollama_client.httpx.PoolTimeout):
                with ollama_client.serialized_ollama_request("http://busy", 0.01):
                    self.fail("second request entered an occupied generation slot")
        with ollama_client.serialized_ollama_request("http://busy", 0.1):
            pass

    def test_unscoped_release_never_unloads_another_jobs_models(self) -> None:
        with mock.patch.object(ollama_client, "list_loaded_ollama_models") as listing, mock.patch.object(
            ollama_client.httpx, "Client"
        ) as client:
            ollama_client.release_ollama_vram(host="http://shared:11434")
        listing.assert_not_called()
        client.assert_not_called()

    def test_failure_retains_terminal_usage_without_reasoning_content(self) -> None:
        cases = [
            ({"done": False}, "incomplete_ollama_response"),
            ({"done_reason": "length"}, "ollama_output_budget_exhausted"),
            ({"message": {"content": "broken JSON", "thinking": "secret draft"}}, "json_object_not_found"),
        ]
        original = _Response().json()
        for override, error in cases:
            with self.subTest(error=error):
                tracker = InferenceTaskTracker()
                node = SimpleNamespace(id="node-a", ollama_url="http://ollama:11434")
                registry = mock.Mock()
                registry.primary.return_value = node
                registry.list.return_value = [node]
                with mock.patch.object(ollama_client, "TASK_TRACKER", tracker), mock.patch.object(
                    ollama_client, "NodeRegistry", return_value=registry
                ), mock.patch.object(ollama_client.httpx, "Client", _Client), mock.patch.object(
                    _Response, "json", return_value={**original, **override}
                ):
                    with self.assertRaisesRegex(ValueError, error):
                        ollama_client.call_ollama_json(model="local-model", system_prompt="system", user_payload={})
                snapshot = tracker.snapshot()
                self.assertFalse(snapshot["active"])
                record = snapshot["recent"][0]
                self.assertFalse(record["success"])
                self.assertEqual(record["metrics"]["eval_count"], 15)
                self.assertEqual(record["metrics"]["done_reason"], override.get("done_reason", "stop"))
                self.assertNotIn("secret draft", str(record))

    def test_bounded_preview_has_exact_full_output_identity_and_retains_parsed_object(self) -> None:
        import hashlib
        import json
        content = json.dumps({"query": "search index=main", "explanation": "é" * 2000}, ensure_ascii=False)
        tracker = InferenceTaskTracker()
        node = SimpleNamespace(id="node-a", ollama_url="http://ollama:11434")
        registry = mock.Mock(); registry.primary.return_value = node; registry.list.return_value = [node]
        body = {**_Response().json(), "message": {"content": content, "thinking": "private reasoning"}}
        with mock.patch.object(ollama_client, "TASK_TRACKER", tracker), mock.patch.object(
            ollama_client, "NodeRegistry", return_value=registry
        ), mock.patch.object(ollama_client.httpx, "Client", _Client), mock.patch.object(_Response, "json", return_value=body):
            result = ollama_client.call_ollama_json(model="local", system_prompt="system", user_payload={}, raw_text_preview_limit=100)
        self.assertEqual(result["explanation"], "é" * 2000)
        self.assertEqual(result["_raw_text_preview"], content[:100])
        metadata = result["_raw_output_metadata"]
        self.assertEqual(metadata["response_content_sha256"], hashlib.sha256(content.encode()).hexdigest())
        self.assertEqual(metadata["response_content_character_count"], len(content))
        self.assertTrue(metadata["response_preview_truncated"])
        self.assertEqual(metadata["response_preview_character_count"], 100)
        self.assertEqual(metadata["response_preview_kind"], "reasoning_removed_final_content")
        self.assertEqual(tracker.snapshot()["recent"][0]["metrics"]["final_content_sha256"], metadata["final_content_sha256"])
        self.assertNotIn("private reasoning", str(tracker.snapshot()))

    def test_incomplete_and_budget_exhausted_outputs_keep_identity_before_validation(self) -> None:
        import hashlib
        content = '{"query":"unfinished'
        for terminal in ({"done": False}, {"done_reason": "length"}):
            with self.subTest(terminal=terminal):
                tracker = InferenceTaskTracker()
                node = SimpleNamespace(id="node-a", ollama_url="http://ollama:11434")
                registry = mock.Mock(); registry.primary.return_value = node; registry.list.return_value = [node]
                body = {**_Response().json(), **terminal, "message": {"content": content, "thinking": "private reasoning"}}
                with mock.patch.object(ollama_client, "TASK_TRACKER", tracker), mock.patch.object(
                    ollama_client, "NodeRegistry", return_value=registry
                ), mock.patch.object(ollama_client.httpx, "Client", _Client), mock.patch.object(_Response, "json", return_value=body):
                    with self.assertRaises(ValueError):
                        ollama_client.call_ollama_json(model="local", system_prompt="system", user_payload={})
                record = tracker.snapshot()["recent"][0]
                self.assertFalse(record["success"])
                self.assertEqual(record["metrics"]["response_content_sha256"], hashlib.sha256(content.encode()).hexdigest())
                self.assertEqual(record["metrics"]["response_content_character_count"], len(content))
                self.assertEqual(record["metrics"]["thinking_character_count"], len("private reasoning"))
                self.assertEqual(record["metrics"]["eval_count"], 15)
                self.assertNotIn("private reasoning", str(record))

    def test_thinking_control_is_top_level_and_default_is_omitted(self) -> None:
        base = dict(
            model="local-model",
            system_prompt="system",
            user_text="user",
            keep_alive=0,
            generation_options={"temperature": 0.0, "seed": 17},
        )
        disabled = ollama_client.build_ollama_chat_payload(**base, thinking_control="disabled")
        self.assertIs(disabled["think"], False)
        self.assertNotIn("think", disabled["options"])
        enabled = ollama_client.build_ollama_chat_payload(**base, thinking_control="enabled")
        self.assertIs(enabled["think"], True)
        default = ollama_client.build_ollama_chat_payload(**base)
        self.assertNotIn("think", default)
        self.assertNotIn("think", default["options"])

    def test_object_schema_reaches_backend_and_cannot_be_mutated_by_caller(self) -> None:
        schema = {"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]}
        base = dict(model="local-model", system_prompt="system", user_text="user", keep_alive=0)
        payload = ollama_client.build_ollama_chat_payload(**base, response_schema=schema)
        self.assertEqual(payload["format"], schema)
        schema["required"].append("changed")
        self.assertEqual(payload["format"]["required"], ["summary"])
        self.assertEqual(ollama_client.build_ollama_chat_payload(**base)["format"], {"type": "object"})
        with self.assertRaisesRegex(ValueError, "schema_must_be_object"):
            ollama_client.build_ollama_chat_payload(**base, response_schema={"type": "array"})

    def test_invalid_thinking_control_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid_thinking_control"):
            ollama_client.build_ollama_chat_payload(
                model="local-model", system_prompt="system", user_text="user",
                keep_alive=0, thinking_control="invalid",  # type: ignore[arg-type]
            )

    def test_json_call_records_usage_and_context_manifest_without_prompt_content(self) -> None:
        tracker = InferenceTaskTracker()
        node = SimpleNamespace(id="node-a", ollama_url="http://ollama:11434")
        registry = mock.Mock()
        registry.primary.return_value = node
        registry.list.return_value = [node]
        manifest = {"role": "planner", "total_chars": 900, "packet_hash": "abc123"}
        with mock.patch.object(ollama_client, "TASK_TRACKER", tracker), mock.patch.object(
            ollama_client, "NodeRegistry", return_value=registry
        ), mock.patch.object(ollama_client.httpx, "Client", _Client):
            result = ollama_client.call_ollama_json(
                model="local-model",
                system_prompt="system text that must not be logged",
                user_payload={"question": "analyst text that must not be logged"},
                host=node.ollama_url,
                call_role="planner",
                context_manifest=manifest,
            )
        self.assertEqual(result["_ollama_usage"]["prompt_eval_count"], 120)
        self.assertEqual(result["_ollama_usage"]["total_duration_ms"], 25.0)
        self.assertEqual(result["_ollama_generation_options"], {"temperature": 0.0, "seed": 17, "num_ctx": 16384, "num_predict": 2048})
        self.assertEqual(result["_ollama_thinking_control"], "default")
        self.assertEqual(
            result["_ollama_response_metadata"],
            {
                "done": True,
                "done_reason": "stop",
                "content_present": True,
                "thinking_present": True,
                "thinking_character_count": 17,
                "thinking_channel_present": True,
                "inline_thinking_present": False,
                "thinking_sha256": "2be21a13a27625e69f047fc5fc3571c3dd361e36addd3d94dba160b22b5d055c",
                "thinking_control_observation": "not_requested_disabled",
            },
        )
        self.assertNotIn("private reasoning", str(result))
        recent = tracker.snapshot()["recent"][0]
        self.assertEqual(recent["role"], "planner")
        self.assertEqual(recent["metrics"]["packet_hash"], "abc123")
        self.assertEqual(recent["metrics"]["eval_count"], 15)
        self.assertEqual(recent["metrics"]["generation_seed"], 17)
        self.assertNotIn("analyst text", str(recent))
        self.assertNotIn("system text", str(recent))
        self.assertEqual((_Client.last_payload or {})["options"]["temperature"], 0.0)
        self.assertEqual((_Client.last_payload or {})["options"]["seed"], 17)

    def test_json_call_serializes_disabled_thinking_at_top_level(self) -> None:
        tracker = InferenceTaskTracker()
        node = SimpleNamespace(id="node-a", ollama_url="http://ollama:11434")
        registry = mock.Mock()
        registry.primary.return_value = node
        registry.list.return_value = [node]
        with mock.patch.object(ollama_client, "TASK_TRACKER", tracker), mock.patch.object(
            ollama_client, "NodeRegistry", return_value=registry
        ), mock.patch.object(ollama_client.httpx, "Client", _Client):
            result = ollama_client.call_ollama_json(
                model="local-model", system_prompt="system", user_payload={"task": "writer"},
                host=node.ollama_url, thinking_control="disabled",
                generation_options={"num_ctx": 16_384, "num_predict": 4_096},
            )
        request = _Client.last_payload or {}
        self.assertIs(request["think"], False)
        self.assertNotIn("think", request["options"])
        self.assertEqual(request["options"]["num_ctx"], 16_384)
        self.assertEqual(request["options"]["num_predict"], 4_096)
        self.assertEqual(result["_ollama_thinking_control"], "disabled")


if __name__ == "__main__":
    unittest.main()
