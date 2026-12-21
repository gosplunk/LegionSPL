"""Capability/role fixtures; no configured runner is contacted by this suite."""
from __future__ import annotations

import copy
import json
import time
import unittest
from unittest.mock import patch

from scripts import inference_capabilities as caps


OLLAMA = {"connection_id": "lab-native", "provider": "ollama", "runner": "ollama",
          "endpoint": "http://fixture:11434", "verify_tls": True}
COMPATIBLE = {"connection_id": "lab-compatible", "provider": "openai_compatible",
              "runner": "configured-runner", "endpoint": "http://fixture:9000/v1", "verify_tls": True}
SCHEMA = {"type": "object", "properties": {"spl": {"type": "string"}},
          "required": ["spl"], "additionalProperties": False}


class CapabilityContractTests(unittest.TestCase):
    def setUp(self):
        caps.invalidate_capabilities()
        self.requests = []
        self.metadata = {"capabilities": ["completion", "thinking", "tools"],
                         "thinking": {"values": [False, True], "default": True},
                         "model_info": {"general.architecture": "fixture", "fixture.context_length": 32768}}
        self.artifact_digest = "sha256:fixture-artifact-1"
        self.requested_model = None

    def fetch(self, connection, path, **kwargs):
        self.requests.append((path, kwargs))
        if path == "/api/version":
            return {"version": "1.2.3"}
        if path == "/api/tags":
            return {"models": [{"name": self.requested_model, "digest": self.artifact_digest}]}
        self.requested_model = kwargs['payload']['model']
        return copy.deepcopy(self.metadata)

    def resolve(self, connection=None, model="organization/Model:exact", **kwargs):
        return caps.resolve_capabilities(connection or OLLAMA, model, fetch=self.fetch, overrides={}, **kwargs)

    def test_metadata_is_advertisement_not_verification(self):
        snapshot = self.resolve()
        self.assertEqual(snapshot["identity"]["runner_version"], "1.2.3")
        self.assertEqual(snapshot["identity"]["model_digest"], "sha256:fixture-artifact-1")
        self.assertEqual(snapshot["identity"]["model_digest_source"], "ollama_exact_tag_metadata")
        self.assertEqual(snapshot["reasoning_control"]["values"], [False, True])
        self.assertEqual(snapshot["reasoning_control"]["verified_values"], [])
        self.assertEqual(snapshot["limits"], {"context": 32768, "output": None})
        for key in ("json_schema", "json_mode", "tool_calling", "streaming"):
            self.assertTrue(snapshot["features"][key]["advertised"])
            self.assertIsNone(snapshot["features"][key]["verified"])
        self.assertIsNone(snapshot["features"]["cancellation"]["supported"])

    def test_writer_uses_schema_and_supported_reasoning_budget_control(self):
        settings = caps.select_role_settings(self.resolve(), "writer", response_schema=SCHEMA,
                                             generation_options={"num_predict": 2048, "num_ctx": 16384})
        self.assertEqual(settings["output_mode"], "schema")
        self.assertEqual(settings["request_parameters"], {"format": SCHEMA, "think": False})
        self.assertEqual(settings["thinking_control_source"], "writer_final_answer_budget")
        self.assertFalse(settings["requirements"]["reasoning_is_final_answer"])
        self.assertEqual(settings["generation_options"]["num_predict"], 2048)

    def test_relevance_peer_uses_available_reasoning_control_only(self):
        settings = caps.select_role_settings(self.resolve(), "security_relevance_peer", response_schema=SCHEMA)
        self.assertIs(settings["request_parameters"]["think"], False)
        self.metadata.pop("thinking")
        unknown = self.resolve(model="a-different-local-model")
        settings = caps.select_role_settings(unknown, "security_relevance_peer", response_schema=SCHEMA)
        self.assertNotIn("think", settings["request_parameters"])

    def test_policy_is_role_based_and_never_model_name_based(self):
        for model in ("anything", "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M", "different-family"):
            snapshot = self.resolve(model=model)
            for role in ("planner", "domain_knowledge", "regex_sme"):
                settings = caps.select_role_settings(snapshot, role, response_schema=SCHEMA)
                self.assertNotIn("think", settings["request_parameters"])
            for role in ("writer", "repair", "query_repair"):
                machine = caps.select_role_settings(snapshot, role, response_schema=SCHEMA)
                self.assertIs(machine["request_parameters"]["think"], False)

    def test_explicit_control_and_explicit_default_are_preserved(self):
        snapshot = self.resolve()
        enabled = caps.select_role_settings(snapshot, "writer", thinking_control="enabled")
        self.assertIs(enabled["request_parameters"]["think"], True)
        omitted = caps.select_role_settings(snapshot, "writer", automatic_reasoning=False)
        self.assertNotIn("think", omitted["request_parameters"])
        self.assertEqual(omitted["thinking_control_source"], "provider_default")

    def test_old_runner_thinking_capability_does_not_establish_controls(self):
        del self.metadata["thinking"]
        snapshot = self.resolve()
        self.assertEqual(snapshot["reasoning_control"]["values"], [])
        writer = caps.select_role_settings(snapshot, "writer", response_schema=SCHEMA)
        self.assertNotIn("think", writer["request_parameters"])
        with self.assertRaisesRegex(caps.CapabilityError, "reasoning_control_unsupported"):
            caps.select_role_settings(snapshot, "writer", thinking_control="disabled")

    def test_named_levels_do_not_pretend_to_allow_disabling(self):
        self.metadata["thinking"] = {"values": ["low", "medium", "high"], "default": "medium"}
        snapshot = self.resolve()
        self.assertNotIn("think", caps.select_role_settings(snapshot, "writer")["request_parameters"])
        self.assertEqual(caps.select_role_settings(snapshot, "writer", thinking_control="low")
                         ["request_parameters"]["think"], "low")
        with self.assertRaises(caps.CapabilityError):
            caps.select_role_settings(snapshot, "writer", thinking_control="disabled")

    def test_missing_metadata_limits_remain_unknown(self):
        self.metadata = {}
        snapshot = self.resolve()
        self.assertEqual(snapshot["limits"], {"context": None, "output": None})
        self.assertIsNone(snapshot["minimum_recovery_seconds"])
        self.assertEqual(snapshot["reasoning_control"]["values"], [])
        self.assertIsNone(snapshot["features"]["tool_calling"]["supported"])

    def test_metadata_errors_are_bounded_and_never_leak_provider_text(self):
        def failed(*args, **kwargs):
            raise ValueError("private-token private host details")
        snapshot = caps.resolve_capabilities(OLLAMA, "exact", fetch=failed, overrides={})
        self.assertEqual(snapshot["discovery_errors"], [{"path": "/api/version", "error": "ValueError"},
                                                       {"path": "/api/show", "error": "ValueError"},
                                                       {"path": "/api/tags", "error": "ValueError"}])
        self.assertNotIn("private-token", json.dumps(snapshot))
        self.assertIsNone(snapshot["limits"]["context"])

    def test_cancellation_during_discovery_propagates(self):
        from scripts.investigation_context import InvestigationCancelled
        def cancelled(*args, **kwargs):
            raise InvestigationCancelled("cancelled")
        with self.assertRaises(InvestigationCancelled):
            caps.resolve_capabilities(OLLAMA, "exact", fetch=cancelled, overrides={})

    def test_discovery_calls_share_one_deadline(self):
        start = time.monotonic()
        ticks = iter([start, start, start + 0.5, start + 0.5, start + 0.5])
        with patch.object(caps.time, "monotonic", side_effect=lambda: next(ticks, start + 0.5)):
            self.resolve(timeout=1.0)
        budgets = [kwargs["timeout"] for _, kwargs in self.requests]
        self.assertEqual(len(budgets), 3)
        self.assertGreater(budgets[0], budgets[1])
        self.assertLessEqual(budgets[2], budgets[1])
        self.assertLessEqual(max(budgets), 1.0)

    def test_compatible_unknown_capabilities_use_prompt_contract(self):
        snapshot = self.resolve(COMPATIBLE)
        self.assertEqual(self.requests, [])
        settings = caps.select_role_settings(snapshot, "writer", response_schema=SCHEMA)
        self.assertEqual(settings["output_mode"], "prompt")
        self.assertEqual(settings["request_parameters"], {})
        self.assertIsNone(snapshot["features"]["json_schema"]["supported"])

    def test_compatible_schema_reasoning_effort_override(self):
        override = {"json_schema": True, "shared_output_budget": True,
                    "reasoning_control": {"parameter": "reasoning_effort", "values": ["none", "low", "high"],
                                          "disable_value": "none"}}
        snapshot = caps.resolve_capabilities(COMPATIBLE, "arbitrary", fetch=self.fetch, overrides=override)
        settings = caps.select_role_settings(snapshot, "writer", response_schema=SCHEMA)
        self.assertEqual(settings["request_parameters"]["reasoning_effort"], "none")
        self.assertEqual(settings["request_parameters"]["response_format"]["type"], "json_schema")
        self.assertEqual(settings["request_parameters"]["response_format"]["json_schema"]["schema"], SCHEMA)
        self.assertEqual(caps.select_role_settings(snapshot, "writer", thinking_control="disabled")
                         ["request_parameters"]["reasoning_effort"], "none")

    def test_compatible_documented_template_control_is_nested(self):
        override = {"json_mode": True, "shared_output_budget": True,
                    "reasoning_control": {"parameter": "chat_template_kwargs.enable_thinking", "values": [False, True]}}
        snapshot = caps.resolve_capabilities(COMPATIBLE, "arbitrary", overrides=override)
        settings = caps.select_role_settings(snapshot, "writer", response_schema=SCHEMA)
        self.assertEqual(settings["request_parameters"], {"chat_template_kwargs": {"enable_thinking": False},
                                                         "response_format": {"type": "json_object"}})

    def test_unknown_shared_budget_does_not_disable_reasoning(self):
        snapshot = caps.resolve_capabilities(COMPATIBLE, "exact", overrides={
            "reasoning_control": {"parameter": "reasoning_effort", "values": ["none", "high"], "disable_value": "none"}})
        self.assertEqual(caps.select_role_settings(snapshot, "writer")["request_parameters"], {})

    def test_false_schema_verification_falls_back_without_retry(self):
        snapshot = self.resolve()
        snapshot = caps.record_capability_verification(snapshot, "json_schema", False)
        settings = caps.select_role_settings(snapshot, "writer", response_schema=SCHEMA)
        self.assertEqual(settings["output_mode"], "json")
        self.assertEqual(settings["request_parameters"]["format"], "json")

    def test_no_output_or_context_limit_increase(self):
        snapshot = caps.resolve_capabilities(COMPATIBLE, "exact", overrides={"context_limit": 8192, "output_limit": 512})
        for options in ({"num_ctx": 16384}, {"num_predict": 513}):
            with self.subTest(options=options), self.assertRaisesRegex(caps.CapabilityError, "limit_exceeded"):
                caps.select_role_settings(snapshot, "writer", generation_options=options)

    def test_override_values_are_allowlisted_not_arbitrary_payload(self):
        for override in ({"api_key": "bad"}, {"json_schema": "true"}, {"context_limit": 0},
                         {"reasoning_control": {"parameter": "arbitrary", "values": [False]}},
                         {"reasoning_control": {"parameter": "think", "values": [False]}},
                         {"reasoning_control": {"parameter": "reasoning_effort", "values": ["low"], "disable_value": "none"}},
                         {"minimum_recovery_seconds": float("nan")}):
            with self.subTest(override=override), self.assertRaises(caps.CapabilityError):
                caps.resolve_capabilities(COMPATIBLE, "exact", overrides=override)

    def test_runtime_overrides_match_exact_connection_and_model(self):
        rows = [{"connection_id": "lab-compatible", "model_id": "exact", "capabilities": {"json_mode": True}}]
        with patch("scripts.runtime_config.get_runtime_setting", return_value=json.dumps(rows)):
            exact = caps.resolve_capabilities(COMPATIBLE, "exact")
            other = caps.resolve_capabilities(COMPATIBLE, "other")
        self.assertEqual(caps.select_role_settings(exact, "writer")["output_mode"], "json")
        self.assertEqual(caps.select_role_settings(other, "writer")["output_mode"], "prompt")

    def test_cache_is_exact_endpoint_model_runner_version_digest_override_and_auth(self):
        first = self.resolve()
        self.assertFalse(first["cache_hit"])
        self.assertTrue(self.resolve()["cache_hit"])
        variants = ({"endpoint": "http://other:11434"}, {"runner": "other"}, {"runner_version": "new"},
                    {"model_digest": "new"}, {"api_key": "new-secret"}, {"connection_id": "second"},
                    {"verify_tls": False})
        for change in variants:
            with self.subTest(change=change):
                self.assertFalse(self.resolve({**OLLAMA, **change})["cache_hit"])
        self.assertFalse(self.resolve(model="other")["cache_hit"])
        self.assertFalse(caps.resolve_capabilities(OLLAMA, "organization/Model:exact", fetch=self.fetch,
                                                 overrides={"json_schema": False})["cache_hit"])
        self.assertNotIn("new-secret", json.dumps(first))

    def test_refresh_detects_mutable_model_or_runner_version(self):
        first = self.resolve()
        self.artifact_digest = "sha256:replacement"
        new = self.resolve(refresh=True)
        self.assertNotEqual(first["fingerprint"], new["fingerprint"])
        self.assertEqual(new["identity"]["model_digest"], "sha256:replacement")

    def test_expiration_and_invalidation_prevent_stale_reuse(self):
        first = self.resolve()
        with patch.object(caps.time, "monotonic", return_value=time.monotonic() + caps.CAPABILITY_TTL_SECONDS + 1):
            self.assertIsNone(caps.cached_capabilities(OLLAMA, first["identity"]["model_id"], overrides={}))
            self.assertFalse(self.resolve()["cache_hit"])
        caps.invalidate_capabilities(connection_id=OLLAMA["connection_id"])
        self.assertIsNone(caps.cached_capabilities(OLLAMA, first["identity"]["model_id"], overrides={}))

    def test_cache_returns_copies_and_no_network_lookup_is_safe(self):
        first = self.resolve()
        cached = caps.cached_capabilities(OLLAMA, first["identity"]["model_id"], overrides={})
        self.assertEqual(cached["fingerprint"], first["fingerprint"])
        cached["reasoning_control"]["values"].clear()
        self.assertEqual(self.resolve()["reasoning_control"]["values"], [False, True])

    def test_verified_controls_can_be_recorded_after_explicit_compatibility_probe(self):
        del self.metadata["thinking"]
        snapshot = self.resolve()
        snapshot = caps.record_capability_verification(snapshot, "reasoning_control", False,
                                                        parameter="think", elapsed_seconds=5)
        self.assertEqual(snapshot["reasoning_control"]["source"], "verified_probe")
        self.assertEqual(snapshot["reasoning_control"]["verified_values"], [False])
        self.assertEqual(snapshot["minimum_recovery_seconds"], 6.75)
        self.assertFalse(caps.select_role_settings(snapshot, "writer")["request_parameters"]["think"])
        self.assertFalse(caps.select_role_settings(self.resolve(), "writer")["request_parameters"]["think"])

    def test_verification_is_timestamped_but_fingerprint_is_stable(self):
        initial = self.resolve()
        first = caps.record_capability_verification(initial, "json_schema", True)
        second = caps.record_capability_verification(first, "json_schema", True)
        self.assertNotEqual(initial["fingerprint"], first["fingerprint"])
        self.assertEqual(first["fingerprint"], second["fingerprint"])
        self.assertIn("verified_at", first["features"]["json_schema"])

    def test_insufficient_or_unknown_recovery_time_prevents_second_call(self):
        snapshot = self.resolve()
        self.assertEqual(caps.recovery_fits(snapshot, 100)["reason"], "recovery_cost_unknown")
        self.assertFalse(caps.recovery_fits(snapshot, 2, observed_attempt_seconds=20)["allowed"])
        sufficient = caps.recovery_fits(snapshot, 30, observed_attempt_seconds=20)
        self.assertTrue(sufficient["allowed"])
        self.assertEqual(sufficient["minimum_seconds"], 25.5)

    def test_capability_errors_identify_role_incompatibility(self):
        error = caps.CapabilityError('role_reasoning_control_unsupported')
        self.assertEqual(error.inference_failure_kind, 'role_incompatible')
        self.assertEqual(str(error), 'role_reasoning_control_unsupported')

    def test_role_requirements_come_from_the_shared_contract(self):
        from scripts.inference_contract import role_requirement
        settings = caps.select_role_settings(self.resolve(), 'writer', response_schema=SCHEMA)
        for key, value in role_requirement('writer').items():
            self.assertEqual(settings['requirements'][key], value)
        self.assertTrue(settings['requirements']['semantic_validation_required'])
        self.assertFalse(settings['requirements']['execution_authority'])
        self.assertTrue(settings['requirements']['local_schema_validation'])

    def test_tag_identity_requires_exact_model_not_a_similar_name(self):
        def metadata(connection, path, **kwargs):
            if path == '/api/tags':
                return {'models': [{'name': 'organization/Model:exact-new', 'digest': 'different'}]}
            return self.fetch(connection, path, **kwargs)
        snapshot = caps.resolve_capabilities(OLLAMA, 'organization/Model:exact', fetch=metadata, overrides={})
        self.assertIsNone(snapshot['identity']['model_digest'])
        self.assertEqual(snapshot['identity']['model_digest_source'], 'unknown')

    def test_conflicting_exact_tag_digests_do_not_establish_identity(self):
        def metadata(connection, path, **kwargs):
            if path == '/api/tags':
                return {'models': [{'name': 'exact', 'digest': 'first'}, {'name': 'exact', 'digest': 'second'}]}
            return self.fetch(connection, path, **kwargs)
        snapshot = caps.resolve_capabilities(OLLAMA, 'exact', fetch=metadata, overrides={})
        self.assertIsNone(snapshot['identity']['model_digest'])

    def test_tags_lookup_cannot_extend_the_shared_metadata_deadline(self):
        clock = [100.0]
        def metadata(connection, path, **kwargs):
            result = self.fetch(connection, path, **kwargs)
            clock[0] += 0.6
            return result
        with patch.object(caps.time, 'monotonic', side_effect=lambda: clock[0]):
            snapshot = caps.resolve_capabilities(OLLAMA, 'exact', fetch=metadata, overrides={}, timeout=1)
        self.assertEqual([path for path, _ in self.requests], ['/api/version', '/api/show'])
        self.assertIsNone(snapshot['identity']['model_digest'])
        self.assertIn({'path': '/api/tags', 'error': 'CapabilityError'}, snapshot['discovery_errors'])

    def test_observed_provider_identity_is_not_masked_by_a_stale_configured_hint(self):
        override = {'runner_version': 'configured-old', 'model_digest': 'configured-old-artifact'}
        snapshot = caps.resolve_capabilities(OLLAMA, 'exact', fetch=self.fetch, overrides=override)
        self.assertEqual(snapshot['identity']['runner_version'], '1.2.3')
        self.assertEqual(snapshot['identity']['model_digest'], self.artifact_digest)
        self.assertEqual(snapshot['identity_hints'], override)
        self.assertEqual(snapshot['identity']['runner_version_source'], 'ollama_version_metadata')
        self.assertEqual(snapshot['identity']['model_digest_source'], 'ollama_exact_tag_metadata')

    def test_explicit_identity_is_a_labeled_fallback_when_metadata_is_unavailable(self):
        def unavailable(*args, **kwargs):
            raise ValueError('metadata unavailable')
        snapshot = caps.resolve_capabilities(OLLAMA, 'exact', fetch=unavailable,
            overrides={'runner_version': 'configured-version', 'model_digest': 'configured-artifact'})
        self.assertEqual(snapshot['identity']['runner_version'], 'configured-version')
        self.assertEqual(snapshot['identity']['model_digest'], 'configured-artifact')
        self.assertEqual(snapshot['identity']['runner_version_source'], 'explicit_override')
        self.assertEqual(snapshot['identity']['model_digest_source'], 'explicit_override')

    def test_discovery_can_invalidate_changed_identity_without_an_extra_probe(self):
        model = 'organization/Model:exact'
        snapshot = self.resolve(model=model)
        count = len(self.requests)
        self.assertEqual(caps.observe_model_identity(OLLAMA, model, digest=self.artifact_digest,
                                                    version='1.2.3'), 0)
        self.assertIsNotNone(caps.cached_capabilities(OLLAMA, model, overrides={}))
        self.assertEqual(caps.observe_model_identity(OLLAMA, model, digest='replacement'), 1)
        self.assertIsNone(caps.cached_capabilities(OLLAMA, model, overrides={}))
        self.assertEqual(len(self.requests), count)
        self.assertEqual(snapshot['identity']['model_digest'], self.artifact_digest)

    def test_observed_version_change_and_new_identity_both_stale_prior_proof(self):
        model = 'organization/Model:exact'
        self.resolve(model=model)
        self.assertEqual(caps.observe_model_identity(OLLAMA, model, version='new-version'), 1)
        self.assertIsNone(caps.cached_capabilities(OLLAMA, model, overrides={}))
        other = self.resolve(COMPATIBLE, model=model)
        self.assertIsNone(other['identity']['model_digest'])
        self.assertEqual(caps.observe_model_identity(COMPATIBLE, model, digest='now-known'), 1)

    def test_identity_observation_is_partitioned_by_endpoint_model_connection_and_auth(self):
        model = 'organization/Model:exact'
        self.resolve(model=model)
        for connection, selected in (({**OLLAMA, 'endpoint': 'http://other'}, model),
                                     ({**OLLAMA, 'connection_id': 'different'}, model),
                                     ({**OLLAMA, 'api_key': 'other-credential'}, model),
                                     (OLLAMA, 'different-model')):
            with self.subTest(connection=connection, selected=selected):
                self.assertEqual(caps.observe_model_identity(connection, selected, digest='new'), 0)
        self.assertIsNotNone(caps.cached_capabilities(OLLAMA, model, overrides={}))

    def test_missing_observed_identity_neither_claims_zero_nor_invalidates(self):
        model = 'organization/Model:exact'
        self.resolve(model=model)
        self.assertEqual(caps.observe_model_identity(OLLAMA, model), 0)
        self.assertIsNotNone(caps.cached_capabilities(OLLAMA, model, overrides={}))
        for value in ('', 'bad\nvalue', 0):
            with self.subTest(value=value), self.assertRaises(caps.CapabilityError):
                caps.observe_model_identity(OLLAMA, model, digest=value)

    def test_unknown_compatible_runners_only_assume_the_core_output_budget(self):
        for runner in ('configured-runner', 'vllm', 'llama_cpp', 'lm_studio', 'new-runner'):
            with self.subTest(runner=runner):
                snapshot = self.resolve({**COMPATIBLE, 'runner': runner})
                self.assertEqual(snapshot['generation_controls'], {
                    'output_token_parameter': 'max_tokens', 'sampling_parameters': [],
                    'source': 'conservative_chat_completions'})
        self.assertEqual(self.requests, [])

    def test_exact_pair_can_declare_an_alternate_output_parameter_and_sampling_support(self):
        override = {'output_token_parameter': 'max_completion_tokens',
                    'sampling_parameters': ['seed', 'temperature', 'top_p', 'stop',
                                            'frequency_penalty', 'presence_penalty']}
        snapshot = caps.resolve_capabilities(COMPATIBLE, 'arbitrary-exact-model', overrides=override)
        self.assertEqual(snapshot['generation_controls'], {
            'output_token_parameter': 'max_completion_tokens',
            'sampling_parameters': sorted(override['sampling_parameters']), 'source': 'explicit_override'})
        self.assertIsNone(snapshot['features']['json_schema']['verified'])
        self.assertIsNone(snapshot['features']['json_schema']['supported'])

    def test_generation_parameter_override_does_not_authorize_arbitrary_payload_keys(self):
        for value in ('max_output_tokens', 'num_predict', 'messages', 'model', '', None, {}, True):
            with self.subTest(value=value), self.assertRaisesRegex(caps.CapabilityError, 'invalid_output_token_parameter'):
                caps.resolve_capabilities(COMPATIBLE, 'exact', overrides={'output_token_parameter': value})
        for value in ('seed', None, {}, ['messages'], ['model'], ['think'], ['response_format'],
                      ['temperature', None], ['temperature', {}], [1], True):
            with self.subTest(value=value), self.assertRaisesRegex(caps.CapabilityError, 'invalid_sampling_parameters'):
                caps.resolve_capabilities(COMPATIBLE, 'exact', overrides={'sampling_parameters': value})

    def test_changed_generation_controls_change_compatibility_fingerprint_and_cache_partition(self):
        base = caps.resolve_capabilities(COMPATIBLE, 'exact', overrides={})
        renamed = caps.resolve_capabilities(COMPATIBLE, 'exact', overrides={'output_token_parameter': 'max_completion_tokens'})
        sampling = caps.resolve_capabilities(COMPATIBLE, 'exact', overrides={'sampling_parameters': ['temperature']})
        self.assertNotEqual(base['fingerprint'], renamed['fingerprint'])
        self.assertNotEqual(base['fingerprint'], sampling['fingerprint'])
        self.assertNotEqual(renamed['fingerprint'], sampling['fingerprint'])
        self.assertFalse(renamed['cache_hit'])
        self.assertFalse(sampling['cache_hit'])
        self.assertTrue(caps.resolve_capabilities(COMPATIBLE, 'exact', overrides={})['cache_hit'])

    def test_sampling_declarations_are_canonical_and_not_mutated_by_callers(self):
        override = {'sampling_parameters': ['temperature', 'seed', 'seed']}
        first = caps.resolve_capabilities(COMPATIBLE, 'exact', overrides=override)
        second = caps.resolve_capabilities(COMPATIBLE, 'exact', overrides={'sampling_parameters': ['seed', 'temperature']})
        self.assertEqual(first['generation_controls']['sampling_parameters'], ['seed', 'temperature'])
        self.assertEqual(first['fingerprint'], second['fingerprint'])
        self.assertTrue(second['cache_hit'])
        override['sampling_parameters'].clear()
        second['generation_controls']['sampling_parameters'].clear()
        cached = caps.cached_capabilities(COMPATIBLE, 'exact', overrides={'sampling_parameters': ['seed', 'temperature']})
        self.assertEqual(cached['generation_controls']['sampling_parameters'], ['seed', 'temperature'])

    def test_compatible_generation_overrides_remain_scoped_to_exact_assignment(self):
        rows = [{'connection_id': COMPATIBLE['connection_id'], 'model_id': 'first-model',
                 'capabilities': {'output_token_parameter': 'max_completion_tokens', 'sampling_parameters': ['seed']}}]
        with patch('scripts.runtime_config.get_runtime_setting', return_value=json.dumps(rows)):
            first = caps.resolve_capabilities(COMPATIBLE, 'first-model')
            second = caps.resolve_capabilities(COMPATIBLE, 'second-model')
        self.assertEqual(first['generation_controls']['output_token_parameter'], 'max_completion_tokens')
        self.assertEqual(first['generation_controls']['sampling_parameters'], ['seed'])
        self.assertEqual(second['generation_controls']['output_token_parameter'], 'max_tokens')
        self.assertEqual(second['generation_controls']['sampling_parameters'], [])

    def test_native_ollama_options_do_not_accept_compatible_parameter_renaming(self):
        snapshot = self.resolve()
        self.assertEqual(snapshot['generation_controls']['output_token_parameter'], 'options.num_predict')
        self.assertEqual(snapshot['generation_controls']['source'], 'ollama_native_options')
        for override in ({'output_token_parameter': 'max_completion_tokens'}, {'sampling_parameters': ['seed']}):
            with self.subTest(override=override), self.assertRaisesRegex(caps.CapabilityError, 'provider_unsupported'):
                caps.resolve_capabilities(OLLAMA, 'exact', overrides=override, fetch=self.fetch)


if __name__ == "__main__":
    unittest.main()
