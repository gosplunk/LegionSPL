"""Real shared qualification/selection; only provider HTTP and private storage are fixtures."""
from copy import deepcopy
import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts import inference_capabilities as caps
from scripts import inference_compatibility_store as store
from scripts import model_provider_transport as transport
from scripts import model_provider_health as health
from scripts.investigation_context import InvestigationCancelled


CONNECTION = {'connection_id': 'exact-fixture', 'provider': 'ollama', 'runner': 'ollama',
              'endpoint': 'http://fixture:11434', 'api_key': 'private-fixture-credential',
              'verify_tls': True, 'capability_overrides': {}}
MODEL = 'any-model:exact'
OPTIONS = {'num_ctx': 4096, 'num_predict': 256, 'temperature': 0, 'seed': 17}
REPAIR_RESULT = {'query': 'search index=legion_validation_fixture | stats count',
    'earliest_time': '-24h', 'latest_time': 'now', 'row_limit': 1, 'repair_reason': 'Synthetic contract check.'}
WRITER_RESULT = {'selected_tool': 'splunk_run_query', 'tool_args': {
    'query': 'search index=legion_validation_fixture | stats count',
    'earliest_time': '-24h', 'latest_time': 'now', 'row_limit': 1}}


class Runner:
    def __init__(self):
        self.requests = []
        self.metadata = {'capabilities': ['completion', 'thinking'],
                         'model_info': {'fixture.context_length': 32768}}
        self.version, self.digest = '0.33.3', 'sha256:exact-artifact'
        self.reply = None

    def request(self, connection, path, **kwargs):
        self.requests.append((connection, path, deepcopy(kwargs)))
        if path == '/api/version':
            return {'version': self.version}
        if path == '/api/show':
            return deepcopy(self.metadata)
        if path == '/api/tags':
            return {'models': [{'name': name, 'digest': self.digest} for name in (MODEL, 'other:exact')]}
        if path == '/models':
            return {'data': [{'id': MODEL}]}
        assert path in {'/api/chat', '/chat/completions'}
        if isinstance(self.reply, Exception):
            raise self.reply
        if self.reply is not None:
            return deepcopy(self.reply)
        payload = kwargs['payload']
        text = payload['messages'][-1]['content']
        obj = REPAIR_RESULT if 'repair output-contract test' in text else WRITER_RESULT if 'output-contract test' in text else {'qualified': True}
        if path == '/chat/completions':
            return {'choices': [{'finish_reason': 'stop', 'message': {'content': json.dumps(obj)}}]}
        return {'done': True, 'done_reason': 'stop', 'message': {'content': json.dumps(obj)}}

    @property
    def chats(self):
        return [(connection, data['payload']) for connection, path, data in self.requests
                if path in {'/api/chat', '/chat/completions'}]


@pytest.fixture
def fixture(tmp_path):
    runner = Runner()
    with patch.object(store, 'DEFAULT_DIRECTORY', tmp_path / 'private-proofs'), \
         patch.object(store, 'proof_ttl_seconds', return_value=3600), \
         patch.object(caps, '_CACHE', {}), patch.object(transport, '_request', side_effect=runner.request):
        yield runner


def qualify(runner, **kwargs):
    return transport.qualify_connection(CONNECTION, MODEL, role='writer', generation_options=OPTIONS, **kwargs)


def snapshot(connection=None, model=MODEL, **kwargs):
    return caps.resolve_capabilities(connection or CONNECTION, model, refresh=True, **kwargs)


def wire(snapshot, role='writer', options=None, **kwargs):
    return caps.select_role_settings(snapshot, role, generation_options=options or OPTIONS, **kwargs)['request_parameters']


def test_explicit_unknown_control_uses_one_strict_writer_probe_and_records_proof(fixture):
    before = snapshot()
    assert before['reasoning_control']['values'] == []
    assert 'think' not in wire(before)
    assert fixture.chats == []
    result = qualify(fixture)
    assert len(fixture.chats) == 1
    connection, payload = fixture.chats[0]
    assert connection == CONNECTION and payload['model'] == MODEL
    assert payload['think'] is False
    assert payload['options'] == OPTIONS
    assert 'selected_tool' in payload['format']['properties']
    assert result['generation']['same_request_as'] == 'structured_output'
    assert result['generation']['status'] == result['structured_output']['status'] == 'pass'
    assert result['role_output_contract']['status'] == 'pass'
    assert result['reasoning_control_verification']['status'] == 'pass'
    assert result['reasoning_control_verification']['durable_receipt'] is True
    assert result['completion']['eval_count'] is None  # unknown usage is never invented
    assert wire(snapshot())['think'] is False
    assert 'think' not in wire(snapshot(), role='planner')
    evidence = health.qualification_evidence(CONNECTION, MODEL, result, role='writer', settings=OPTIONS)
    assert evidence['runner_version'] == fixture.version and evidence['model_digest'] == fixture.digest
    assert evidence['reasoning_control_verification']['status'] == 'pass'
    assert evidence['task_accuracy']['status'] == evidence['memory_fit']['status'] == 'unknown'
    files = list(store.DEFAULT_DIRECTORY.glob('*.json'))
    assert len(files) == 1
    assert os.stat(store.DEFAULT_DIRECTORY).st_mode & 0o777 == 0o700
    assert os.stat(files[0]).st_mode & 0o777 == 0o600
    raw = files[0].read_text()
    assert 'private-fixture-credential' not in raw and 'messages' not in raw and 'legion_validation_fixture' not in raw


@pytest.mark.parametrize('response,detail,status', [
    (transport.ProviderError('provider_request_rejected', kind='provider_failure', http_status=400),
     'provider_request_rejected', 'unknown'),
    ({'done': True, 'done_reason': 'stop', 'message': {'content': json.dumps(WRITER_RESULT), 'thinking': 'Still thinking'}},
     'provider_reasoning_control_not_effective', 'fail'),
    ({'done': True, 'done_reason': 'stop', 'message': {'content': '{"qualified":true}'}},
     'control_not_verified_role_contract_invalid', 'fail'),
    ({'done': True, 'done_reason': 'length', 'message': {'content': '{"selected_tool":'}},
     'control_not_verified_role_contract_invalid', 'fail'),
    (transport.ProviderError('provider_timeout', kind='timeout'), 'provider_timeout', 'unknown'),
    ({'done': False, 'message': {'content': json.dumps(WRITER_RESULT)}},
     'control_not_verified_role_contract_invalid', 'fail'),
])
def test_rejection_reasoning_contract_and_transport_failures_never_verify(fixture, response, detail, status):
    fixture.reply = response
    result = qualify(fixture)
    assert len(fixture.chats) == 1
    assert result['structured_output']['status'] == 'fail'
    assert result['reasoning_control_verification']['status'] == status
    assert result['reasoning_control_verification']['detail'] == detail
    assert snapshot()['reasoning_control']['values'] == []
    assert list(store.DEFAULT_DIRECTORY.glob('*.json')) == []


def test_cancellation_propagates_without_control_proof(fixture):
    fixture.reply = InvestigationCancelled('fixture cancellation')
    with pytest.raises(InvestigationCancelled):
        qualify(fixture)
    assert len(fixture.chats) == 1
    assert list(store.DEFAULT_DIRECTORY.glob('*.json')) == []


@pytest.mark.parametrize('metadata', [
    {'capabilities': ['completion']},
    {'capabilities': ['completion', 'thinking'], 'thinking': {'values': ['low', 'high'], 'default': 'low'}},
    {'capabilities': ['completion', 'thinking'], 'thinking': {'values': [True], 'default': True}},
    {'capabilities': ['completion', 'thinking'], 'thinking': {'values': []}},
])
def test_unadvertised_thinking_and_explicit_metadata_prohibitions_never_probe(fixture, metadata):
    fixture.metadata = metadata
    result = qualify(fixture)
    assert 'reasoning_control_verification' not in result
    assert all('think' not in payload for _, payload in fixture.chats)
    assert list(store.DEFAULT_DIRECTORY.glob('*.json')) == []


def test_other_roles_providers_and_explicit_control_do_not_get_candidate_flags(fixture):
    transport.qualify_connection(CONNECTION, MODEL, role='analyst_reviewer', generation_options=OPTIONS)
    assert all('think' not in payload for _, payload in fixture.chats)
    fixture.requests.clear()
    compatible = {**CONNECTION, 'provider': 'openai_compatible', 'runner': 'arbitrary-compatible'}
    result = transport.qualify_connection(compatible, MODEL, role='writer', generation_options=OPTIONS)
    assert 'reasoning_control_verification' not in result
    assert len(fixture.chats) == 1 and all('think' not in payload for _, payload in fixture.chats)
    assert all(not path.startswith('/api/') for _, path, _ in fixture.requests)
    fixture.requests.clear()
    qualify(fixture, thinking_control='enabled')
    assert fixture.chats == []


def test_proof_survives_metadata_refresh_and_process_cache_reset_without_reaging(fixture):
    now = [1800000000.0]
    with patch.object(caps.time, 'time', side_effect=lambda: now[0]):
        result = qualify(fixture)
        issued = result['reasoning_control_verification']['verified_at']
        now[0] += 121
        caps.invalidate_capabilities()
        refreshed = snapshot()
        assert wire(refreshed)['think'] is False
        assert refreshed['reasoning_control']['verified_at'] == issued
        assert refreshed['reasoning_control']['verified_at_epoch'] == 1800000000
        assert len(fixture.chats) == 1
        now[0] += 3600
        assert 'think' not in wire(snapshot())
        assert len(fixture.chats) == 1


@pytest.mark.parametrize('change', [
    {'endpoint': 'http://other-fixture:11434'}, {'api_key': 'changed-private-key'},
    {'connection_id': 'other-id'}, {'runner': 'different-runner'}, {'verify_tls': False},
    {'runner_version': 'changed-hint'}, {'model_digest': 'changed-hint'},
    {'capability_overrides': {'json_mode': True}},
])
def test_connection_credential_and_configuration_changes_cannot_reuse_proof(fixture, change):
    qualify(fixture)
    assert 'think' not in wire(snapshot({**CONNECTION, **change}))


@pytest.mark.parametrize('changed', ['version', 'digest', 'metadata', 'model'])
def test_provider_identity_and_exact_model_change_cannot_reuse_proof(fixture, changed):
    qualify(fixture)
    model = MODEL
    if changed == 'version': fixture.version = 'changed-version'
    if changed == 'digest': fixture.digest = 'changed-digest'
    if changed == 'metadata': fixture.metadata['model_info']['fixture.context_length'] = 65536
    if changed == 'model': model = 'other:exact'
    assert 'think' not in wire(snapshot(model=model))


def test_writer_settings_changes_and_shortened_ttl_do_not_reuse_proof(fixture):
    now = [1800000000.0]
    with patch.object(caps.time, 'time', side_effect=lambda: now[0]):
        qualify(fixture)
        proof = snapshot()
        assert 'think' not in wire(proof, options={**OPTIONS, 'num_predict': 512})
        with pytest.raises(caps.CapabilityError):
            wire(proof, options={**OPTIONS, 'seed': 18}, thinking_control='disabled')
        now[0] += 61
        with patch.object(store, 'proof_ttl_seconds', return_value=60):
            assert 'think' not in wire(snapshot())


@pytest.mark.parametrize('mode', ['corrupt', 'oversized', 'insecure_file', 'symlink', 'insecure_directory'])
def test_private_receipt_safety_rejects_unsafe_artifacts(fixture, tmp_path, mode):
    qualify(fixture)
    path = next(store.DEFAULT_DIRECTORY.glob('*.json'))
    if mode == 'corrupt': path.write_text('{truncated')
    if mode == 'oversized': path.write_text('x' * (store.MAX_RECEIPT_BYTES + 1))
    if mode == 'insecure_file': path.chmod(0o644)
    if mode == 'symlink':
        target = tmp_path / 'untrusted.json'
        target.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(target)
    if mode == 'insecure_directory': store.DEFAULT_DIRECTORY.chmod(0o755)
    caps.invalidate_capabilities()
    assert 'think' not in wire(snapshot())


def test_insufficient_explicit_deadline_never_starts_control_probe(fixture):
    ticks = [100.0]
    original = fixture.request
    def request(*args, **kwargs):
        result = original(*args, **kwargs)
        if args[1] == '/api/show': ticks[0] += 10
        return result
    with patch.object(transport, '_request', side_effect=request), \
         patch.object(transport.time, 'monotonic', side_effect=lambda: ticks[0]):
        result = qualify(fixture, timeout=1)
    assert fixture.chats == []
    assert result['status'] == 'fail'
    assert list(store.DEFAULT_DIRECTORY.glob('*.json')) == []


@pytest.mark.parametrize('mutation', ['missing_timestamp', 'changed_contract', 'future_timestamp', 'deep_json'])
def test_malformed_or_inapplicable_receipts_cannot_crash_or_certify_controls(fixture, mutation):
    qualify(fixture)
    path = next(store.DEFAULT_DIRECTORY.glob('*.json'))
    receipt = json.loads(path.read_text())
    if mutation == 'missing_timestamp': receipt.pop('verified_at')
    if mutation == 'changed_contract': receipt['verification_settings']['contract_sha256'] = '0' * 64
    if mutation == 'future_timestamp': receipt['verified_at_epoch'] += 7200
    path.write_text('[' * 2000 + ']' * 2000 if mutation == 'deep_json' else json.dumps(receipt))
    caps.invalidate_capabilities()
    assert 'think' not in wire(snapshot())


def test_expiry_also_applies_to_an_in_process_metadata_cache_hit(fixture):
    now = [1800000000.0]
    with patch.object(caps.time, 'time', side_effect=lambda: now[0]):
        qualify(fixture)
        now[0] += 3601
        proof = caps.resolve_capabilities(CONNECTION, MODEL)
        assert proof['cache_hit'] is True
        assert 'think' not in wire(proof)
        assert 'think' not in wire(caps.cached_capabilities(CONNECTION, MODEL))


def test_model_identity_must_be_complete_before_any_receipt_is_durable(fixture):
    fixture.version = None
    result = qualify(fixture)
    assert result['reasoning_control_verification']['status'] == 'pass'
    assert result['reasoning_control_verification']['durable_receipt'] is False
    assert list(store.DEFAULT_DIRECTORY.glob('*.json')) == []
    caps.invalidate_capabilities()
    assert 'think' not in wire(snapshot())


def test_private_store_is_bounded_and_never_deletes_unrelated_files(fixture):
    root = store.DEFAULT_DIRECTORY
    root.mkdir(mode=0o700)
    unrelated = root / 'keep.txt'
    unrelated.write_text('unrelated')
    identity = snapshot()['identity']
    for number in range(store.MAX_RECEIPTS + 3):
        assert store.save_proof('a' * 64, {**identity, 'model_id': f'exact-{number}'},
            {'verified_at_epoch': 1800000000, 'expires_at_epoch': 1800003600})
    assert len(list(root.glob('*.json'))) == store.MAX_RECEIPTS
    assert unrelated.read_text() == 'unrelated'



def test_saved_stack_validation_uses_the_same_explicit_probe_and_preserves_assignments(fixture):
    from scripts import model_stack_validation
    role = 'OLLAMA_MODEL_QUERY_WRITER'
    connections = {CONNECTION['connection_id']: deepcopy(CONNECTION)}
    roles = {role: {'connection_id': CONNECTION['connection_id'], 'model': MODEL}}
    original = deepcopy((connections, roles))
    with patch.object(health, '_QUALIFICATIONS', {}):
        result = model_stack_validation.validate_stack_roles(connections, roles,
            {'OLLAMA_WRITER_NUM_CTX': '4096', 'OLLAMA_WRITER_NUM_PREDICT': '256'})[0]
    assert len(fixture.chats) == 1
    assert result['role_output_contract']['status'] == 'pass'
    assert result['reasoning_control_verification']['status'] == 'pass'
    assert result['settings']['thinking_control'] == 'default'  # saved intent is unchanged
    assert result['structured_output']['effective_settings']['request_parameters']['think'] is False
    assert result['runner_version'] == fixture.version and result['model_digest'] == fixture.digest
    assert result['memory_fit']['status'] == result['task_accuracy']['status'] == 'unknown'
    assert (connections, roles) == original


@pytest.mark.parametrize('role', ['repair', 'query_repair', 'OLLAMA_MODEL_QUERY_REPAIR'])
def test_fresh_repair_probe_uses_its_own_flat_contract_and_role_proof(fixture, role):
    result = transport.qualify_connection(CONNECTION, MODEL, role=role, generation_options=OPTIONS)
    assert len(fixture.chats) == 1
    payload = fixture.chats[0][1]
    assert payload['think'] is False and 'query' in payload['format']['properties']
    assert 'selected_tool' not in payload['format']['properties']
    assert result['reasoning_control_verification']['status'] == 'pass'
    assert result['reasoning_control_verification']['detail'] == 'complete_strict_repair_contract_without_reasoning'
    assert result['role_output_contract']['status'] == 'pass'
    observed = snapshot()
    assert wire(observed, role='repair')['think'] is False
    assert 'think' not in wire(observed, role='writer')
    assert observed['role_verifications']['repair']['verified_at'] == result['reasoning_control_verification']['verified_at']
    assert 'writer' not in observed['role_verifications']


def test_writer_proof_never_qualifies_repair_and_both_survive_restart_independently(fixture):
    qualify(fixture)
    writer = snapshot()['role_verifications']['writer']
    old_files = {p.name: p.read_bytes() for p in store.DEFAULT_DIRECTORY.glob('*.json')}
    assert 'think' not in wire(snapshot(), role='repair')
    assert caps.reasoning_probe_candidate(snapshot(), 'repair', generation_options=OPTIONS) == {'think': False}
    result = transport.qualify_connection(CONNECTION, MODEL, role='repair', generation_options=OPTIONS)
    assert result['reasoning_control_verification']['status'] == 'pass'
    assert all((store.DEFAULT_DIRECTORY / name).read_bytes() == data for name, data in old_files.items())
    assert len(list(store.DEFAULT_DIRECTORY.glob('*.json'))) == 2
    caps.invalidate_capabilities()
    restored = snapshot()
    assert wire(restored, role='writer')['think'] is False
    assert wire(restored, role='repair')['think'] is False
    assert restored['role_verifications']['writer']['verified_at'] == writer['verified_at']
    assert restored['role_verifications']['repair']['verification_settings']['role'] == 'repair'
    assert 'think' not in wire(restored, role='planner')


def test_bad_repair_probe_cannot_overwrite_existing_writer_proof(fixture):
    qualify(fixture)
    old = snapshot()['role_verifications']['writer']
    fixture.reply = {'done': True, 'done_reason': 'stop', 'message': {'content': json.dumps(WRITER_RESULT)}}
    result = transport.qualify_connection(CONNECTION, MODEL, role='repair', generation_options=OPTIONS)
    assert result['role_output_contract']['status'] == 'fail'
    restored = snapshot()
    assert wire(restored, role='writer')['think'] is False
    assert restored['role_verifications']['writer']['verified_at'] == old['verified_at']
    assert 'think' not in wire(restored, role='repair')
    assert len(list(store.DEFAULT_DIRECTORY.glob('*.json'))) == 1


def test_writer_and_repair_proof_expiry_and_budget_identity_are_independent(fixture):
    now = [1800000000.0]
    with patch.object(caps.time, 'time', side_effect=lambda: now[0]):
        qualify(fixture)
        now[0] += 1000
        transport.qualify_connection(CONNECTION, MODEL, role='repair', generation_options=OPTIONS)
        now[0] += 2700
        caps.invalidate_capabilities()
        restored = snapshot()
        assert 'think' not in wire(restored, role='writer')
        assert wire(restored, role='repair')['think'] is False
        assert 'think' not in wire(restored, role='repair', options={**OPTIONS, 'num_predict': 512})


def test_saved_stack_includes_assigned_repair_before_optional_roles_without_mutating_assignments(fixture):
    from scripts import model_stack_validation
    roles = {key: {'connection_id': CONNECTION['connection_id'], 'model': MODEL} for key in
        ('OLLAMA_MODEL_QUERY_PLANNER', 'OLLAMA_MODEL_QUERY_REPAIR', 'OLLAMA_MODEL_QUERY_WRITER')}
    saved = deepcopy(roles)
    with patch.object(health, '_QUALIFICATIONS', {}):
        result = model_stack_validation.validate_stack_roles({CONNECTION['connection_id']: CONNECTION}, roles,
            {'OLLAMA_NUM_CTX': '4096', 'OLLAMA_NUM_PREDICT': '256'})
    assert [r['role'] for r in result][:2] == ['OLLAMA_MODEL_QUERY_WRITER', 'OLLAMA_MODEL_QUERY_REPAIR']
    assert all(r['role_output_contract']['status'] == 'pass' for r in result[:2])
    assert result[1]['reasoning_control_verification']['detail'] == 'complete_strict_repair_contract_without_reasoning'
    assert roles == saved


def test_unknown_compatible_repair_never_receives_ollama_control_or_management_calls(fixture):
    connection = {**CONNECTION, 'provider': 'openai_compatible', 'runner': 'generic-compatible'}
    result = transport.qualify_connection(connection, MODEL, role='repair', generation_options=OPTIONS)
    assert len(fixture.chats) == 1
    assert result['role_output_contract']['status'] == 'pass'
    assert 'reasoning_control_verification' not in result
    assert 'think' not in fixture.chats[0][1] and 'reasoning_effort' not in fixture.chats[0][1]
    assert all(not path.startswith('/api/') for _, path, _ in fixture.requests)


def test_compatible_repair_uses_only_explicitly_supported_role_controls(fixture):
    connection = {**CONNECTION, 'provider': 'openai_compatible', 'runner': 'documented-compatible',
        'capability_overrides': {'json_schema': True, 'shared_output_budget': True,
            'reasoning_control': {'parameter': 'reasoning_effort', 'values': ['none', 'high'], 'disable_value': 'none'}}}
    result = transport.qualify_connection(connection, MODEL, role='repair', generation_options=OPTIONS)
    payload = fixture.chats[0][1]
    assert result['role_output_contract']['status'] == 'pass'
    assert payload['reasoning_effort'] == 'none' and 'think' not in payload
    assert payload['response_format']['type'] == 'json_schema'
    assert payload['max_tokens'] == OPTIONS['num_predict']


def test_rejected_repair_control_cannot_spend_or_replace_writer_proof(fixture):
    qualify(fixture)
    writer = snapshot()['role_verifications']['writer']
    fixture.reply = transport.ProviderError('provider_request_rejected', kind='provider_failure', http_status=400)
    result = transport.qualify_connection(CONNECTION, MODEL, role='repair', generation_options=OPTIONS)
    assert result['reasoning_control_verification']['status'] == 'unknown'
    assert 'repair' not in snapshot()['role_verifications']
    assert snapshot()['role_verifications']['writer']['verified_at'] == writer['verified_at']
