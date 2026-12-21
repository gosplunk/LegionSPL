"""Compatibility support follows exact identity; smoke evidence remains short-lived."""
from copy import deepcopy
import json
import os
from unittest.mock import patch

import pytest

from scripts import inference_capabilities as caps
from scripts import inference_compatibility_store as store
from scripts import model_provider_health as health
from scripts import model_provider_transport as transport
from scripts import model_stack_validation as stack
from scripts.tests.test_inference_compatibility_verification import (
    CONNECTION, MODEL, OPTIONS, WRITER_RESULT, Runner, qualify, snapshot, wire,
)


@pytest.fixture
def runner(tmp_path):
    value = Runner()
    with patch.object(store, 'DEFAULT_DIRECTORY', tmp_path / 'proofs'), \
         patch.object(store, 'proof_ttl_seconds', return_value=None), \
         patch.object(caps, '_CACHE', {}), patch.object(health, '_QUALIFICATIONS', {}), \
         patch.object(transport, '_request', side_effect=value.request):
        yield value


def test_default_policy_is_identity_bound_and_explicit_limits_remain_finite():
    from scripts import runtime_config
    for raw, expected in [('', None), (None, None), ('60', 60), ('86400', 86400),
                          ('nan', 3600), ('0', 3600), ('invalid', 3600)]:
        with patch.object(runtime_config, 'get_runtime_setting', return_value=raw):
            assert store.proof_ttl_seconds() == expected


def test_complete_identity_proof_survives_time_refresh_and_restart_without_reaging(runner):
    now = [1800000000.0]
    with patch.object(store.time, 'time', side_effect=lambda: now[0]):
        qualify(runner)
        transport.qualify_connection(CONNECTION, MODEL, role='repair', generation_options=OPTIONS)
        files = {path.name: path.read_bytes() for path in store.DEFAULT_DIRECTORY.glob('*.json')}
        assert len(files) == 2
        for raw in files.values():
            proof = json.loads(raw)
            assert proof['version'] == '2.0' and proof['validity_policy'] == 'identity_bound'
            assert proof['expires_at_epoch'] is proof['validity_ttl_seconds'] is None
        now[0] += 10 * 365 * 86400
        # Even a retained in-process snapshot must not silently age support out.
        retained = caps.cached_capabilities(CONNECTION, MODEL)
        assert wire(retained)['think'] is False
        caps.invalidate_capabilities()
        refreshed = snapshot()
        assert wire(refreshed)['think'] is False and wire(refreshed, role='repair')['think'] is False
        assert refreshed['reasoning_control']['verified_at_epoch'] == 1800000000
        assert len(runner.chats) == 2
        assert files == {path.name: path.read_bytes() for path in store.DEFAULT_DIRECTORY.glob('*.json')}


@pytest.mark.parametrize('changed', ['endpoint', 'credential', 'runner', 'version', 'digest', 'metadata', 'model', 'settings', 'schema'])
def test_identity_bound_is_not_permission_to_reuse_changed_configuration(runner, changed):
    qualify(runner)
    connection, model, options = deepcopy(CONNECTION), MODEL, deepcopy(OPTIONS)
    if changed == 'endpoint': connection['endpoint'] = 'http://another-fixture:11434'
    if changed == 'credential': connection['api_key'] = 'another-private-credential'
    if changed == 'runner': connection['runner'] = 'another-runner'
    if changed == 'version': runner.version = 'changed-version'
    if changed == 'digest': runner.digest = 'changed-digest'
    if changed == 'metadata': runner.metadata['model_info']['fixture.context_length'] = 65536
    if changed == 'model': model = 'other:exact'
    if changed == 'settings': options['num_predict'] += 1
    if changed == 'schema':
        path = next(store.DEFAULT_DIRECTORY.glob('*.json'))
        receipt = json.loads(path.read_text())
        receipt['verification_settings']['contract_sha256'] = '0' * 64
        path.write_text(json.dumps(receipt))
    caps.invalidate_capabilities()
    assert 'think' not in wire(snapshot(connection, model=model), options=options)
    assert len(runner.chats) == 1


def test_explicit_ttl_limits_identity_proof_and_removal_never_promotes_finite_proof(runner):
    now = [1800000000.0]
    with patch.object(store.time, 'time', side_effect=lambda: now[0]):
        qualify(runner)
        now[0] += 61
        with patch.object(store, 'proof_ttl_seconds', return_value=60):
            assert 'think' not in wire(snapshot())
            qualify(runner)
        now[0] += 61
        # Removing a configured TTL cannot extend the expiry saved by that test.
        assert 'think' not in wire(snapshot())
        assert len(runner.chats) == 2


@pytest.mark.parametrize('observe_after_seconds', [10, 61])
def test_narrowing_identity_proof_is_durable_even_after_override_removal(runner, observe_after_seconds):
    now = [1800000000.0]
    with patch.object(store.time, 'time', side_effect=lambda: now[0]):
        qualify(runner)
        retained = snapshot()
        now[0] += observe_after_seconds
        with patch.object(store, 'proof_ttl_seconds', return_value=60):
            assert ('think' in wire(retained)) is (observe_after_seconds < 60)
        path = next(store.DEFAULT_DIRECTORY.glob('*.json'))
        receipt = json.loads(path.read_text())
        assert receipt['verified_at_epoch'] == 1800000000
        assert receipt['validity_policy'] == 'finite_ttl'
        assert receipt['expires_at_epoch'] == 1800000060
        now[0] = 1800000061
        assert 'think' not in wire(retained)
        caps.invalidate_capabilities()
        assert 'think' not in wire(snapshot())
        assert len(runner.chats) == 1


def _make_legacy_receipt():
    path = next(store.DEFAULT_DIRECTORY.glob('*.json'))
    proof = json.loads(path.read_text())
    proof.update(version='1.0', expires_at_epoch=proof['verified_at_epoch'] + 3600)
    proof.pop('validity_policy'); proof.pop('validity_ttl_seconds')
    proof.pop('proof_id', None)
    path.write_text(json.dumps(proof))
    caps.invalidate_capabilities()
    return path


def test_legacy_receipt_keeps_original_expiry_without_automatic_promotion(runner):
    now = [1800000000.0]
    with patch.object(store.time, 'time', side_effect=lambda: now[0]):
        qualify(runner)
        path = _make_legacy_receipt(); before = path.read_bytes()
        now[0] += 3599
        assert wire(snapshot())['think'] is False
        now[0] += 2
        assert 'think' not in wire(snapshot())
        assert path.read_bytes() == before and len(runner.chats) == 1
        qualify(runner)
        assert json.loads(path.read_text())['validity_policy'] == 'identity_bound'
        assert len(runner.chats) == 2


@pytest.mark.parametrize('legacy', [True, False])
def test_validate_stack_requires_new_strict_call_to_upgrade_still_valid_finite_proof(runner, legacy):
    role = 'OLLAMA_MODEL_QUERY_WRITER'
    values = {'OLLAMA_WRITER_NUM_CTX': '4096', 'OLLAMA_WRITER_NUM_PREDICT': '256'}
    settings = health.validation_settings_for_role(role, values)
    with patch.object(store, 'proof_ttl_seconds', return_value=3600):
        result = qualify(runner)
    if legacy:
        path = _make_legacy_receipt()
    else:
        path = next(store.DEFAULT_DIRECTORY.glob('*.json'))
        caps.invalidate_capabilities()
    restored = snapshot()
    health.remember_role_qualification(CONNECTION, MODEL, result, role=role, settings=settings,
                                      capability_identity=restored['fingerprint'])
    connections = {CONNECTION['connection_id']: deepcopy(CONNECTION)}
    roles = {role: {'connection_id': CONNECTION['connection_id'], 'model': MODEL}}
    original = deepcopy((connections, roles, values))
    evidence = stack.validate_stack_roles(connections, roles, values)
    assert len(runner.chats) == 2 and not evidence[0]['cache_hit']
    assert evidence[0]['role_output_contract']['status'] == 'pass'
    assert json.loads(path.read_text())['validity_policy'] == 'identity_bound'
    assert runner.chats[-1][1]['think'] is False
    assert evidence[0]['memory_fit']['status'] == evidence[0]['task_accuracy']['status'] == 'unknown'
    assert stack.validate_stack_roles(connections, roles, values)[0]['cache_hit']
    assert len(runner.chats) == 2 and (connections, roles, values) == original


def test_failed_explicit_renewal_cannot_upgrade_legacy_proof_or_refresh_its_age(runner):
    role = 'OLLAMA_MODEL_QUERY_WRITER'
    values = {'OLLAMA_WRITER_NUM_CTX': '4096', 'OLLAMA_WRITER_NUM_PREDICT': '256'}
    result = qualify(runner)
    path = _make_legacy_receipt(); before = path.read_bytes()
    restored = snapshot()
    health.remember_role_qualification(CONNECTION, MODEL, result, role=role,
        settings=health.validation_settings_for_role(role, values), capability_identity=restored['fingerprint'])
    runner.reply = {'done': True, 'done_reason': 'stop', 'message': {'content': '{"qualified":true}'}}
    evidence = stack.validate_stack_roles({CONNECTION['connection_id']: CONNECTION},
        {role: {'connection_id': CONNECTION['connection_id'], 'model': MODEL}}, values)
    assert len(runner.chats) == 2 and evidence[0]['role_output_contract']['status'] == 'fail'
    assert path.read_bytes() == before


@pytest.mark.parametrize('missing', ['version', 'digest'])
def test_incomplete_identity_never_gets_identity_bound_or_durable_proof(runner, missing):
    setattr(runner, missing, None)
    now = [1800000000.0]
    with patch.object(store.time, 'time', side_effect=lambda: now[0]):
        result = qualify(runner)
        assert not result['reasoning_control_verification']['durable_receipt']
        retained = caps.cached_capabilities(CONNECTION, MODEL)
        proof = retained['reasoning_control']
        assert proof['validity_policy'] == 'finite_ttl'
        assert proof['expires_at_epoch'] == now[0] + 3600
        now[0] += 3601
        assert 'think' not in wire(retained)
        assert 'think' not in wire(caps.cached_capabilities(CONNECTION, MODEL))
        # A real metadata refresh also cannot carry incomplete proof forward.
        assert 'think' not in wire(snapshot())
        assert not list(store.DEFAULT_DIRECTORY.glob('*.json'))


@pytest.mark.parametrize('change', [
    {'version': 'unexpected'}, {'version': []}, {'validity_policy': 'guess'}, {'expires_at_epoch': 1800003600},
    {'verified_at_epoch': True}, {'verified_at_epoch': float('nan')},
])
def test_invalid_identity_bound_lifetimes_fail_closed(runner, change):
    now = [1800000000.0]
    with patch.object(store.time, 'time', side_effect=lambda: now[0]):
        qualify(runner)
        path = next(store.DEFAULT_DIRECTORY.glob('*.json'))
        proof = json.loads(path.read_text()); proof.update(change)
        path.write_text(json.dumps(proof))
        caps.invalidate_capabilities()
        assert 'think' not in wire(snapshot())


def test_durable_support_does_not_extend_short_lived_health_smoke_evidence(runner):
    now = [100.0]
    with patch.object(health.time, 'monotonic', side_effect=lambda: now[0]):
        health.remember_qualification(CONNECTION, MODEL, {'generation': {'status': 'pass'}})
        now[0] += 121
        assert health.qualification_for(CONNECTION, MODEL) == {}


@pytest.mark.parametrize('legacy', [False, True])
def test_conclusive_counterevidence_revokes_exact_role_in_memory_and_on_disk(runner, legacy):
    qualify(runner)
    if legacy:
        _make_legacy_receipt()
    transport.qualify_connection(CONNECTION, MODEL, role='repair', generation_options=OPTIONS)
    retained = snapshot()
    old_token = retained['reasoning_control'].get('proof_id')
    assert len(list(store.DEFAULT_DIRECTORY.glob('*.json'))) == 2
    runner.reply = {'done': True, 'done_reason': 'stop', 'message': {
        'content': json.dumps(WRITER_RESULT), 'thinking': 'Reasoning despite think:false.'}}
    failed = qualify(runner)
    assert failed['reasoning_control_verification']['detail'] == 'provider_reasoning_control_not_effective'
    assert failed['reasoning_control_proof_revoked'] is True
    assert 'think' not in wire(retained)
    assert wire(retained, role='repair')['think'] is False
    caps.invalidate_capabilities()
    assert 'think' not in wire(snapshot())
    assert len(list(store.DEFAULT_DIRECTORY.glob('*.json'))) == 1
    # Usage cannot re-age/revive the contradicted issuance. A fresh successful
    # explicit probe can independently establish support, even at the same time.
    runner.reply = None
    qualify(runner)
    fresh = snapshot()
    assert wire(fresh)['think'] is False
    assert fresh['reasoning_control']['proof_id'] != old_token
    assert 'think' not in wire(retained)


@pytest.mark.parametrize('reply', [
    transport.ProviderError('provider_timeout', kind='timeout'),
    {'done': True, 'done_reason': 'stop', 'message': {'content': '{"qualified":true}'}},
    {'done': False, 'message': {'content': json.dumps(WRITER_RESULT), 'thinking': 'Interrupted.'}},
])
def test_inconclusive_failed_recheck_does_not_revoke_prior_control_support(runner, reply):
    qualify(runner)
    retained = snapshot()
    path = next(store.DEFAULT_DIRECTORY.glob('*.json')); before = path.read_bytes()
    runner.reply = reply
    failed = qualify(runner)
    assert failed['role_output_contract']['status'] != 'pass'
    assert not failed.get('reasoning_control_proof_revoked')
    assert path.read_bytes() == before and wire(retained)['think'] is False
    caps.invalidate_capabilities()
    assert wire(snapshot())['think'] is False


def test_runtime_complete_counterevidence_retires_proof_without_retry(runner):
    from scripts.inference_contract import normalize_completion
    qualify(runner)
    retained = snapshot()
    settings = caps.select_role_settings(retained, 'writer', generation_options=OPTIONS)
    completion = normalize_completion('ollama', {'done': True, 'done_reason': 'length',
        'message': {'content': '', 'thinking': 'Budget exhausted despite disabled reasoning.'}})
    assert caps.observe_reasoning_control(retained, 'writer', settings, completion)
    assert 'think' not in wire(retained)
    caps.invalidate_capabilities()
    assert 'think' not in wire(snapshot())
    assert len(runner.chats) == 1


def test_counterevidence_from_older_issuance_cannot_delete_newer_successful_proof(runner):
    from scripts.inference_contract import normalize_completion
    qualify(runner)
    older = snapshot()
    settings = caps.select_role_settings(older, 'writer', generation_options=OPTIONS)
    qualify(runner)
    newer = snapshot()
    completion = normalize_completion('ollama', {'done': True, 'done_reason': 'stop',
        'message': {'content': json.dumps(WRITER_RESULT), 'thinking': 'Older call counterevidence.'}})
    # The old issuance is already retired by the newer successful verification.
    assert not caps.observe_reasoning_control(older, 'writer', settings, completion)
    assert store.revoke_proof(older['role_verifications']['writer'])
    assert 'think' not in wire(older) and wire(newer)['think'] is False
    caps.invalidate_capabilities()
    assert wire(snapshot())['think'] is False
    assert len(runner.chats) == 2


def test_another_worker_retained_snapshot_observes_durable_revocation(runner):
    import multiprocessing
    from scripts.inference_contract import normalize_completion
    qualify(runner)
    retained = snapshot()
    parent, child = multiprocessing.get_context('fork').Pipe()
    def worker():
        try:
            child.send('retained')
            child.recv()
            child.send('think' in wire(retained))
        finally:
            child.close()
    process = multiprocessing.get_context('fork').Process(target=worker)
    process.start()
    try:
        assert parent.poll(5) and parent.recv() == 'retained'
        completion = normalize_completion('ollama', {'done': True, 'done_reason': 'stop',
            'message': {'content': json.dumps(WRITER_RESULT), 'thinking': 'Contradiction.'}})
        settings = caps.select_role_settings(retained, 'writer', generation_options=OPTIONS)
        assert caps.observe_reasoning_control(retained, 'writer', settings, completion)
        parent.send('check')
        assert parent.poll(5) and parent.recv() is False
        process.join(5)
        assert process.exitcode == 0
    finally:
        if process.is_alive():
            process.terminate(); process.join(5)
        parent.close()


def test_private_receipt_lock_excludes_other_processes(runner):
    import fcntl
    import multiprocessing
    qualify(runner)
    parent, child = multiprocessing.get_context('fork').Pipe()
    def worker():
        fd = os.open(store.DEFAULT_DIRECTORY / '.lock', os.O_RDWR)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                child.send('excluded')
            else:
                child.send('incorrectly_acquired')
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd); child.close()
    # A different open file description in a child must observe this lock,
    # unlike the previous process-local threading.RLock alone.
    with store._locked_directory() as directory:
        assert directory == store.DEFAULT_DIRECTORY
        process = multiprocessing.get_context('fork').Process(target=worker)
        process.start()
        try:
            assert parent.poll(5) and parent.recv() == 'excluded'
            process.join(5)
            assert process.exitcode == 0
        finally:
            if process.is_alive():
                process.terminate(); process.join(5)
            parent.close()


def test_real_ollama_adapter_observes_ineffective_control_and_keeps_valid_final_separate(runner):
    import httpx
    from types import SimpleNamespace
    from unittest.mock import Mock
    import ollama_client as client
    from scripts.inference_tasks import InferenceTaskTracker
    qualify(runner)
    retained = snapshot()
    tracker = InferenceTaskTracker()
    node = SimpleNamespace(id='exact-fixture', ollama_url=CONNECTION['endpoint'])
    registry = Mock(); registry.primary.return_value = node; registry.list.return_value = [node]
    requests = []
    def respond(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={'done': True, 'done_reason': 'stop', 'message': {
            'content': json.dumps(WRITER_RESULT), 'thinking': 'Contradicts disabled reasoning.'}})
    def client_factory(**kwargs):
        return httpx.Client(transport=httpx.MockTransport(respond))
    with patch.object(client, 'TASK_TRACKER', tracker), \
         patch.object(client, 'NodeRegistry', return_value=registry), \
         patch.object(client, 'bounded_http_client', side_effect=client_factory), \
         patch.object(client, 'bounded_generation_options', return_value=deepcopy(OPTIONS)), \
         patch('scripts.inference_capabilities.resolve_capabilities', return_value=retained), \
         patch('scripts.model_provider_config.resolve_role_assignment', return_value={
             **CONNECTION, 'model': MODEL, 'assignment_explicit': True}):
        result = client.call_ollama_json(model=MODEL, host=CONNECTION['endpoint'],
            call_role='writer', system_prompt='Synthetic contract.', user_payload={'fixture': True},
            timeout=20)
    assert result['tool_args'] == WRITER_RESULT['tool_args']
    assert len(requests) == 1 and requests[0]['think'] is False
    assert tracker.snapshot()['recent'][0]['metrics']['reasoning_control_proof_revoked'] is True
    assert 'think' not in wire(retained)
    caps.invalidate_capabilities()
    assert 'think' not in wire(snapshot())
