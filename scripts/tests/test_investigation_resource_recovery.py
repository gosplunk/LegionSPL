"""A selected source definition outside the code tree binds durable authority."""
import pytest

from scripts import investigation_checkpoint as cp
from windows_event_code_catalog import catalog_provenance


@pytest.mark.parametrize('replacement', [
    b'version: operator-2\nentries: []\n',
    b'entries: [\n',
    None,
])
def test_changed_external_definition_blocks_resume_before_redispatch(tmp_path, monkeypatch, replacement):
    selected = tmp_path / 'operator-catalog.yaml'
    selected.write_bytes(b'version: operator-1\nentries: []\n')
    monkeypatch.setenv('AGTSMITH_WINDOWS_EVENT_CATALOG_PATH', str(selected))
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path / 'graphs'))
    calls = []
    payload = {'question': 'records under an operator definition'}
    with cp.request_scope('analyst', 'same-request', payload), cp.graph_run() as run:
        run.operation('mcp', {'query': 'bounded search'}, lambda: calls.append('dispatch') or [])
    # A fresh worker with unchanged definitions can reuse its durable response.
    with cp.request_scope('analyst', 'same-request', payload), cp.graph_run() as run:
        assert run.operation('mcp', {'query': 'bounded search'}, lambda: calls.append('duplicate')) == []
    if replacement is None:
        selected.unlink()
    else:
        selected.write_bytes(replacement)
    with cp.request_scope('analyst', 'same-request', payload):
        with pytest.raises(cp.CheckpointRecoveryError, match='runtime_changed'):
            with cp.graph_run():
                pytest.fail('changed definitions must not resume old authority')
    assert calls == ['dispatch']


@pytest.mark.parametrize('content', [b'entries: [\n', None])
def test_unavailable_optional_definition_does_not_block_new_request(tmp_path, monkeypatch, content):
    selected = tmp_path / 'unavailable-catalog.yaml'
    if content is not None:
        selected.write_bytes(content)
    monkeypatch.setenv('AGTSMITH_WINDOWS_EVENT_CATALOG_PATH', str(selected))
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path / 'graphs'))
    assert catalog_provenance()['status'] == 'unavailable'
    with cp.request_scope('analyst', 'new-request', {'question': 'unrelated records'}), cp.graph_run() as run:
        assert run.operation('mcp', {'query': 'independently grounded search'}, lambda: []) == []
