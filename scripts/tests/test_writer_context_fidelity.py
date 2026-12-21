"""Producer-to-consumer controls for stable, literal writer evidence."""
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock, patch

from analyst_requirements import build_analyst_requirement_contract
from inference_tasks import InferenceTaskTracker
import ollama_client
from spl_prompt_packets import compact_field_bind
from spl_field_strategy import _requested_literal_source_fields, rewrite_query_fields_first
from spl_writer_prompt import build_writer_user_payload
from scripts.tests.test_literal_field_inventory_delivery import native_payload
from scripts.tests.test_ollama_prompt_telemetry import _Client


def test_actual_http_packet_is_stable_without_reordering_semantic_lists():
    node = SimpleNamespace(id='context-test', ollama_url='http://test.invalid:11434')
    registry = Mock(); registry.primary.return_value = node; registry.list.return_value = [node]
    with patch.object(ollama_client, 'TASK_TRACKER', InferenceTaskTracker()), patch.object(ollama_client, 'NodeRegistry', return_value=registry), patch.object(ollama_client.httpx, 'Client', _Client):
        def rendered(payload):
            ollama_client.call_ollama_json(model='test', system_prompt='system', user_payload=payload, host=node.ollama_url)
            return _Client.last_payload['messages'][1]['content']
        first = rendered({'z': {'b': 1, 'a': 'a  b'}, 'steps': ['sort', 'head']})
        assert first == rendered({'steps': ['sort', 'head'], 'z': {'a': 'a  b', 'b': 1}})
        assert first != rendered({'steps': ['head', 'sort'], 'z': {'a': 'a  b', 'b': 1}})
        assert 'a  b' in first


def test_timing_projection_preserves_source_and_event_field_named_duration():
    source = {'field_discovery': {'duration_ms': 234, 'status': 'complete', 'fields': ['duration_ms']}, 'field_hints': ['duration_ms'], 'earliest_time': '123'}
    original = deepcopy(source)
    other = deepcopy(source); other['field_discovery']['duration_ms'] = 456
    assert compact_field_bind(source) == compact_field_bind(other)
    assert source == original
    assert compact_field_bind(source)['field_discovery']['fields'] == ['duration_ms']
    assert compact_field_bind(source)['earliest_time'] == '123'


def test_requested_json_path_is_a_derivation_not_a_missing_native_output():
    question = ('In index=windows_sysmon sourcetype=XmlWinEventLog, extract userIdentity.type from raw JSON into identity_kind and count events by identity_kind. Return only identity_kind, events.')
    state, payload, _ = native_payload(['identity_kind', 'EventCode'], question=question)
    contract = state['analyst_requirement_contract']
    assert contract['derivations'][0]['kind'] == 'json_path'
    assert 'identity_kind' not in _requested_literal_source_fields(contract)
    assert 'userIdentity.type' not in _requested_literal_source_fields(contract)
    assert payload['authoritative_requirements']['derived_dimensions'] == contract['derivations']
    strategy = state['field_strategy_output']
    assert strategy['raw_parse_required'] is True
    assert strategy['fallback_kind'] == 'spath'
    query = 'search index=windows_sysmon | spath input=_raw path=userIdentity.type output=identity_kind | stats count by identity_kind'
    assert rewrite_query_fields_first(query, strategy)[0] == query


def test_string_derivation_keeps_literal_input_not_derived_alias():
    q = 'In index=foo, with present nonempty QueryName, split on the literal dot, measure the string length of the first element and count events by first_label_length. Return only first_label_length, events.'
    contract = build_analyst_requirement_contract(q).to_dict()
    assert contract['derivations'][0]['source'] == 'QueryName'
    fields = _requested_literal_source_fields(contract)
    assert 'QueryName' in fields and 'first_label_length' not in fields


def test_writer_boundary_does_not_cut_code_to_fit_context():
    query = 'search index=example message="a  b" | stats count by host'
    oversized = '[DOCS]\nexample_spl:\n```spl\n' + query + (' ' * 1500) + '\n```'
    payload = build_writer_user_payload(question='count events', planner_output={}, rag_context=oversized, compact=True, allow_template_fallback=False)
    assert 'search index=' not in payload['specialized_context']
    assert '```' not in payload['specialized_context']


def test_writer_and_repair_prompts_distinguish_count_arity_and_grouping_outputs():
    from spl_writer_prompt import build_writer_system_prompt, build_repair_system_prompt
    for prompt in (build_writer_system_prompt(compact=True), build_repair_system_prompt(intent='generic', compact=True)):
        assert 'stats count is valid' in prompt
        assert 'non-null field occurrences' in prompt
        assert 'dc(field) counts distinct values' in prompt
        assert 'Fields after BY are already output columns' in prompt
        assert 'plain stats field arguments use bare or double-quoted field names' in prompt
        assert 'Inside eval expressions' in prompt
        assert 'dotted names use single quotes' in prompt


def test_derived_alias_does_not_erase_original_population_field_evidence():
    contract = {'required_literals': [{'value': 'Kind', 'kind': 'literal_dimension', 'required': True}],
                'derivations': [{'kind': 'json_path', 'source': 'nested.kind', 'output': 'Kind'}],
                'population_authority': {'predicates': [{'field': 'Kind', 'operator': '=', 'value': '*', 'authority': 'USER_EXPLICIT'}]}}
    assert _requested_literal_source_fields(contract) == {'Kind'}
    contract['population_authority']['predicates'] = []
    assert _requested_literal_source_fields(contract) == set()
