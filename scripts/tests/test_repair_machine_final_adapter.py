"""The native repair adapter cannot execute or recover incomplete SPL output."""
import json
from unittest.mock import patch

import pytest
from jsonschema import ValidationError

from scripts.inference_capabilities import resolve_capabilities as real_resolve_capabilities
from scripts.inference_tasks import query_repair_budget_available
from scripts.role_output_contracts import REPAIR_RESPONSE_SCHEMA
from scripts.tests.test_writer_response_recovery import boundary, complete, exhausted
from scripts.tests.test_inference_compatibility_verification import (
    fixture, CONNECTION, MODEL, OPTIONS, REPAIR_RESULT, snapshot,
)
from scripts import model_provider_transport as transport


def test_matching_explicit_repair_proof_reaches_real_native_wire_and_accurate_role_metrics(fixture, boundary):
    with patch('scripts.inference_capabilities.resolve_capabilities', side_effect=real_resolve_capabilities):
        transport.qualify_connection(CONNECTION, MODEL, role='repair', generation_options=OPTIONS)
        observed = snapshot()
    assert observed['role_verifications']['repair']['verification_settings']['role'] == 'repair'
    boundary.capabilities.clear()
    boundary.capabilities.update(observed)
    boundary.replies.append({**complete(json.dumps(REPAIR_RESULT)), 'model': MODEL,
                             'eval_count': 64, 'prompt_eval_count': 128})
    with patch('scripts.model_provider_config.resolve_role_assignment',
               return_value={**CONNECTION, 'model': MODEL, 'assignment_explicit': True}), \
         patch('ollama_client.bounded_generation_options', return_value=OPTIONS):
        result = boundary.call(call_role='repair', response_schema=REPAIR_RESPONSE_SCHEMA)
    payload = json.loads(boundary.requests[0].content)
    assert payload['model'] == MODEL and payload['think'] is False
    assert payload['format'] == REPAIR_RESPONSE_SCHEMA and payload['options'] == OPTIONS
    assert result['query'] == REPAIR_RESULT['query']
    record = boundary.tracker.snapshot()['recent'][0]
    assert record['role'] == 'repair' and record['success'] is True
    assert record['metrics']['thinking_control_source'] == 'capability_repair_final_answer_budget'
    assert not query_repair_budget_available()


@pytest.mark.parametrize('value', [{'query': 'search index=fixture'}, {**REPAIR_RESULT, 'earliest_time': ' '}])
def test_incomplete_flat_repair_envelope_is_rejected_before_query_normalization(boundary, value):
    boundary.replies.append(complete(json.dumps(value)))
    with patch('scripts.model_provider_config.resolve_role_assignment', return_value=None), pytest.raises(ValidationError):
        boundary.call(call_role='repair', response_schema=REPAIR_RESPONSE_SCHEMA)
    assert len(boundary.requests) == 1
    assert not query_repair_budget_available()
    assert boundary.tracker.snapshot()['recent'][0]['success'] is False


def test_reasoning_only_repair_never_stacks_a_response_recovery(boundary):
    boundary.replies.append(exhausted())
    with patch('scripts.model_provider_config.resolve_role_assignment', return_value=None), pytest.raises(ValueError):
        boundary.call(call_role='repair', response_schema=REPAIR_RESPONSE_SCHEMA)
    assert len(boundary.requests) == 1
    assert not query_repair_budget_available()
    metrics = boundary.tracker.snapshot()['recent'][0]['metrics']
    assert metrics['completion_failure'] == 'reasoning_only_exhaustion'
    assert metrics['retries'] == 0
