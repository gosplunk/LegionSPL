"""The provider transport may remove one fence. All validation remains in force."""
import hashlib
import json

import pytest

from scripts.writer_json import writer_json_text
from scripts.tests.test_writer_response_recovery import boundary, complete


TOOL = dict(selected_tool='splunk_run_query',
            tool_args=dict(query='search index=lab | eval field="a b" | table field',
                           earliest_time='124', latest_time='456', row_limit=90),
            confidence=1.0, reason='Bounded report.', caveats=[])
RAW = json.dumps(TOOL, indent=2)


def fenced(raw):
    return '```json\n' + raw + '\n```'


@pytest.mark.parametrize('content', [
    RAW, 'comment\n' + fenced(RAW), fenced(RAW) + ' comment', fenced(RAW) * 2,
    fenced(RAW)[:-1], fenced(RAW[:-1]), fenced(RAW + RAW), fenced('[' + RAW + ']'),
    fenced(RAW.replace('"query":', '"query":"bad", "query":')),
    fenced(RAW.replace('1.0', 'NaN')), fenced(RAW.replace('1.0', '1e1000')),
    fenced(RAW.replace('90', 'true')), fenced(RAW.replace('90', '0')),
    fenced(RAW.replace('splunk_run_query', 'other')), fenced('{}'),
    fenced(json.dumps(dict(TOOL, query='second'))),
    fenced(json.dumps(dict(TOOL, tool_args=dict(TOOL['tool_args'], extra='x')))),
    fenced(RAW).replace('```json', '```python'),
])
def test_no_rewrite(content):
    assert writer_json_text(content) == content


def test_preserves_text_and_other_roles():
    assert writer_json_text(' \n' + fenced(RAW) + '\t') == RAW
    assert writer_json_text(fenced(RAW).replace('\n', '\r\n')) == RAW.replace('\n', '\r\n')
    for role in ('planner', 'repair', 'reviewer', ''):
        assert writer_json_text(fenced(RAW), role) == fenced(RAW)


def test_ollama_keeps_original_evidence_and_makes_one_request(boundary):
    text = fenced(RAW)
    boundary.replies.append(complete(text))
    result = boundary.call()
    assert all(result[k] == v for k, v in TOOL.items())
    assert result['_raw_text_preview'] == text
    assert result['_raw_output_metadata']['response_content_sha256'] == hashlib.sha256(text.encode()).hexdigest()
    assert len(boundary.requests) == 1


def test_complete_fence_cannot_override_schema(boundary):
    from jsonschema.exceptions import ValidationError
    boundary.replies.append(complete(fenced(RAW)))
    with pytest.raises(ValidationError):
        boundary.call(response_schema={'type': 'object', 'required': ['missing']})
    assert len(boundary.requests) == 1


@pytest.mark.parametrize('state', [{'done_reason': 'length'}, {'done': False}])
def test_unfinished_output_stays_rejected(boundary, state):
    boundary.replies.append({**complete(fenced(RAW)), **state})
    with pytest.raises(ValueError):
        boundary.call()
    assert len(boundary.requests) == 1
