"""Optional prompt guidance cannot fabricate SPL or read evaluator fixtures."""
import json
from pathlib import Path
from unittest import mock

import spl_writer_prompt as prompts


def test_optional_query_preserves_literal_bytes_or_is_absent():
    query = 'search index=lab message="two  spaces ... retained"\n| stats count'
    assert prompts._truncate_query(query, max_len=len(query)) == query
    assert prompts._truncate_query(query, max_len=len(query) - 1) == ""


def test_real_template_example_is_omitted_whole_when_over_budget():
    template = prompts.TEMPLATES[0]
    long_query = 'search index=lab note="' + 'x' * 400 + '" | table note'
    with mock.patch.object(prompts, '_intent_templates', return_value=[template]), \
         mock.patch.object(prompts, 'template_to_query_args', return_value={'query': long_query}):
        examples = prompts.few_shot_examples_for_intent(template.intent, max_examples=1)
        rendered = prompts.build_writer_system_prompt(intent=template.intent, max_few_shots=1)
    assert examples == []
    assert 'Few-shot gold examples' not in rendered
    assert ' ... | table' not in rendered


def test_complete_example_reaches_formatted_output_without_literal_mutation():
    template = prompts.TEMPLATES[0]
    query = 'search index=lab note="two  spaces" | stats count'
    with mock.patch.object(prompts, '_intent_templates', return_value=[template]), \
         mock.patch.object(prompts, 'template_to_query_args', return_value={'query': query}):
        examples = prompts.few_shot_examples_for_intent(template.intent, max_examples=1)
    assert len(examples) == 1
    assert examples[0]['tool_args']['query'] == query
    assert json.dumps(query) in prompts.format_few_shot_block(examples)


def test_runtime_prompt_entry_points_never_read_benchmark_files():
    reads = []
    original = Path.read_text

    def record(path, *args, **kwargs):
        if 'benchmarks' in path.parts:
            reads.append(str(path))
        return original(path, *args, **kwargs)

    with mock.patch.object(Path, 'read_text', record):
        for intent in ('windows_sysmon_activity', 'linux_auth_failures', 'splunk_internal_health'):
            prompts.build_writer_system_prompt(intent=intent)
            prompts.build_repair_system_prompt(intent=intent)
            prompts.build_standalone_writer_system_prompt(intent=intent)
    assert reads == []


def test_oversized_canonical_hint_is_not_delivered_as_fragment():
    query = 'search index=lab note="' + 'x' * 1000 + '" | stats count'
    payload = prompts.build_writer_user_payload(
        question='Count events in index=lab.', planner_output={},
        canonical_template_query=query, compact=True,
    )
    assert not payload.get('canonical_template_query')
    assert ' ... ' not in json.dumps(payload)
