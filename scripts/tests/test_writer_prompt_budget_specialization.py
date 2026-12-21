"""Compact unrelated roles retain authority without the full literal tutorial."""
from unittest.mock import patch

from analyst_requirements import build_analyst_requirement_contract
from spl_prompt_packets import make_prompt_packet, ROLE_PACKET_BUDGETS
from spl_writer_prompt import (
    build_writer_system_prompt, RAW_RECORD_SEARCH_GUIDANCE,
    COMPACT_LITERAL_KIND_GUIDANCE, RECORD_RESULT_GUIDANCE,
)


def test_actual_offline_comparison_packets_fit_without_dropping_required_contracts():
    import run_phase5_prompt_rag_eval as runner
    packets = []
    def observe(role, system, payload, **kwargs):
        packet = make_prompt_packet(role, system, payload, **kwargs)
        if role == 'writer':
            assert packet.payload['analyst_requirement_contract'] == payload['analyst_requirement_contract']
            assert packet.payload['authoritative_requirements'] == payload['authoritative_requirements']
            assert packet.payload['requirement_identifier_guide'] == payload['requirement_identifier_guide']
            packets.append(packet)
        return packet
    with patch.object(runner, 'make_prompt_packet', side_effect=observe):
        result = runner.evaluate_context_variant(split='train', variant='compact', max_cases=2)
    assert result['model_calls'] == 0 and result['protected_eval21_accessed'] is False
    assert result['metrics']['budget_failures'] == 0
    assert ROLE_PACKET_BUDGETS['writer'] == 9000
    assert len(packets) == 2
    for packet in packets:
        assert packet.manifest['within_budget']
        assert 'native_event_population_complete' not in packet.payload['analyst_requirement_contract']['population_authority']
        assert COMPACT_LITERAL_KIND_GUIDANCE in packet.system_prompt
        assert 'row_limit alone never authorizes head or group truncation' in packet.system_prompt
        assert RAW_RECORD_SEARCH_GUIDANCE not in packet.system_prompt


def test_compact_population_keeps_true_completeness_and_matches_canonical_serialization():
    from analyst_requirements import compact_contract
    from spl_writer_prompt import build_writer_user_payload
    question='Show up to 20 PowerShell process creation records in index=fixture in the last hour.'
    contract=build_analyst_requirement_contract(question).to_dict()
    population=contract['population_authority']
    assert population['native_event_population_complete'] is True
    assert compact_contract(contract)['population_authority']==population
    payload=build_writer_user_payload(question=question, planner_output={},
        analyst_requirement_contract=contract, compact=True, allow_template_fallback=False)
    packet=make_prompt_packet('writer', build_writer_system_prompt(question=question,
        analyst_requirement_contract=contract, compact=True), payload)
    assert packet.payload['analyst_requirement_contract']['population_authority']==population
    assert packet.payload['authoritative_requirements']['population']==population


def test_real_literal_requirements_keep_the_full_guidance_even_with_uncertain_extraction():
    question = 'Show first 20 records containing "needle.exe" in index=fixture sourcetype=native.'
    contract = build_analyst_requirement_contract(question).to_dict()
    for strategy in ({}, {'raw_parse_required': True, 'roles': {'latency': {'mode': 'rex_required'}}}):
        prompt = build_writer_system_prompt(question=question, analyst_requirement_contract=contract,
            field_strategy_output=strategy, compact=True)
        assert RAW_RECORD_SEARCH_GUIDANCE in prompt
        assert COMPACT_LITERAL_KIND_GUIDANCE not in prompt
        assert '__LEGION_REX_SLOT_rx0__' in prompt


def test_activity_record_shape_keeps_its_mandatory_result_guidance():
    question = 'Show failed authentication activity in the last hour.'
    contract = build_analyst_requirement_contract(question).to_dict()
    prompt = build_writer_system_prompt(question=question, analyst_requirement_contract=contract, compact=True)
    assert RECORD_RESULT_GUIDANCE in prompt
    assert 'No grouping requested does not mean count' in prompt
    assert 'SPL stats count is valid' not in prompt
    assert COMPACT_LITERAL_KIND_GUIDANCE in prompt
