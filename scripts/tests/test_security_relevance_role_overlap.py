"""A general-purpose role can share the specialist's provider assignment."""
from hashlib import sha256
from unittest.mock import Mock

import pytest

import langgraph_multi_model_soc as graph
from investigation_evidence import build_evidence_packet
from scripts.investigation_context import PROVIDERS
from scripts.tests.specialist_provider_fixture import unit_interpretation
from scripts.tests.test_native_summary_fallback import state


@pytest.fixture
def configured():
    def install(analyst="local-generalist", evidence="site-review", summary="site-review"):
        from scripts.model_provider_config import canonical_role_key
        rows = {"security_reviewer": "site-review:latest", "evidence_reviewer": evidence,
                "final_summary": summary, "analyst_reviewer": analyst}
        snapshot = {canonical_role_key(role): {"model": model, "assignment_explicit": True,
                    "endpoint": "http://127.0.0.1:11434", "provider": "ollama"}
                    for role, model in rows.items()}
        return PROVIDERS.set(snapshot)
    tokens = []
    def apply(**roles):
        tokens.append(install(**roles))
    yield apply
    for token in reversed(tokens):
        PROVIDERS.reset(token)


def operational_state():
    current = state([{"host": "boiler", "count": "8"}])
    question = current['question']
    current['security_relevance'] = {'profile': 'operational',
        'question_sha256': sha256(question.encode()).hexdigest()}
    current['investigation_evidence'] = build_evidence_packet(question,
        {'selected_tool': 'splunk_run_query', 'query_args': current['final_plan']['tool_args'],
         'execution_status': 'complete', 'supported': True, 'spl_results_preview': [{'count': 8}],
         'rows_returned': 1})
    return current


def test_operational_evidence_uses_actual_separate_role(configured, monkeypatch):
    configured()
    model = Mock(side_effect=lambda **kw: unit_interpretation(kw['user_payload']))
    monkeypatch.setattr(graph, '_call_ollama_json', model)
    out = graph.analyst_evidence_review_node(operational_state())
    model.assert_called_once()
    call = model.call_args.kwargs
    assert (call['model'], call['call_role']) == ('local-generalist', 'analyst_reviewer')
    assert call['context_manifest']['graph_node'] == 'analyst_evidence_review'
    assert out['investigation_analysis']['model'] == call['model']
    assert out['investigation_analysis']['role'] == call['call_role']


def test_optional_roles_all_shared_keep_verified_answer_and_downstream_validation(configured, monkeypatch):
    configured(analyst="site-review:latest")
    current = operational_state()
    model = Mock(side_effect=AssertionError("operational specialist dispatch"))
    monkeypatch.setattr(graph, '_call_ollama_json', model)
    monkeypatch.setattr(graph, '_summarize_with_timeout', model)
    review = graph.analyst_evidence_review_node(current)
    assert review['investigation_analysis']['reason'] == 'distinct_operational_reviewer_unavailable'
    validation = graph.spl_validate_node({**current, 'writer_output': current['final_plan']})
    assert validation['final_plan'] == current['final_plan'] and 'validation_ok' not in validation
    assert validation['spl_validation_output']['source'] == 'optional_review_skipped'
    out = graph.summarize_node(current)['output']
    assert out['runtime_routing']['decisions']['summary']['reason_code'] == 'SUMMARY_DISTINCT_OPERATIONAL_MODEL_UNAVAILABLE'
    assert 'count=8' in out['summary']
    model.assert_not_called()


def test_separate_assigned_roles_stay_with_operational_work(configured, monkeypatch):
    configured(evidence="evidence-generalist", summary="summary-generalist")
    current = operational_state()
    evidence = Mock(side_effect=lambda **kw: unit_interpretation(kw['user_payload']))
    summary = Mock(return_value="- Eight events.\n- Counts use the requested window.\n- The host is boiler.")
    monkeypatch.setattr(graph, '_call_ollama_json', evidence)
    monkeypatch.setattr(graph, '_summarize_with_timeout', summary)
    graph.analyst_evidence_review_node(current)
    graph.summarize_node(current)
    assert evidence.call_args.kwargs['call_role'] == 'evidence_reviewer'
    assert evidence.call_args.kwargs['model'] == 'evidence-generalist'
    assert summary.call_args.kwargs['model'] == 'summary-generalist'
