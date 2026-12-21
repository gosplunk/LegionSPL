"""The relevance referee uses the configured analyst and never supplies an answer search."""
from unittest.mock import Mock

import pytest

from scripts import security_relevance_peer as peer
from scripts.investigation_context import InvestigationCancelled
from scripts.model_provider_config import canonical_role_key


@pytest.fixture()
def models(monkeypatch):
    assignments = {
        peer.ROLE: {"model": "local-analyst:3b", "endpoint": "http://192.168.50.8:11434"},
        "security_reviewer": {"model": "security-specialist:8b", "endpoint": "http://192.168.50.8:11434"},
    }
    monkeypatch.setattr(peer, "resolve_role_assignment", assignments.__getitem__)
    transport = Mock(return_value={"verdict": "operational"})
    monkeypatch.setattr(peer, "call_ollama_json", transport)
    return assignments, transport


@pytest.mark.parametrize("verdict", ["security", "operational", "uncertain"])
def test_one_grounded_local_call_and_strict_verdict(models, verdict):
    _, transport = models
    transport.return_value = {"verdict": verdict}
    result = peer.assess_security_relevance("Why are these attempts failing?", planner_intent="event_frequency")
    assert result == {"role": peer.ROLE, "model": "local-analyst:3b", "verdict": verdict,
                      "reason": "peer_" + verdict, "status": "uncertain" if verdict == "uncertain" else "decided"}
    kw = transport.call_args.kwargs
    assert transport.call_count == 1
    assert canonical_role_key(kw["call_role"]) == "OLLAMA_MODEL_ANALYST_REVIEWER"
    assert kw["model"] == result["model"] and kw["host"] == "http://192.168.50.8:11434"
    assert kw["strict_response"] and kw["response_schema"]["additionalProperties"] is False
    assert kw["user_payload"] == {"question": "Why are these attempts failing?", "planner_intent": "event_frequency"}
    assert kw["timeout"] <= 15 and kw["generation_options"]["num_predict"] <= 128
    assert kw["context_manifest"]["role"] == peer.ROLE and kw["context_manifest"]["within_budget"]
    assert kw["raw_text_preview_limit"] == 0 and kw["trust_env"] is False


@pytest.mark.parametrize("reply", [None, {}, {"verdict": "no"}, {"verdict": "operational", "tool": "lookup"},
                                   {"verdict": ["operational"]}, "operational"])
def test_malformed_response_cannot_skip_review(models, reply):
    models[1].return_value = reply
    result = peer.assess_security_relevance("Explain this pattern")
    assert (result["verdict"], result["status"]) == ("uncertain", "invalid")
    assert models[1].call_count == 1


def test_provider_timeout_abstains_without_retry_or_leaking_error(models):
    _, transport = models
    transport.side_effect = TimeoutError("private provider error")
    result = peer.assess_security_relevance("Explain this pattern")
    assert result["verdict"] == "uncertain" and result["status"] == "unavailable"
    assert "private provider error" not in str(result) and transport.call_count == 1


def test_cancellation_is_preserved(models):
    models[1].side_effect = InvestigationCancelled("cancelled")
    with pytest.raises(InvestigationCancelled):
        peer.assess_security_relevance("Explain this pattern")


def test_complete_objective_required(models):
    _, transport = models
    assert peer.assess_security_relevance("A" * 3000 + " investigate a possible breach")["reason"] == "peer_input_over_budget"
    assert peer.assess_security_relevance(" ")["reason"] == "peer_missing_objective"
    transport.assert_not_called()


@pytest.mark.parametrize("model,endpoint,reason", [
    ("security-specialist:8b", "http://127.0.0.1", "peer_shares_security_model"),
    ("remote-model:cloud", "http://127.0.0.1", "peer_local_model_unavailable"),
    ("remote-model:13b-cloud", "http://127.0.0.1", "peer_local_model_unavailable"),
    ("local-analyst:3b", "https://1.1.1.1/v1", "peer_local_model_unavailable"),
    ("", "http://127.0.0.1", "peer_local_model_unavailable"),
])
def test_private_generalist_only(models, model, endpoint, reason):
    assignments, transport = models
    assignments[peer.ROLE].update(model=model, endpoint=endpoint)
    result = peer.assess_security_relevance("Explain the drop in activity")
    assert result["reason"] == reason and result["verdict"] == "uncertain"
    transport.assert_not_called()


def test_private_customer_dns_requires_private_addresses(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *_a, **_k: [(2, 1, 6, "", ("10.42.0.1", 11434))])
    assert peer._local_endpoint("http://compute.customer.test:11434")
    monkeypatch.setattr("socket.getaddrinfo", lambda *_a, **_k: [(2, 1, 6, "", ("1.1.1.1", 443))])
    assert not peer._local_endpoint("https://compute.customer.test")
