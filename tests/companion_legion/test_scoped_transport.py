from pathlib import Path
import sys
import ssl
import pytest
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
import integrations.legion_companion
from integrations.legion_companion.scoped_transport import verified_investigation_transport
from integrations.legion_companion.inference_limits import retained_review_limits
from scripts.investigation_context import MODELS, SPLUNK_TRANSPORT
import runtime_config


def test_companion_collection_verifies_tls_without_altering_shared_settings(monkeypatch):
    import minimal_question_to_answer as mcp
    import spl_candidate_validation as parser
    before=runtime_config.get_splunk_mcp_url()
    token=MODELS.set({'OLLAMA_NUM_CTX':'16384','OLLAMA_NUM_PREDICT':'2048'})
    try:
        with verified_investigation_transport({'api_url':'https://192.0.2.10:9444','ca_bundle':None}):
            assert runtime_config.get_splunk_mcp_url()=='https://192.0.2.10:9444/services/mcp'
            assert runtime_config.get_splunk_base_url()=='https://192.0.2.10:9444'
            for context in [mcp._scoped_splunk_tls(),parser._scoped_splunk_tls()]:
                assert isinstance(context,ssl.SSLContext) and context.check_hostname and context.verify_mode==ssl.CERT_REQUIRED
        assert SPLUNK_TRANSPORT.get() is None
        assert runtime_config.get_splunk_mcp_url()==before
    finally:MODELS.reset(token)


def test_review_limits_are_context_local_and_actual_client_options_are_bounded(monkeypatch):
    import ollama_client
    snapshot={'OLLAMA_NUM_CTX':'16384','OLLAMA_NUM_PREDICT':'2048','OLLAMA_SECURITY_REVIEWER_NUM_CTX':'8192'}
    token=MODELS.set(snapshot)
    try:
        with retained_review_limits(4096,256):
            options=ollama_client.bounded_generation_options('security_reviewer')
            assert options['num_ctx']==4096 and options['num_predict']==256
        assert MODELS.get()==snapshot
    finally:MODELS.reset(token)


def test_collection_deadline_and_cumulative_mcp_response_bytes_are_context_local(monkeypatch):
    import httpx
    import runtime_config
    import scripts.minimal_question_to_answer as mcp
    from scripts.investigation_context import MODELS,DEADLINE,EVIDENCE_RESPONSE_BUDGET
    from integrations.legion_companion.scoped_transport import collection_limits
    from scripts.case_operation_budget import CaseOperationBudgetExceeded
    raw=b'{"jsonrpc":"2.0","result":{"rows":[{"raw":"retained fixture"}]}}'
    transport=httpx.MockTransport(lambda request:httpx.Response(200,content=raw))
    token=MODELS.set({'SPLUNK_MCP_URL':'https://isolated-managed.invalid/services/mcp'})
    payload={'method':'tools/call','params':{'name':'splunk_run_query'}}
    try:
        with httpx.Client(transport=transport) as client:
            with collection_limits(2,len(raw)) as allowance:
                assert 0<runtime_config.bound_investigation_timeout(180)<=2
                assert mcp.mcp_call(client,{},payload)[0]==200
                assert allowance.accepted==len(raw)
                with pytest.raises(CaseOperationBudgetExceeded):mcp.mcp_call(client,{},payload)
                assert allowance.accepted==len(raw)
            assert EVIDENCE_RESPONSE_BUDGET.get() is None and DEADLINE.get() is None
            # Companion absent: the established ordinary transport contract stays independent.
            assert mcp.mcp_call(client,{},payload)[0]==200
    finally:MODELS.reset(token)
