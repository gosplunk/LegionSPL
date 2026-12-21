"""Verified companion-only transport for existing search and parse hooks.

The shared Search Connection and its legacy defaults are unchanged. Only the
explicit companion worker installs this context, using managed fixed origins.
"""
from contextlib import contextmanager
import ssl
from urllib.parse import urlsplit
from legion_companion import contracts as c


class ResponseAllowance:
    def __init__(self,maximum):
        self.maximum=maximum
        self.accepted=0

    def accept(self,size):
        # Reject before parsing or retaining a response in graph/checkpoint state.
        if self.accepted+size>self.maximum:
            from scripts.case_operation_budget import CaseOperationBudgetExceeded
            raise CaseOperationBudgetExceeded('companion_evidence_response_byte_budget_exhausted')
        self.accepted+=size


@contextmanager
def collection_limits(seconds,maximum_response_bytes):
    import time
    from scripts.investigation_context import DEADLINE,EVIDENCE_RESPONSE_BUDGET
    existing=DEADLINE.get()
    deadline=DEADLINE.set(min(existing,time.monotonic()+seconds) if existing else time.monotonic()+seconds)
    allowance=ResponseAllowance(maximum_response_bytes)
    token=EVIDENCE_RESPONSE_BUDGET.set(allowance)
    try:yield allowance
    finally:
        EVIDENCE_RESPONSE_BUDGET.reset(token)
        DEADLINE.reset(deadline)


@contextmanager
def verified_investigation_transport(managed):
    from scripts.investigation_context import SPLUNK_TRANSPORT, MODELS
    endpoint=managed.get('api_url','')
    url=urlsplit(endpoint)
    c.require(url.scheme=='https' and url.hostname and not url.username and not url.password and url.path in ['','/'],
              'A managed HTTPS Splunk transport is required.','tls_validation_failed',503)
    context=ssl.create_default_context(cafile=managed['ca_bundle'])
    assignments=MODELS.get()
    c.require(assignments is not None,'Existing Investigation routing must be frozen.','unavailable',503)
    snapshot=dict(assignments,SPLUNK_MCP_URL=endpoint.rstrip('/')+'/services/mcp',SPLUNK_BASE_URL=endpoint.rstrip('/'))
    route_token=MODELS.set(snapshot)
    tls_token=SPLUNK_TRANSPORT.set(context)
    try:yield
    finally:
        SPLUNK_TRANSPORT.reset(tls_token)
        MODELS.reset(route_token)
