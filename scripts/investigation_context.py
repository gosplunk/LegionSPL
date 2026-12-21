"""Shared context storage across script and package import entry points."""
from contextvars import ContextVar

MODELS: ContextVar[dict[str, str] | None] = ContextVar("agtsmith_model_assignments", default=None)
# Private transport credentials never enter the yielded/loggable model snapshot.
PROVIDERS: ContextVar[dict | None] = ContextVar("agtsmith_provider_assignments", default=None)
# A companion worker may bind a verified TLS context without changing shared settings.
SPLUNK_TRANSPORT: ContextVar = ContextVar("agtsmith_scoped_splunk_transport", default=None)
# An explicit companion collection can cap accepted MCP response bytes. Normal
# investigations have no companion allowance installed in this context.
EVIDENCE_RESPONSE_BUDGET: ContextVar = ContextVar("agtsmith_evidence_response_budget", default=None)
DEADLINE: ContextVar[float | None] = ContextVar("agtsmith_investigation_deadline", default=None)
# A graph node's identity-scoped inventory, never another connection's global
# Data Domains snapshot. ContextVar keeps simultaneous investigations isolated.
SOURCE_ENVIRONMENT: ContextVar = ContextVar("legion_source_environment", default=None)


class InvestigationCancelled(RuntimeError):
    """The owner cancelled this run; no new external call may begin."""


# Set only on the authenticated analyst's streaming request. A preview is
# delivered to that request independently of case persistence and graph receipts.
FINDING_PREVIEW = ContextVar("legion_finding_preview", default=None)

CANCEL = ContextVar("agtsmith_investigation_cancel", default=None)


def check_investigation_cancelled() -> None:
    event = CANCEL.get()
    if event is not None and event.is_set():
        raise InvestigationCancelled("investigation_cancelled")
