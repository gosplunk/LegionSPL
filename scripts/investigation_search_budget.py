"""Transport enforcement of the investigation's shared search allowance.

Graph reservations plan work. Only dispatch consumes this allowance; replaying
a durable response does not. The answer reservation requires an explicit scope
entered by the graph after its independent execution-authority check.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock

DEFAULT_SEARCH_LIMIT = 5
MAX_SEARCH_LIMIT = 32
_BUDGET = ContextVar('legion_search_dispatch_budget', default=None)
_ANSWER = ContextVar('legion_authorized_answer_dispatch', default=False)


class InvestigationSearchBudgetExceeded(PermissionError):
    """No external search was dispatched for this attempt."""


def configured_search_limit():
    from scripts.runtime_config import get_runtime_setting
    try:
        return max(0, min(MAX_SEARCH_LIMIT, int(get_runtime_setting('AGTSMITH_MAX_EVIDENCE_QUERIES', str(DEFAULT_SEARCH_LIMIT)))))
    except (ValueError, TypeError):
        return DEFAULT_SEARCH_LIMIT


@contextmanager
def investigation_search_budget(prior_receipts=()):
    limit = configured_search_limit()
    used = sum(row.get('tool') == 'splunk_run_query' for row in prior_receipts if isinstance(row, dict))
    receipt = {'limit': limit, 'used': used, 'remaining': max(0, limit-used),
               'reserved_answer': 1 if limit > used else 0, 'blocked_attempts': 0,
               'accounting': 'actual_dispatch_including_prior_durable_receipts'}
    token = _BUDGET.set((receipt, Lock()))
    answer_token = _ANSWER.set(False)
    try:
        yield receipt
    finally:
        _ANSWER.reset(answer_token)
        _BUDGET.reset(token)


@contextmanager
def authorized_answer_dispatch(enabled=True):
    token = _ANSWER.set(bool(enabled))
    try:
        yield
    finally:
        _ANSWER.reset(token)


def _check(receipt):
    available = receipt['remaining']
    if available <= 0 or (not _ANSWER.get() and available <= receipt['reserved_answer']):
        receipt['blocked_attempts'] += 1
        reason = 'investigation_search_budget_exhausted' if available <= 0 else 'investigation_answer_search_reserved'
        raise InvestigationSearchBudgetExceeded(reason)


def search_dispatch_budget_snapshot():
    """Provide the graph with the live transport budget without transferring ownership."""
    active = _BUDGET.get()
    if active is None:
        return None
    receipt, lock = active
    with lock:
        return dict(receipt)


def check_search_dispatch(tool):
    if tool == "splunk_run_query":
        from scripts.case_operation_budget import check
        check("searches")
    active = _BUDGET.get()
    if active is not None and tool == 'splunk_run_query':
        receipt, lock = active
        with lock:
            _check(receipt)


def claim_search_dispatch(tool):
    if tool == "splunk_run_query":
        from scripts.case_operation_budget import claim
        claim("searches")
    active = _BUDGET.get()
    if active is None or tool != 'splunk_run_query':
        return
    receipt, lock = active
    with lock:
        _check(receipt)
        receipt['used'] += 1
        receipt['remaining'] = max(0, receipt['limit'] - receipt['used'])
        if _ANSWER.get():
            receipt['reserved_answer'] = 0
