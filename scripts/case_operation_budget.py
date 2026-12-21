"""Outer, durable allowance shared by every collection branch and review call."""
from contextlib import contextmanager
from contextvars import ContextVar
from threading import RLock
import time

_ACTIVE = ContextVar('legion_case_operation_budget', default=None)

class CaseOperationBudgetExceeded(PermissionError):
    pass


def configured_limits():
    from runtime_config import get_runtime_setting
    from scripts.investigation_search_budget import configured_search_limit
    def setting(name, default, ceiling):
        try:
            return max(1, min(ceiling, int(get_runtime_setting(name, str(default)))))
        except (ValueError, TypeError):
            return default
    return {'searches': configured_search_limit(),
        'models': setting('AGTSMITH_MAX_INVESTIGATION_MODEL_CALLS', 12, 32),
        'seconds': setting('AGTSMITH_INVESTIGATION_TIMEOUT_SEC', 600, 3600), 'checks': 3}


@contextmanager
def operation_budget(limits, prior, *, started_at, persist):
    receipt = {'limits': dict(limits), 'searches': int(prior.get('searches', 0)),
        'models': int(prior.get('models', 0)), 'accounting': 'durably_claimed_before_dispatch'}
    token = _ACTIVE.set((receipt, RLock(), started_at + limits['seconds'], persist))
    try:
        yield receipt
    finally:
        _ACTIVE.reset(token)


def check(kind):
    active = _ACTIVE.get()
    if active is None:
        return
    receipt, lock, deadline, persist = active
    with lock:
        if time.time() >= deadline:
            raise CaseOperationBudgetExceeded('case_operation_time_budget_exhausted')
        if receipt[kind] >= receipt['limits'][kind]:
            raise CaseOperationBudgetExceeded('case_operation_' + kind + '_budget_exhausted')


def claim(kind):
    active = _ACTIVE.get()
    if active is None:
        return
    receipt, lock, deadline, persist = active
    with lock:
        check(kind)
        receipt[kind] += 1
        # If saving fails the external action must not start. The allowance is
        # conservative when a transport fails after this durable reservation.
        persist(dict(receipt))


def collecting_evidence():
    active = _ACTIVE.get()
    return active is not None and active[0]['limits']['searches'] > 0
