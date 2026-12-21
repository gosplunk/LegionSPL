"""Isolated static-contract and side-effect-refusal tests; no live operations."""
import copy
import json
from types import SimpleNamespace
from unittest.mock import patch
import pytest

from services.lab_orchestrator import school_campaign_execute as m
from services.lab_orchestrator import adapters, outbound_worker
from services.lab_orchestrator.contracts import validate_operation
from spl_qlora_model_lab.store import Conflict

JID = 'lab_' + '1' * 32
NOW = 1793843500


def args():
    return dict(program_id=m.PROGRAM, decision_session=m.SESSION,
                binding_sha256='a' * 64, mapping_sha256='b' * 64, kind='train',
                nonce='c' * 32, issued_at=NOW, expires_at=NOW + 120)


@pytest.mark.parametrize('kind', ['train', 'assess'])
def test_only_closed_kinds_are_statically_valid(kind):
    a = args(); a['kind'] = kind
    assert validate_operation(m.OPERATION, a) is a


@pytest.mark.parametrize('field', sorted(m.FIELDS))
def test_every_field_required(field):
    a = args(); del a[field]
    with pytest.raises(ValueError): validate_operation(m.OPERATION, a)


@pytest.mark.parametrize('field', ['command', 'code', 'path', 'spec', 'run_id',
                                 'runtime', 'checkpoint', 'enabled', 'phase'])
def test_caller_cannot_supply_executable_selection(field):
    a = args(); a[field] = 'anything'
    with pytest.raises(ValueError): validate_operation(m.OPERATION, a)


@pytest.mark.parametrize('field,value', [
    ('program_id', 'lab_' + '2' * 32), ('decision_session', 'other'),
    ('kind', 'baseline'), ('kind', 'resume'), ('kind', []), ('kind', True),
    ('binding_sha256', 'A' * 64), ('binding_sha256', 'a' * 63),
    ('mapping_sha256', 'B' * 64), ('mapping_sha256', 'x' * 64),
    ('nonce', 'C' * 32), ('nonce', 'c' * 31),
    ('issued_at', True), ('expires_at', False), ('issued_at', '1793843500'),
    ('issued_at', float('nan')), ('expires_at', float('inf')),
    ('issued_at', 10 ** 1000), ('issued_at', 0),
    ('expires_at', NOW), ('expires_at', NOW + 121),
    ('expires_at', m.END + 1),
])
def test_malformed_scope_enum_hash_nonce_and_clocks_rejected(field, value):
    a = args(); a[field] = value
    with pytest.raises(ValueError): validate_operation(m.OPERATION, a)


def test_static_validation_never_changes_at_wall_clock_expiry():
    with patch('time.time', side_effect=AssertionError('No clock read')):
        assert validate_operation(m.OPERATION, args()) == args()


class ReadOnlyLedger:
    def __init__(self, op): self.op = copy.deepcopy(op); self.reads = []
    def get(self, kind, key):
        if (kind, key) != ('lab_operation', JID): raise KeyError((kind,key))
        self.reads.append((kind, key))
        return copy.deepcopy(self.op)
    def put(self, *a, **kw): raise AssertionError('No durable mutation')


def system(tmp_path):
    op = dict(operation=m.OPERATION, arguments=args(), actor='existing-admin')
    def forbidden(*a, **kw): raise AssertionError('No side effect')
    c = SimpleNamespace(ledger=ReadOnlyLedger(op), state=tmp_path, reserve=forbidden)
    return c, dict(run_id=JID), op


def test_absent_final_model_metadata_refuses_without_side_effects(tmp_path, monkeypatch):
    c, task, op = system(tmp_path)
    (tmp_path/'jupiter-campaign-focused-execution-mapping.json').write_text(json.dumps({'enabled':True}))
    monkeypatch.setenv('JUPITER_CAMPAIGN_EXECUTION_ENABLED','1')
    with patch('subprocess.Popen',side_effect=AssertionError('No process')):
        with pytest.raises(Conflict):adapters.run(c,task,op)
    assert c.ledger.reads == [('lab_operation',JID)]
    assert m.OPERATION in outbound_worker.OPS  # Supported wire op; source readiness still mandatory.


def test_repeat_missing_metadata_never_reserves_or_reemits(tmp_path):
    c,task,op=system(tmp_path)
    for _ in range(2):
        with pytest.raises(Conflict):m.dispatch(c,task,op)


@pytest.mark.parametrize('mutation', ['job', 'operation', 'arguments'])
def test_retained_identity_mismatch_refuses(tmp_path, mutation):
    c, task, op = system(tmp_path)
    if mutation == 'job': task['run_id'] = 'lab_bad'
    elif mutation == 'operation': op['operation'] = 'school_campaign_preflight'
    else: op['arguments']['kind'] = 'assess'
    with pytest.raises(Conflict): m.dispatch(c, task, op)


def test_invalid_arguments_rejected_even_for_retained_task(tmp_path):
    c, task, op = system(tmp_path)
    op['arguments']['nonce'] = 'bad'; c.ledger.op = copy.deepcopy(op)
    with pytest.raises(ValueError): m.dispatch(c, task, op)
