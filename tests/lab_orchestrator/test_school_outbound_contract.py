"""Exercise the real native envelope boundary, without a worker or GPU."""
from types import SimpleNamespace
from unittest.mock import patch
import pytest
from services.lab_orchestrator import school_native
from spl_qlora_model_lab.store import Conflict
class Store:
    def __init__(self):self.rows={}
    def get(self,kind,key):return self.rows[kind,key]
    def put(self,kind,key,value):
        if (kind,key)in self.rows and self.rows[kind,key]!=value:raise Conflict('immutable identity')
        self.rows[kind,key]=value
@pytest.fixture
def system():
    c=SimpleNamespace(ledger=Store());task={'run_id':'lab_'+'1'*32}
    with patch('services.lab_orchestrator.jupiter_managed.settings',return_value={'installation_id':'2'*32}),patch('services.lab_orchestrator.jupiter_managed.wait_for_result',return_value={'outcome':'completed'})as wait:
        yield c,task,wait
def test_school_uses_registered_outbound_contract_not_old_frozen_managed_allowlist(system):
    c,task,wait=system;args={'spec':{'id':'lab_'+'3'*32}}
    assert school_native.outbound(c,task,'school_execute',args)=={'outcome':'completed'}
    assert c.ledger.get('lab_worker_dispatch',task['run_id'])=={'job_id':task['run_id'],'installation_id':'2'*32,'operation':'school_execute','arguments':args}
    wait.assert_called_once_with(c,task['run_id'],'school_execute')
def test_exact_duplicate_keeps_same_dispatch_identity(system):
    c,task,wait=system
    school_native.outbound(c,task,'school_control',{'run_id':'lab_'+'3'*32,'control':'pause'})
    school_native.outbound(c,task,'school_control',{'run_id':'lab_'+'3'*32,'control':'pause'})
    assert len(c.ledger.rows)==1
def test_conflicting_duplicate_is_rejected_before_wait(system):
    c,task,wait=system
    school_native.outbound(c,task,'school_control',{'control':'pause'})
    wait.reset_mock()
    with pytest.raises(Conflict):school_native.outbound(c,task,'school_control',{'control':'stop'})
    wait.assert_not_called()
def test_unrelated_operations_cannot_enter_school_route(system):
    c,task,wait=system
    with pytest.raises(ValueError):school_native.outbound(c,task,'training_launch',{})
    assert not c.ledger.rows
    wait.assert_not_called()
