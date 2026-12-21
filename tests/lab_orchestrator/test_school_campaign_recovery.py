"""CPU-only recovery authority checks; prior terminal evidence remains immutable."""
from unittest.mock import patch
import pytest
from spl_qlora_model_lab.store import digest
from services.lab_orchestrator import school_campaign_recovery as r
from services.lab_orchestrator.school_campaign_policy import PROGRAM
OID='fixture-run'
PRIOR={'state':'failed','attempt':2,'error':'GPU_PROCESS_VISIBILITY_UNAVAILABLE'}
AUTH={'id':OID,'failed_attempt':2,'maximum_attempt':3,'failed_result_sha256':digest(PRIOR)}
class DB:
 def __enter__(self):return self
 def __exit__(self,*args):pass
 def execute(self,*args):return self
 def fetchone(self):return None
class Ledger:
 def __init__(self,auth=AUTH,program=PROGRAM):self.entities={('school_campaign_preload_recovery',OID):auth,('school_operation',OID):{'program_id':program},('school_result',OID):dict(PRIOR)}
 def get(self,k,i):return self.entities[k,i]
 def put(self,k,i,v):assert(k,i)not in self.entities;self.entities[k,i]=v
 def _connect(self):return DB()
class C:
 def __init__(self,**kwargs):self.ledger=Ledger(**kwargs)
def test_approved_preload_pause_keeps_failure():
 c=C();p=r.projection(c,OID,PRIOR)
 assert p['state']=='paused'and p['last_attempt_state']=='failed'
 assert c.ledger.get('school_result',OID)==PRIOR
def test_attempt_three_completed_is_separate_terminal():
 c=C();value={'state':'completed','attempt':3}
 assert r.record(c,OID,value)
 assert r.projection(c,OID,PRIOR)==value
 assert c.ledger.get('school_result',OID)==PRIOR
def test_no_automatic_fourth_attempt():
 c=C();assert not r.record(c,OID,{'state':'completed','attempt':4})
@pytest.mark.parametrize('kwargs',[{'program':'other'},{'auth':{**AUTH,'maximum_attempt':4}},{'auth':{**AUTH,'failed_result_sha256':'changed'}}])
def test_wrong_identity_or_allowance_rejected(kwargs):
 with pytest.raises(Exception,match='identity differs'):r.projection(C(**kwargs),OID,PRIOR)
