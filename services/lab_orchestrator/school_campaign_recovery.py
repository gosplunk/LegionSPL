"""One audited same-run retry after a failed pre-model visibility check."""
import json
from spl_qlora_model_lab.store import digest,Conflict
from .school_campaign_policy import PROGRAM
def permit(c,oid,prior):
    try:r=c.ledger.get('school_campaign_preload_recovery',oid)
    except KeyError:return None
    op=c.ledger.get('school_operation',oid)
    if op['program_id']!=PROGRAM or r['failed_attempt']!=2 or r['maximum_attempt']!=3 or digest(prior)!=r['failed_result_sha256']:
        raise Conflict('Preload recovery identity differs')
    return r
def projection(c,oid,prior):
    r=permit(c,oid,prior)
    if not r:return prior
    try:
        later=c.ledger.get('school_campaign_attempt_result',oid+':3')
        if later.get('attempt')!=3:raise Conflict('Recovered attempt identity differs')
        return later
    except KeyError:pass
    with c.ledger._connect()as db:
        row=db.execute("SELECT body FROM events WHERE run_id=? AND event='SCHOOL_OBSERVATION' AND json_extract(body,'$.attempt')=3 ORDER BY seq DESC LIMIT 1",(oid,)).fetchone()
    if row:return json.loads(row[0])
    return {**prior,'state':'paused','error':None,'last_attempt_state':'failed','last_attempt_error':prior.get('error'),
            'recovery_authority':r['id'],'activity':'Failed pre-model attempt retained; verified optimizer checkpoint awaits the single authorized same-run recovery'}
def record(c,oid,value):
    try:prior=c.ledger.get('school_result',oid)
    except KeyError:return False
    r=permit(c,oid,prior)
    if not r or value.get('attempt')!=3:return False
    key=oid+':3'
    try:
        old=c.ledger.get('school_campaign_attempt_result',key)
        if old['state']!=value['state']:raise Conflict('Recovered terminal result cannot change')
    except KeyError:c.ledger.put('school_campaign_attempt_result',key,value)
    return True
