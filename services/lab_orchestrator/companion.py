"""One explicitly marked development case, existing broker/exchange persistence."""
from datetime import datetime,timedelta,timezone
from pathlib import Path
import json
import sqlite3
import uuid
from .adapters import blocked

FIXTURE='legion-orchestrator-development-20261027'


def regression(controller,task,spec):
    from integrations.legion_companion.configuration import Configuration
    from integrations.legion_companion.exchange import Exchange
    from integrations.legion_companion.publisher import PublisherClient
    from integrations.legion_companion.verifier import BrokerVerifier
    from legion_companion import contracts as c
    configuration=Configuration(Path(__file__).resolve().parents[2]/'config/companion')
    health=configuration.check(force=True)
    if health.get('state') not in {'linked_available','linked_limited'}:
        return blocked('COMPANION_CONNECTION_UNVERIFIED',connection=health)
    settings,managed=configuration.settings(),configuration.managed()
    mappings=settings.get('principal_mappings',{})
    if mappings!={'devbot':'admin'}:
        return blocked('COMPANION_DEVELOPMENT_PRINCIPAL_MAPPING_REVIEW_REQUIRED')
    native_principal,owner='devbot','admin'
    http=configuration.http();capabilities=http.request('GET','/services/legion_companion/v1/capabilities')
    verifier=BrokerVerifier(http,mappings)
    exchange=Exchange(configuration.root/'exchange.sqlite',managed,verifier)
    created=False
    try:
        bundle=controller.ledger.get('lab_companion_fixture',FIXTURE)
    except KeyError:
        controller.reserve(task,companion_cases=1)
        now=datetime.now(timezone.utc)
        stamp=lambda t:t.isoformat().replace('+00:00','Z')
        marker='SIMULATED CONTENT / real persistence integration; no model or search executed.'
        manifest={'schema_version':'legion.case/1.0','workspace_id':managed['workspace_id'],
                  'origin_instance_id':managed['origin_instance_id'],'case_id':FIXTURE,'revision':1,'parent_revision':None,
                  'title':'DEVELOPMENT · Legion orchestrator persistence check','original_question':'Verify development case persistence and retry attribution without executing an investigation.',
                  'owner':{'issuer':'legion:'+managed['origin_instance_id'],'subject':owner},'status':'closed',
                  'scope':{'connection_id':'splunk-primary','sources':[],'earliest':None,'latest':None,'time_basis':'not_recorded'},
                  'entities':[],'brief':marker,'open_questions':[],'evidence_ids':[],'source_node_ids':[],
                  'created_at':stamp(now),'updated_at':stamp(now),'expires_at':stamp(now+timedelta(days=1,seconds=-60)),
                  'extensions':{'purpose':'central lab bounded integration','controller_job_id':task['run_id'],'requested_by':spec['actor'],'evidence_scope':'pipeline_plumbing_only'}}
        bundle={'schema_version':c.PROTOCOL,'operation_id':str(uuid.uuid5(uuid.NAMESPACE_URL,FIXTURE+':publication')),
                'expected_parent':None,'manifest':manifest,'evidence':[],
                'history':[{'event_id':FIXTURE+':note','kind':'development_integration_note','actor':spec['actor'],
                            'owner':owner,'at':stamp(now),'text':marker,'origin':'Legion lab orchestrator'}],
                'policy':{'owner':native_principal,'readers':[],'annotators':[],'executors':[],
                          'sharing_policy_id':'private-30d','retention_days':1}}
        c.bundle(bundle)
        controller.ledger.put('lab_companion_fixture',FIXTURE,bundle)
        created=True
    c.bundle(bundle)
    broker=PublisherClient(http,owner)
    try:
        publication=broker.request('POST','/services/legion_companion/v1/publications',bundle)
        repeated=broker.request('POST','/services/legion_companion/v1/publications',bundle)
        if publication.get('state')!='committed' or publication!=repeated:
            return {'outcome':'needs_reconciliation','code':'COMPANION_PUBLICATION_NOT_EXACTLY_RETAINED','case_id':FIXTURE}
        key=c.case_key(bundle['manifest'])
        snapshot={'case_key':key,'manifest':bundle['manifest'],'manifest_sha256':c.digest(bundle['manifest']),
                  'evidence':bundle['evidence'],'history':bundle['history'],'activities':[],
                  'publication':'committed','freshness':'unknown','operations':[],'policy_version':1}
        proof=verifier(owner,key,False,snapshot)
        snapshot['published_at']=proof['published_at']
        operation=str(uuid.uuid5(uuid.NAMESPACE_URL,FIXTURE+':import'))
        first=exchange.import_snapshot(native_principal,snapshot,operation)
        again=exchange.import_snapshot(native_principal,snapshot,operation)
        if first!=again:raise ValueError('Continuation retry changed its receipt')
        reopened=exchange.open(owner,first['locator']);refreshed=exchange.open(owner,first['locator'])
        if reopened!=refreshed or reopened['history']!=bundle['history']:
            raise ValueError('Readback content changed')
        with exchange.db() as db:
            copies=db.execute('SELECT count(*) FROM projections WHERE case_key=?',(key,)).fetchone()[0]
        if copies!=1:raise ValueError('Duplicate case projection')
        return {'outcome':'completed','connection':{'state':health['state'],'directions':health['directions']},
                'native_version':capabilities['version'],'exchange_contract':capabilities['schema_version'],
                'case_id':FIXTURE,'case_key':key,'case_revision':1,'manifest_sha256':snapshot['manifest_sha256'],
                'history_sha256':c.digest(bundle['history']),'source_note_count':len(reopened['history']),
                'attribution':{'controller_requester':bundle['manifest']['extensions']['requested_by'],'legion_owner':owner,'native_owner':native_principal},
                'publication_receipt_sha256':c.digest(publication),'import_receipt_sha256':c.digest(first),
                'online_native_content_proof_sha256':c.digest(proof),'continuation_url':managed['legion_url']+'/companion/cases/'+first['locator'],
                'new_case_allocated':created,'case_copies':copies,'retry_duplicate_notes':False,
                'search_jobs':0,'model_calls':0,'scope':'REAL verified-TLS broker publication, native content/hash/access proof, Legion import/reopen and idempotent retry; simulated note content; no analysis or native note mutation'}
    except c.Error as exc:
        return blocked('COMPANION_'+exc.code.upper(),case_id=FIXTURE,http_status=exc.status,
                       limitation='Retain this exact publication identity; never create a second test case to retry')
