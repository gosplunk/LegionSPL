from copy import deepcopy
from pathlib import Path
import json
import sys
import uuid
import pytest
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
import integrations.legion_companion
from integrations.legion_companion.exchange import Exchange
from integrations.legion_companion.exporter import Exporter
from legion_companion import contracts as c
import case_store
import case_workspace_store


@pytest.fixture
def local(tmp_path,monkeypatch):
    for key in ['AGTSMITH_CASE_DB_DSN','AGTSMITH_CASE_DB_HOST','AGTSMITH_CASE_BACKEND']:monkeypatch.delenv(key,raising=False)
    monkeypatch.setattr(case_store,'CASE_ROOT',tmp_path)
    monkeypatch.setattr(case_store,'SQLITE_CASE_DB_PATH',tmp_path/'cases.sqlite')
    config={'workspace_id':'workspace','origin_instance_id':'legion','principal_mappings':{'alice':'analyst'}}
    exchange=Exchange(tmp_path/'private'/'exchange.sqlite',config,lambda *args:None)
    exporter=Exporter(exchange,config)
    return exporter


def create_case(*,session_id='untrusted-session',claim_owner='analyst'):
    from investigation_evidence import build_evidence_packet
    result={'question':'Which records were retained?','supported':True,'execution_status':'complete',
        'rows_returned':2,'selected_tool':'splunk_run_query','request_id':'request-one','recorded_actor':'analyst',
        'query_args':{'query':'search index=fixture | head 2','earliest_time':100,'latest_time':200},
        'spl_results_preview':[{'_time':'original-time','_raw':'same duplicate'},{'_time':'original-time','_raw':'same duplicate'}],
        'private_prompt':'MUST NEVER CROSS THE EXPORT BOUNDARY'}
    result['investigation']={'version':'2.0','evidence':build_evidence_packet(result['question'],result),'analysis':{},'pivots':[]}
    # IDs are built by the real public evidence projection from these saved rows.
    context=case_store.persist_case_result(session_id=session_id,question=result['question'],result_body=result,
        graph_case_state={'private':'secret checkpoint'},node_type='investigation',case_id=None,parent_node_id=None)
    if claim_owner:
        conn=case_store._connect()
        conn.execute('INSERT INTO investigation_request_checkpoints(username,client_submission_id,schema_version,payload_sha256,status,owner_token,request_id,case_id,node_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
            (claim_owner,'test_submission_012345','1.0','a'*64,'completed','private-owner-token','request-one',context['case_id'],context['node_id'],100,100))
        conn.commit();conn.close()
    return context


def test_export_is_immutable_authorized_and_preserves_original_identities(local):
    context=create_case();cid=context['case_id']
    first=local('analyst',cid,0)
    assert first==local('analyst',cid,0)==local('analyst',cid,1)
    records=first['evidence'][0]['records']
    assert len(records)==2 and records[0]['fields']==records[1]['fields'] and records[0]['record_id']!=records[1]['record_id']
    assert [row['ordinal'] for row in records]==[0,1]
    assert first['manifest']['case_id']==cid
    assert first['manifest']['source_node_ids']==[context['node_id']]
    assert first['manifest']['owner']['subject']=='analyst'
    assert first['history'][0]['actor']=='analyst'
    assert first['history'][0]['authorship']=='Recorded authenticated producer'
    assert 'MUST NEVER CROSS' not in json.dumps(first)
    assert 'secret checkpoint' not in json.dumps(first)
    with pytest.raises(c.Error) as error:local('different-principal',cid,1)
    assert error.value.status==404
    workspace=case_workspace_store.load_workspace(cid)
    case_workspace_store.update_metadata(cid,expected_revision=workspace['revision'],changes={'notes':'New local note'},actor='analyst')
    second=local('analyst',cid,0)
    assert second['manifest']['revision']==2 and second['manifest']['parent_revision']==1
    assert local('analyst',cid,1)==first
    assert any(item.get('text')=='New local note' and item.get('actor')=='analyst' for item in second['history'])


def test_unknown_historical_owner_is_not_inferred_from_session(local):
    context=create_case(session_id='analyst',claim_owner=None)
    with pytest.raises(c.Error) as error:local('analyst',context['case_id'],0)
    assert error.value.code=='ownership_unavailable'
    assert local.owner(context['case_id']) is None


def test_ambiguous_authenticated_root_ownership_denies_export(local):
    context=create_case();conn=case_store._connect()
    conn.execute('INSERT INTO investigation_request_checkpoints(username,client_submission_id,schema_version,payload_sha256,status,owner_token,request_id,case_id,node_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
        ('other','other_submission_012345','1.0','b'*64,'completed','private','request-two',context['case_id'],context['node_id'],100,100))
    conn.commit();conn.close()
    with pytest.raises(c.Error) as error:local('analyst',context['case_id'],0)
    assert error.value.code=='ownership_unavailable'


def test_locally_owned_cases_are_not_visible_to_other_legacy_principals(local):
    context=create_case()
    assert local.allowed('analyst',context['case_id'])
    assert not local.allowed('other',context['case_id'])


def test_large_public_packet_chunks_preserve_every_record_fact_and_original_order():
    from investigation_evidence import build_evidence_packet
    result={'selected_tool':'splunk_run_query','execution_status':'complete','supported':True,'rows_returned':100,'results_complete':True,
        'request_id':'isolated-large-packet','query_args':{'query':'search index=fixture | head 100','earliest_time':100,'latest_time':200},
        'spl_results_preview':[{'_raw':'retained literal log '+('x'*3000)+str(i),'_time':'original-source-time'} for i in range(100)]}
    packet=build_evidence_packet('Retained fixture records',result)
    original=deepcopy(packet)
    records=[{'record_id':r['id'],'ordinal':r['ordinal'],'fields':r['fields'],'source_refs':r['source_refs']} for r in packet['records']]
    item={'schema_version':'legion.evidence/1.0','case_id':'isolated-case','evidence_id':packet['packet_id'],'records':records,
          'packet_ref':packet['packet_id'],'coverage':Exporter._coverage(packet,records),'extensions':{'public_packet':packet}}
    chunks=Exporter._chunks(item)
    assert len(chunks)>1
    assert all(len(c.canonical(chunk))<=256*1024 for chunk in chunks)
    assert [row for chunk in chunks for row in chunk['records']]==records
    assert chunks[0]['evidence_id']==packet['packet_id'] and len({chunk['evidence_id'] for chunk in chunks})==len(chunks)
    facts={fact['id']:fact for chunk in chunks for fact in chunk['extensions']['public_packet']['facts']}
    positions={key:value for chunk in chunks for key,value in chunk['extensions']['source_packet']['fact_ordinals'].items()}
    reconstructed=deepcopy(packet)
    reconstructed['records']=[row for chunk in chunks for row in chunk['extensions']['public_packet']['records']]
    reconstructed['facts']=sorted(facts.values(),key=lambda fact:positions[fact['id']])
    assert c.digest(reconstructed)==c.digest(original)
    assert packet==original
    assert all(chunk['coverage']['complete_result_set'] is False for chunk in chunks)


@pytest.mark.parametrize('partial', [False, True])
def test_source_branches_export_exact_receipts_and_time_without_invented_parent_search(local, partial):
    import hashlib
    from investigation_evidence import build_evidence_packet
    from public_result_projection import project_public_result
    from integrations.legion_companion.publisher import freeze_public_projection
    context = create_case()
    workspace = case_workspace_store.load_workspace(context['case_id'])
    bounds = {'earliest_time': '1700000000', 'latest_time': '1700003600'}
    branches = [{'dataset': {'index': index, 'sourcetype': 'custom'},
        'status': 'failed' if partial and index == 'second' else 'complete',
        'query_args': {'query': 'search index=' + index + ' sourcetype=custom | head 100',
            **bounds, 'row_limit': 100}} for index in ['first', 'second']]
    result = {'question': 'Show the retained observations', 'selected_tool': 'splunk_run_query',
        'execution_status': 'incomplete' if partial else 'complete', 'supported': not partial,
        'partial_findings_supported': partial, 'results_complete': not partial,
        'requested_answer_complete': not partial, 'request_id': 'fixture-branch-export',
        'query_args': {'query': 'search (index=first sourcetype=custom) OR (index=second sourcetype=custom) | head 100', **bounds},
        'source_execution': {'version': 'source-execution/1', 'completed': True, 'branches': branches,
            'partial_sources': partial, 'unit': 'event_records', 'deduplication': 'none'},
        'spl_results_preview': [{**b['dataset'], '_raw': 'Original retained observation', '_time': '1700000300',
            'host': 'example-host'} for b in branches if b['status'] == 'complete'],
        'actual_mcp_dispatches': {'total_dispatched': 2, 'retained': 2, 'dropped': 0,
            'calls': [{'tool': 'splunk_run_query', 'purpose': 'source_answer_search',
                'query_sha256': hashlib.sha256(b['query_args']['query'].encode()).hexdigest(),
                **bounds, 'response_received': True, 'status': 'completed'} for b in branches]}}
    result['rows_returned'] = result['total_rows'] = len(result['spl_results_preview'])
    result['investigation'] = {'version': '2.0', 'evidence': build_evidence_packet(result['question'], result),
        'analysis': {}, 'pivots': []}
    public = project_public_result(result)
    assert public['execution_reproduction']['status'] == 'source_branches_available'
    nodes = [{'node_id': context['node_id'], 'parent_node_id': '', 'created_at': workspace['created_at'],
        'recorded_actor': 'analyst', 'result': public}]
    exported = local._project('analyst', 'alice', workspace, nodes, 1)
    freeze_public_projection(exported, str(uuid.uuid4()))  # Unchanged native exchange contract.
    assert exported['manifest']['scope']['earliest'] == 1700000000
    assert exported['manifest']['scope']['latest'] == 1700003600
    assert exported['manifest']['scope']['time_basis'] == 'absolute'
    item = exported['evidence'][0]
    assert 'executed_search' not in item
    assert item['extensions']['source_search_receipts'] == public['execution_reproduction']['source_queries']
    assert [r['record_id'] for r in item['records']] == [r['id'] for r in public['investigation']['evidence']['records']]
    assert item['extensions']['source_execution']['partial_sources'] is partial
