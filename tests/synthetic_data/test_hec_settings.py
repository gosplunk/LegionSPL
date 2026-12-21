import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from services.synthetic_data.hec_settings import HecSettingsStore, test_connection as probe_connection, send_test_event
from services.synthetic_data.target import TargetError

A = 'https://splunk-a.example:8089'
B = 'https://splunk-b.example:8089'
TOKEN_A = 'a' * 40
TOKEN_B = 'b' * 40


class HecSettingsTests(unittest.TestCase):
    def test_encrypted_save_replace_remove_and_connection_binding(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = HecSettingsStore(root / 'config' / 'fernet.key', root / 'state')
            first = store.save('a', A, 'https://splunk-a.example:8088', 'legionbench_dev', TOKEN_A)
            self.assertNotIn('token', first)
            self.assertEqual(TOKEN_A, store.load('a', A)['token'])
            self.assertFalse(store.summary('a', A)['has_custom_ca'])
            self.assertEqual('legionbench_dev', store.summary('a', A, ('legionbench_dev',))['index'])
            self.assertEqual('', store.summary('b', B)['index'])
            store.save('b', B, 'https://splunk-b.example:8088', 'legionbench_dev', TOKEN_B)
            store.save('a', A, 'https://splunk-a.example:8088', 'legionbench_dev', 'c' * 40)
            self.assertEqual(TOKEN_B, store.load('b', B)['token'])
            self.assertEqual('c' * 40, store.load('a', A)['token'])
            path = store._path('a', A)
            self.assertNotIn(('c' * 40).encode(), path.read_bytes())
            self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
            self.assertEqual(0o600, stat.S_IMODE(store.key_path.stat().st_mode))
            with self.assertRaises(TargetError): store.load('a', B)
            with self.assertRaises(TargetError): store.save('a', A, 'https://evil.example:8088', 'legionbench_dev', TOKEN_A)
            with self.assertRaises(TargetError): store.save('a', A, 'https://splunk-a.example:8088', 'main', TOKEN_A)
            store.remove('a', A)
            self.assertFalse(store.summary('a', A)['has_token'])
            self.assertEqual(TOKEN_B, store.load('b', B)['token'])

    def test_test_connection_sends_no_event_and_never_claims_index_scope(self):
        record = {'endpoint':'https://splunk-a.example:8088','index':'legionbench_dev','token':TOKEN_A}
        calls = []
        def fake(_record, path, **kwargs):
            calls.append((path, kwargs))
            if path.endswith('/health'): return 200, {'code':17}
            return 200, {'acks':{}}
        with patch('services.synthetic_data.hec_settings._request', side_effect=fake):
            result = probe_connection(record)
        self.assertEqual('CONNECTED_SCOPE_UNVERIFIED', result['status'])
        self.assertEqual('UNVERIFIED_NO_EVENT_SENT', result['index_access'])
        self.assertEqual(['/services/collector/health','/services/collector/ack'], [x[0] for x in calls])
        self.assertEqual(b'{"acks":[]}', calls[1][1]['body'])
        with patch('services.synthetic_data.hec_settings._request', side_effect=[(200, {'code':17}), (403, {'code':4})]):
            self.assertEqual('INVALID_TOKEN', probe_connection(record)['status'])
        with patch('services.synthetic_data.hec_settings._request', side_effect=OSError('down')):
            self.assertEqual('NETWORK_UNAVAILABLE', probe_connection(record)['status'])
        with patch('services.synthetic_data.hec_settings._request', side_effect=__import__('ssl').SSLError('bad certificate')):
            self.assertEqual('TLS_UNTRUSTED', probe_connection(record)['status'])

    def test_explicit_test_event_is_one_bounded_send(self):
        record = {'endpoint':'https://splunk-a.example:8088','index':'legionbench_dev','token':TOKEN_A}
        calls=[]
        def fake(_record,path,**kwargs):
            calls.append((path,kwargs))
            if path.endswith('/health'): return 200, {'code':17}
            if path.endswith('/event'): return 200, {'code':0,'ackId':9}
            if kwargs.get('body') == b'{"acks":[]}': return 200, {'acks':{}}
            return 200, {'acks':{'9':True}}
        with patch('services.synthetic_data.hec_settings._request',side_effect=fake):
            result=send_test_event(record)
        self.assertTrue(result['acknowledged'])
        self.assertEqual(1,sum(path.endswith('/event') for path,_ in calls))
        event=json.loads(next(kw['body'] for path,kw in calls if path.endswith('/event')))
        self.assertEqual('legionbench_dev',event['index'])
        self.assertEqual('legionlab/settings/hec-test',event['source'])
        with patch('services.synthetic_data.hec_settings._request',side_effect=[(200, {'code':17}), (200, {'acks':{}}), (400, {'code':7})]):
            denied=send_test_event(record)
        self.assertEqual('INDEX_MISSING_OR_NOT_ALLOWED',denied['status'])
        self.assertFalse(denied['acknowledged'])


if __name__ == '__main__': unittest.main()

class HecWorkerTests(unittest.TestCase):
    def test_worker_hec_only_preflight_requires_approval_retention_and_review(self):
        from services.synthetic_data import admin
        from services.synthetic_data.worker import HecOnlyBackend
        from services.synthetic_data.target import TargetPolicy
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            now=time.time()
            policy=TargetPolicy(connection_id='a', search_url=A, hec_url='https://splunk-a.example:8088',
                classification='dedicated_lab', approved_indexes=('legionbench_dev',), approved_by='admin',
                approved_at=now-1, hec_input_name='synthetic_dev', retention_ceiling_seconds=604800,
                risk_reviewed_by='admin', risk_reviewed_at=now-1, risk_inventory_hash='a'*64)
            record={'connection_id':'a','connection_url':A,'endpoint':policy.hec_url,
                    'index':'legionbench_dev','token':TOKEN_A}
            backend=HecOnlyBackend(policy,record,A,root)
            job={'connection_id':'a','index_name':'legionbench_dev','environment_id':'env'}
            with patch('services.synthetic_data.hec_settings.test_connection',return_value={'authenticated':True,'status':'CONNECTED_SCOPE_UNVERIFIED'}):
                denied=backend.preflight(job,{})
                self.assertIn('EFFECTIVE_RETENTION_UNVERIFIED',denied['blockers'])
                evidence={'indexes':{'legionbench_dev':{A:{'retention_seconds':604800,
                    'max_total_mib':1024,'enabled':True,'archive_enabled':False,'compatible':True}}},
                    'risk_inventory_hash':'a'*64,'scheduled_search_risk':{'reviewed':True},
                    'cim_acceleration_risk':{'reviewed':True}}
                with admin.db(root) as conn:
                    conn.execute('INSERT INTO capability_receipts(connection_id,environment_id,policy_approved_at,observed_at,result_json) VALUES(?,?,?,?,?)',
                        ('a','env',policy.approved_at,now,json.dumps(evidence)))
                ready=backend.preflight(job,{})
                self.assertTrue(ready['ready'],ready['blockers'])
                self.assertEqual('UNVERIFIED',ready['token_index_scope'])
                self.assertEqual('NOT_RUN',backend.qualify({}, {'environment_id':'env','realization_id':'real','fixture_hash':'hash'},lambda:None)['status'])
                import hashlib
                with admin.db(root) as conn:
                    conn.execute('INSERT INTO hec_scope_receipts(connection_id,token_hash,endpoint,index_name,observed_at,verdict) VALUES(?,?,?,?,?,?)',
                        ('a',hashlib.sha256(TOKEN_A.encode()).hexdigest(),policy.hec_url,'legionbench_dev',now,'SCOPE_MISMATCH'))
                self.assertIn('HEC_TOKEN_SCOPE_MISMATCH',backend.preflight(job,{})['blockers'])
                self.assertFalse(backend.preflight({'connection_id':'b','index_name':'legionbench_dev','environment_id':'env'}, {})['ready'])

    def test_admin_settings_do_not_publish_token_and_revoke_receipt(self):
        from services.synthetic_data import admin
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            with patch.object(admin,'STATE',root), patch.object(admin,'connection',return_value={'id':'primary','name':'test','url':A}), \
                 patch.dict(os.environ,{'LEGION_SYNTHETIC_KEY_FILE':str(root/'config'/'key')}):
                saved=admin.save_hec({'connection_id':'primary','endpoint':'https://splunk-a.example:8088',
                                      'index':'legionbench_dev','token':TOKEN_A},'admin')
                self.assertNotIn(TOKEN_A,json.dumps(saved))
                listed=admin.hec_settings()
                self.assertNotIn(TOKEN_A,json.dumps(listed))
                self.assertFalse(saved['approved_destination'])
                removed=admin.remove_hec({'connection_id':'primary'},'admin')
                self.assertFalse(removed['has_token'])
                with self.assertRaises(TargetError): admin.hec_store().load('primary',A)

    def test_admin_scope_inspection_distinguishes_exclusive_and_broad_token(self):
        from services.synthetic_data import admin
        from services.synthetic_data.target import TargetPolicy
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            policy=TargetPolicy(connection_id='primary',search_url=A,hec_url='https://splunk-a.example:8088',
                classification='dedicated_lab',approved_indexes=('legionbench_dev',),approved_by='admin',
                approved_at=time.time()-1,hec_input_name='synthetic_dev',retention_ceiling_seconds=604800)
            class Inspector:
                indexes=['legionbench_dev']
                show_token=True
                def __init__(self,*args,**kwargs): pass
                def rest(self,path):
                    content={'indexes':self.indexes,'index':'legionbench_dev','useACK':'1','disabled':'0'}
                    if self.show_token: content['token']=TOKEN_A
                    return {'entry':[{'name':'synthetic_dev','content':content}]}
            with patch.object(admin,'STATE',root), patch.object(admin,'connection',return_value={'id':'primary','name':'test','url':A}), \
                 patch.object(admin,'load_policy',return_value=policy),patch.object(admin,'credential_store') as credentials, \
                 patch('services.synthetic_data.target.NativeSplunk',Inspector), \
                 patch('services.synthetic_data.hec_settings.test_connection',return_value={'authenticated':True,'status':'CONNECTED_SCOPE_UNVERIFIED'}), \
                 patch.dict(os.environ,{'LEGION_SYNTHETIC_KEY_FILE':str(root/'config'/'key')}):
                credentials.return_value.load.return_value=object()
                admin.hec_store().save('primary',A,policy.hec_url,'legionbench_dev',TOKEN_A)
                exclusive=admin.test_hec({'connection_id':'primary'},'admin')
                self.assertEqual('VERIFIED_EXCLUSIVE',exclusive['token_scope'])
                self.assertNotIn(TOKEN_A,json.dumps(exclusive))
                Inspector.indexes=['legionbench_dev','main']
                broad=admin.test_hec({'connection_id':'primary'},'admin')
                self.assertEqual('SCOPE_MISMATCH',broad['token_scope'])
                Inspector.show_token=False
                self.assertEqual('UNVERIFIED',admin.test_hec({'connection_id':'primary'},'admin')['token_scope'])
