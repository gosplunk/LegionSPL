"""Offline contract simulation; no model inference, training or native search."""
from contextlib import nullcontext
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from services.lab_orchestrator import models
from services.lab_orchestrator.contracts import RELEASE
from services.lab_orchestrator.controller import Controller
from services.lab_orchestrator.curriculum_worker import PIN,validate_packet
from services.lab_orchestrator.worker import run_once
from scripts.inference_nodes import InferenceNode


class Data(unittest.TestCase):
    def packet(self):
        data=(json.dumps({'id':'fixture','messages':[{'role':'system','content':'fixture'},{'role':'user','content':'fixture'},{'role':'assistant','content':'fixture'}],
                          'text':'fixture','input_ids':[10,11,12],'completion_start':1})+'\n').encode()
        manifest={'release_id':RELEASE,'release_manifest_sha256':PIN,'protected_answers_in_training':False,
                  'selection':{'splits':{'fixture':'train'},'selected_ids':['fixture']},
                  'files':{'train.jsonl':hashlib.sha256(data).hexdigest()},
                  'sequence_profile':{'max_complete_tokens':3},'token_lengths':[{'id':'fixture','total_tokens':3}]}
        return manifest,data

    def test_full_sequence_passes_and_wrong_split_cannot_be_exported(self):
        m,data=self.packet();r=validate_packet(m,data);self.assertEqual(r['maximum_complete_tokens'],3)
        m['selection']['splits']['fixture']='development'
        with self.assertRaises(ValueError):validate_packet(m,data)

    def test_silent_truncation_and_changed_completion_boundary_are_rejected(self):
        for mutation in ('truncated','boundary','hash'):
            m,data=self.packet();row=json.loads(data)
            if mutation=='truncated':row['input_ids']=[10,11]
            elif mutation=='boundary':row['completion_start']=0
            else:row['text']='modified'
            changed=(json.dumps(row)+'\n').encode()
            if mutation!='hash':m['files']['train.jsonl']=hashlib.sha256(changed).hexdigest()
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):validate_packet(m,changed)

    def test_short_profile_is_not_silently_raised(self):
        m,data=self.packet();m['sequence_profile']['max_complete_tokens']=2
        with self.assertRaises(ValueError):validate_packet(m,data)


class ModelAllocation(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.c=Controller(Path(self.tmp.name)/'ledger.sqlite3')
        self.node=InferenceNode('existing-jupiter','Existing configured node',True,
                                base_url='http://192.0.2.173:11434',provider_type='ollama',runner='ollama',model_ids=('fixture-model',))
        self.manager=mock.patch('scripts.inference_nodes.InferenceNodeManager');self.factory=self.manager.start();self.addCleanup(self.manager.stop)
        self.factory.return_value.list.return_value=[self.node]

    def test_no_allocation_never_reaches_model_transport(self):
        with mock.patch('scripts.model_provider_transport._request') as request:
            j=self.c.queue('model_probe',{'worker':'jupiter','model':'fixture-model'},'fixture-admin','model-no-allocation-0001')
            r=run_once(self.c)
        request.assert_not_called();self.assertEqual(r['state'],'blocked');self.assertEqual(self.c.consumed()['model_calls'],0)

    def test_exact_allocation_one_simulated_call_and_no_model_substitution(self):
        calls=[]
        def request(connection,path,**kw):
            calls.append(path)
            if path=='/api/tags':return {'models':[{'name':'fixture-model','digest':'fixture-model-byte-pin'}]}
            if path=='/api/version':return {'version':'SIMULATED_RUNTIME'}
            self.assertEqual(kw['payload']['model'],'fixture-model')
            self.assertLessEqual(kw['payload']['options']['num_predict'],160)
            return {'model':'fixture-model','done':True,'response':'SIMULATED_OUTPUT_NOT_NATIVE'}
        with mock.patch('scripts.model_provider_transport._request',side_effect=request),mock.patch('ollama_client.serialized_ollama_request',return_value=nullcontext()):
            models.authorize(self.c,'jupiter','fixture-model','fixture-operator',5)
            self.assertNotIn('/api/generate',calls)
            self.c.queue('model_probe',{'worker':'jupiter','model':'fixture-model'},'fixture-admin','allocated-model-simulation-0001')
            r=run_once(self.c)
        self.assertEqual(r['state'],'completed');self.assertEqual(calls.count('/api/generate'),1)
        self.assertEqual(self.c.consumed()['model_calls'],1)
        self.assertEqual(r['receipts'][0]['result']['model_digest'],'fixture-model-byte-pin')
        with self.assertRaises(ValueError):models.connection(self.c,'jupiter','unconfigured-model')

    def test_model_digest_drift_blocks_before_inference(self):
        with mock.patch('scripts.model_provider_transport._request',return_value={'models':[{'name':'fixture-model','digest':'original'}]}):
            models.authorize(self.c,'jupiter','fixture-model','fixture-operator',5)
        with mock.patch('scripts.model_provider_transport._request',return_value={'models':[{'name':'fixture-model','digest':'changed'}]}) as request:
            self.c.queue('model_probe',{'worker':'jupiter','model':'fixture-model'},'fixture-admin','drifted-model-simulation-0001')
            result=run_once(self.c)
        self.assertEqual(result['state'],'blocked');self.assertEqual(self.c.consumed()['model_calls'],0)
        self.assertNotIn('/api/generate',[c.args[1] for c in request.call_args_list])

    def test_ambiguous_inference_failure_retains_budget_and_requires_reconciliation(self):
        with mock.patch('scripts.model_provider_transport._request',return_value={'models':[{'name':'fixture-model','digest':'original'}]}):
            models.authorize(self.c,'jupiter','fixture-model','fixture-operator',5)
        def request(connection,path,**kw):
            if path=='/api/tags':return {'models':[{'name':'fixture-model','digest':'original'}]}
            if path=='/api/version':return {'version':'SIMULATED'}
            raise TimeoutError('SENTINEL_PRIVATE_MODEL_ERROR')
        with mock.patch('scripts.model_provider_transport._request',side_effect=request),mock.patch('ollama_client.serialized_ollama_request',return_value=nullcontext()):
            self.c.queue('model_probe',{'worker':'jupiter','model':'fixture-model'},'fixture-admin','ambiguous-model-simulation-0001')
            result=run_once(self.c)
        self.assertEqual(result['state'],'needs_reconciliation');self.assertEqual(self.c.consumed()['model_calls'],1)
        self.assertNotIn('SENTINEL_PRIVATE_MODEL_ERROR',json.dumps(result))


if __name__=='__main__':unittest.main()
