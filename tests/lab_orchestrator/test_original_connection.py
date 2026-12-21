"""Offline connection regressions; no live searches, ingestion or GPU use."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
from services.lab_orchestrator import transport
from services.lab_orchestrator.contracts import validate_operation
from services.lab_orchestrator.original_synthetic_remote import catalog


class OriginalConnection(unittest.TestCase):
    def test_native_source_pins_match_qualified_archive_not_migration_guards(self):
        root=Path(__file__).resolve().parents[2]
        pins=json.loads((root/'config/lab-original-synthetic-source.v1.json').read_text())
        archive=root/'services/synthetic_data/upstream/legionlab-source-1.1.0.tar.gz'
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),pins['source_archive_sha256'])
        with tarfile.open(archive) as source:
            for name,pin in pins['files'].items():
                with self.subTest(name=name):self.assertEqual(hashlib.sha256(source.extractfile(name).read()).hexdigest(),pin)

    def test_large_compiled_adapter_uses_stdin_and_preserves_payload(self):
        code='import json,sys\nprint(json.dumps(json.load(sys.stdin)))\n'+'# compiled padding\n'*1200
        payload={'fixture':'quotes " and newline\n remain data'}
        def execute(target,args,**kw):
            self.assertLess(len(args[-1]),500)
            envelope=json.loads(kw['input_data']);self.assertEqual(envelope,{'code':code,'payload':payload})
            return subprocess.check_output([sys.executable,'-c',args[-1]],input=kw['input_data'])
        with mock.patch.object(transport,'execute',side_effect=execute):
            self.assertEqual(transport.python('rpi3',code,payload=payload),payload)

    def test_catalog_excludes_private_historical_and_unadmitted_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp);(state/'environments/receipts').mkdir(parents=True);(state/'environments/manifests').mkdir()
            for label,pool,version,status in [('dev','DEVELOPMENT','environment-factory/2.2','ADMITTED'),('private','CONFIRMATION','environment-factory/2.2','ADMITTED'),('old','DEVELOPMENT','environment-factory/2.1','ADMITTED'),('bad','DEVELOPMENT','environment-factory/2.2','REJECTED')]:
                (state/'environments/receipts'/(label+'.json')).write_text(json.dumps({'environment_id':label,'status':status,'scenarios':[{'scenario_id':label+'-pass','status':'ADMITTED'},{'scenario_id':label+'-fail','status':'REJECTED'}]}))
                (state/'environments/manifests'/(label+'.json')).write_text(json.dumps({'definition_id':label,'use_class':pool,'generator_version':version}))
            consumer=mock.Mock();consumer.metadata.side_effect=lambda eid:{'environment_id':eid}
            result=catalog(consumer,state)
            self.assertEqual(result['environments'],[{'environment_id':'dev'}]);self.assertEqual([r['id'] for r in result['native_scenarios']],['dev-pass'])
            consumer.qualified.assert_not_called()

    def test_retired_wsl_worker_cannot_dispatch(self):
        for name in ['rtx1000ada','legionspl-wsl-worker']:
            with self.subTest(name=name),self.assertRaises(ValueError):validate_operation('worker_readiness',{'worker':name})


if __name__=='__main__':unittest.main()

class NativeWorkerContract(unittest.TestCase):
    def test_cpu_check_uses_exact_native_interpreter_and_preserves_worker_stop(self):
        from services.lab_orchestrator import amd_worker
        with mock.patch.object(amd_worker.transport,'execute',return_value=b'{"outcome":"blocked","code":"WORKER_DATA_LOADER_REJECTS_FROZEN_EXPORT"}') as execute:
            result=amd_worker.check({'manifest':'fixture','data':'fixture','manifest_sha256':'a'*64,'data_sha256':'b'*64})
        args,kwargs=execute.call_args
        self.assertEqual(args[0],'granite-amd');self.assertIn('/home/operator/legionspl-amd-worker/venv/bin/python',args[1])
        self.assertIn('HF_HUB_OFFLINE=1',args[1]);self.assertIn('HIP_VISIBLE_DEVICES=',args[1]);self.assertEqual(result['outcome'],'blocked')
        envelope=json.loads(kwargs['input_data']);compile(envelope['code'],'<checked-adapter>','exec')
        self.assertEqual(envelope['payload']['checker_sha256'],hashlib.sha256(envelope['code'].encode()).hexdigest())
        self.assertIn('actual_worker_input_assertion',envelope['code'])
