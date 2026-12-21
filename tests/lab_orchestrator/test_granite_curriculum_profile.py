"""Offline fixture controls. Actual 118-row CPU validation runs on the worker."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from services.lab_orchestrator import amd_worker, granite_admission
from services.lab_orchestrator.profiles.granite42_short512_v1_0_1 import loader


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class FixtureTokenizer:
    eos_token_id = pad_token_id = 100257

    def __len__(self):
        self.size_calls = getattr(self, "size_calls", 0) + 1
        return 100352

    def apply_chat_template(self, messages, *, tokenize, add_generation_prompt, **kw):
        i = int(json.loads(messages[1]['content'])['environment']['fixture_number'])
        if add_generation_prompt:
            return [1, 2, 3, 4, 100274, 100275]
        return ([1, 2, 3, 4, 100274, 100275] + [10] * (i % 5 + 1) + [100257, 198]
                if tokenize else 'FIXTURE-' + str(i) + '<|im_end|>\n')


class GraniteProfile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.tokenizer = FixtureTokenizer()
        cfg = {'id': 'granite42-3b', 'output_contract': 'query-or-clarification-v1; explanations when requested',
               'system_prompt': 'Fixture only', 'template_kwargs': {'enable_thinking': False}}
        rows, proofs, records, lengths = [], [], [], []
        for i in range(118):
            rid = 'fixture-' + str(i)
            visible = {'id': rid, 'input': {'request': 'Fixture request', 'environment': {'fixture_number': i}},
                       'target': 'Fixture answer ' + str(i)}
            messages = [{'role': 'system', 'content': cfg['system_prompt']},
                        {'role': 'user', 'content': loader.canonical(visible['input'])},
                        {'role': 'assistant', 'content': visible['target']}]
            ids = self.tokenizer.apply_chat_template(messages, tokenize=True, add_generation_prompt=False)
            rows.append({'id': rid, 'messages': messages, 'text': 'FIXTURE-' + str(i) + '<|im_end|>\n',
                         'input_ids': ids, 'completion_start': 6})
            proofs.append({'id': rid, 'split': 'train', 'source_use_class': 'TRAINING_GENERATION',
                           'eligibility': 'INTERNAL_AUTHORIZED', 'validation_status': 'READY',
                           'validation_failures': [], 'model_sha256': loader.digest(visible), 'task_type': 'write'})
            records.append({'id': rid, 'split': 'train', 'model_sha256': loader.digest(visible)})
            lengths.append({'id': rid, 'total_tokens': len(ids), 'prompt_tokens': 6})
        self.rows = rows
        data = ('\n'.join(loader.canonical(row) for row in rows) + '\n').encode()
        self.manifest = {'release_manifest_sha256': loader.RELEASE_SHA, 'release_id': 'curriculum-0.3.2-20261026',
                         'source_commit': 'fixture', 'files': {'train.jsonl': sha(data)},
                         'protected_answers_in_training': False, 'model_config': cfg,
                         'model_config_sha256': loader.digest(cfg), 'records': records, 'token_lengths': lengths,
                         'selection': {'selected_ids': [r['id'] for r in rows],
                                       'splits': {r['id']: 'train' for r in rows}, 'validation_sha256': 'fixture-validation'},
                         'sequence_profile': {'id': 'short512', 'max_complete_tokens': 512}}
        manifest_bytes = loader.canonical(self.manifest).encode()
        self.admission = {'schema_version': 'LEGION_CURRICULUM_ADMISSION_PROJECTION_V1',
                          'release_manifest_sha256': loader.RELEASE_SHA, 'release_id': 'curriculum-0.3.2-20261026',
                          'source_commit': 'fixture', 'export_manifest_sha256': sha(manifest_bytes),
                          'train_sha256': sha(data), 'selected_ids': [r['id'] for r in rows], 'records': proofs,
                          'authority_files': {'evidence/validation.json': 'fixture-validation'}}
        admission_bytes = loader.canonical(self.admission).encode()
        self.profile_doc = {'id': loader.PROFILE, 'version': loader.VERSION, 'admission_sha256': sha(admission_bytes),
                            'files': {'loader.py': sha(Path(loader.__file__).read_bytes())}}
        (self.root / 'export.json').write_bytes(manifest_bytes)
        (self.root / 'train.jsonl').write_bytes(data)
        (self.root / 'admission.json').write_bytes(admission_bytes)
        (self.root / 'profile.json').write_text(json.dumps(self.profile_doc))
        patcher = mock.patch.multiple(loader, EXPORT_SHA=sha(manifest_bytes), DATA_SHA=sha(data), ADMISSION_SHA=sha(admission_bytes))
        patcher.start(); self.addCleanup(patcher.stop)
        patcher = mock.patch.object(loader.CurriculumProfile, '_load_tokenizer', return_value=self.tokenizer)
        self.load_tokenizer = patcher.start(); self.addCleanup(patcher.stop)

    def profile(self):
        return loader.CurriculumProfile(self.root, self.root, self.root)

    def test_all_selected_rows_preserve_answers_arrays_and_unshifted_labels(self):
        profile = self.profile(); mapped = profile.load_all()
        self.assertEqual(len(mapped), 118)
        self.assertEqual(self.tokenizer.size_calls, 1)
        for before, after in zip(self.rows, mapped):
            with self.subTest(id=before['id']):
                self.assertEqual({k: after[k] for k in before}, before)
                self.assertEqual(after['labels'], [-100] * 6 + before['input_ids'][6:])
                self.assertEqual(after['labels'][-2:], [100257, 198])
                self.assertIs(after['training_admitted'], True)

    def test_mixed_batch_masks_padding_by_position_and_keeps_real_eos(self):
        profile = self.profile(); mapped = profile.load_all()
        rows = [mapped[0], mapped[4]]
        batch = profile.collate(rows, return_tensors=False)
        n = len(rows[0]['input_ids']); width = len(rows[1]['input_ids'])
        self.assertEqual(batch['labels'][0][n - 2:n], [100257, 198])
        self.assertEqual(batch['input_ids'][0][n:], [100257] * (width - n))
        self.assertEqual(batch['labels'][0][n:], [-100] * (width - n))
        self.assertEqual(batch['attention_mask'][0], [1] * n + [0] * (width - n))

    def test_authority_split_ready_and_provenance_fail_closed(self):
        for key, value in [('split', 'development'), ('source_use_class', 'DEVELOPMENT'),
                           ('eligibility', 'UNKNOWN'), ('validation_status', 'CANDIDATE'),
                           ('validation_failures', ['blocked'])]:
            profile = self.profile(); profile.admission['records'][0][key] = value
            with self.subTest(key=key), self.assertRaises(loader.ProfileError):
                profile._validate_authority()
        profile = self.profile(); profile.admission['records'][0].pop('eligibility')
        with self.assertRaises(KeyError): profile._validate_authority()

    def test_tampered_provenance_bytes_are_rejected_before_tokenizer(self):
        (self.root / 'admission.json').write_text('{}')
        with self.assertRaises(loader.ProfileError): self.profile()
        self.load_tokenizer.assert_not_called()

    def test_export_checksum_and_selection_cannot_expand_to_126(self):
        data = (self.root / 'train.jsonl').read_bytes()
        (self.root / 'train.jsonl').write_bytes(data + b'{}\n')
        with self.assertRaises(loader.ProfileError): self.profile()
        (self.root / 'train.jsonl').write_bytes(data)
        profile = self.profile()
        profile.manifest['selection']['selected_ids'] += ['extra-' + str(i) for i in range(8)]
        with self.assertRaises(loader.ProfileError): profile._validate_authority()

    def test_raw_record_mutations_and_metadata_injection_are_rejected(self):
        profile = self.profile()
        for name, mutate in [('boundary', lambda r: r.update(completion_start=7)),
                             ('bool_boundary', lambda r: r.update(completion_start=True)),
                             ('token_bool', lambda r: r['input_ids'].__setitem__(0, True)),
                             ('metadata', lambda r: r.update(training_admitted=True)),
                             ('answer', lambda r: r['messages'][-1].update(content='{"answer":"rewritten"}')),
                             ('strip_newline', lambda r: r['input_ids'].pop()),
                             ('append_eos', lambda r: r['input_ids'].append(100257)),
                             ('development', lambda r: r.update(id='development-only'))]:
            row = copy.deepcopy(self.rows[0]); mutate(row)
            with self.subTest(name=name), self.assertRaises(loader.ProfileError): profile.load_record(row)

    def test_collator_refuses_forged_admission_and_corrupt_masks(self):
        profile = self.profile(); row = profile.load_all()[0]
        for key, value in [('split', 'development'), ('training_admitted', False), ('training_admitted', 1)]:
            corrupt = copy.deepcopy(row); corrupt[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(loader.ProfileError): profile.collate([corrupt], return_tensors=False)
        for pos in [0, row['completion_start'], len(row['labels']) - 2]:
            corrupt = copy.deepcopy(row); corrupt['labels'][pos] = 42
            with self.subTest(pos=pos), self.assertRaises(loader.ProfileError): profile.collate([corrupt], return_tensors=False)

    def test_loader_mutation_does_not_change_private_canonical_source(self):
        profile = self.profile(); row = profile.load_all()[0]; row['input_ids'][0] = 999
        self.assertEqual(profile.source_rows()[0]['input_ids'][0], 1)
        with self.assertRaises(loader.ProfileError): profile.collate([row], return_tensors=False)

    def test_duplicate_ids_lengths_and_cap_are_rejected(self):
        for mutate in [lambda p: p.manifest['token_lengths'].append(p.manifest['token_lengths'][0]),
                       lambda p: p.manifest['sequence_profile'].update(max_complete_tokens=768),
                       lambda p: p.manifest['selection']['splits'].update(extra='train')]:
            profile = self.profile(); mutate(profile)
            with self.assertRaises(loader.ProfileError): profile._validate_authority()

    def test_malformed_json_is_rejected(self):
        for raw in ['{"id":"a","id":"b"}', '{"value":NaN}', '{broken']:
            with self.subTest(raw=raw), self.assertRaises(loader.ProfileError): loader.strict_json(raw)


class Packaging(unittest.TestCase):
    def test_shipped_profile_files_and_admission_population_match_pins(self):
        assets = Path(amd_worker.__file__).parent / 'profiles/granite42_short512_v1_0_1'
        manifest = json.loads((assets / 'profile.json').read_text())
        for name, pin in manifest['files'].items():
            with self.subTest(name=name): self.assertEqual(sha((assets / name).read_bytes()), pin)
        self.assertEqual(sha(Path(granite_admission.__file__).read_bytes()), manifest['authority_reader_sha256'])
        self.assertEqual(manifest['admission_sha256'], loader.ADMISSION_SHA)
        projection = json.loads((assets / 'admission.json').read_text())
        self.assertEqual(len(projection['records']), 118)
        self.assertTrue(all(r['split'] == 'train' and r['source_use_class'] == 'TRAINING_GENERATION' and
                            r['validation_status'] == 'READY' for r in projection['records']))

    def test_changed_live_authority_blocks_before_any_worker_execution(self):
        with mock.patch.object(amd_worker.transport, 'python', return_value={'changed': True}), \
                mock.patch.object(amd_worker.transport, 'execute') as remote:
            with self.assertRaises(ValueError):
                amd_worker.check({'manifest_sha256': granite_admission.EXPORT_SHA}, job_id='lab_' + 'a' * 32)
        remote.assert_not_called()

    def test_registered_profile_uses_bounded_cpu_command_and_owned_job(self):
        assets = Path(amd_worker.__file__).parent / 'profiles/granite42_short512_v1_0_1'
        proof = json.loads((assets / 'admission.json').read_text())
        def execute(target, args, **kw):
            self.assertEqual(target, 'granite-amd')
            self.assertIn('CUDA_VISIBLE_DEVICES=', args); self.assertIn('HIP_VISIBLE_DEVICES=', args)
            self.assertLessEqual(kw['timeout'], 110)
            envelope = json.loads(kw['input_data'])
            self.assertEqual(envelope['payload']['job_id'], 'lab_' + 'a' * 32)
            self.assertEqual(set(envelope['payload']['profile_files']), {'loader.py', 'validate.py', 'profile.json', 'admission.json'})
            compile(envelope['code'], '<profile-check>', 'exec')
            return b'{"outcome":"completed","data_compatibility":"FIXTURE_ONLY"}'
        with mock.patch.object(amd_worker.transport, 'python', return_value=proof), \
                mock.patch.object(amd_worker.transport, 'execute', side_effect=execute):
            result = amd_worker.check({'manifest_sha256': granite_admission.EXPORT_SHA}, job_id='lab_' + 'a' * 32)
        self.assertEqual(result['data_compatibility'], 'FIXTURE_ONLY')


if __name__ == '__main__':
    unittest.main()
