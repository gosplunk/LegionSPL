"""Exercise the installed curriculum loader/collator on CPU; never train."""
import copy
import hashlib
import json
import sys
from collections import Counter

try:
    from .loader import CurriculumProfile, ProfileError, canonical, digest, strict_json
except ImportError:  # Standalone installation on the native worker.
    from loader import CurriculumProfile, ProfileError, canonical, digest, strict_json


def verify(export_dir, tokenizer_dir, profile_dir):
    profile = CurriculumProfile(export_dir, tokenizer_dir, profile_dir)
    source = profile.source_rows()
    mapped = profile.load_all()
    assert len(mapped) == len(source) == 118
    for original, row in zip(source, mapped):
        assert {k: row[k] for k in original} == original
        assert row['labels'][:row['completion_start']] == [-100] * row['completion_start']
        assert row['labels'][row['completion_start']:] == row['input_ids'][row['completion_start']:]
        assert row['input_ids'][-2:] == row['labels'][-2:] == [100257, 198]

    # Alternate shortest and longest examples so mixed batches exercise padding,
    # including genuine EOS and pad positions with the exact same token ID.
    ordered = sorted(mapped, key=lambda x: (len(x['input_ids']), x['id']))
    mixed = []
    while ordered:
        mixed.append(ordered.pop(0))
        if ordered:
            mixed.append(ordered.pop())
    checked_ids = []
    batches = 0
    mixed_batches = 0
    padded_positions = 0
    eos_supervised = 0
    prompt_masked = 0
    for at in range(0, len(mixed), 8):
        rows = mixed[at:at + 8]
        batch = profile.collate(rows)  # Actual installed torch CPU tensors.
        assert all(t.device.type == 'cpu' for t in batch.values())
        width = max(len(row['input_ids']) for row in rows)
        assert all(tuple(t.shape) == (len(rows), width) for t in batch.values())
        batches += 1
        mixed_batches += int(len({len(row['input_ids']) for row in rows}) > 1)
        for i, row in enumerate(rows):
            length, boundary = len(row['input_ids']), row['completion_start']
            ids, labels, attention = (batch[k][i].tolist() for k in ('input_ids', 'labels', 'attention_mask'))
            assert ids[:length] == row['input_ids'] and labels[:length] == row['labels']
            assert labels[:boundary] == [-100] * boundary
            assert labels[boundary:length] == ids[boundary:length]
            assert ids[length - 2] == labels[length - 2] == 100257
            assert ids[length - 1] == labels[length - 1] == 198
            assert attention == [1] * length + [0] * (width - length)
            assert labels[length:] == [-100] * (width - length)
            assert ids[length:] == [100257] * (width - length)
            padded_positions += width - length
            prompt_masked += boundary
            eos_supervised += 1
            checked_ids.append(row['id'])
    assert len(set(checked_ids)) == 118 and set(checked_ids) == set(profile.ids)
    assert mixed_batches > 0 and padded_positions > 0 and eos_supervised == 118

    negatives = {}

    def reject(name, fn):
        try:
            fn()
        except (ProfileError, KeyError, TypeError, ValueError):
            negatives[name] = 'REJECTED'
        else:
            raise AssertionError('Malformed input accepted: ' + name)

    for name, field, value in (
            ('development_split', 'split', 'development'),
            ('missing_admission', 'training_admitted', None),
            ('false_admission', 'training_admitted', False),
            ('nonboolean_admission', 'training_admitted', 1)):
        row = copy.deepcopy(mapped[0])
        if value is None:
            row.pop(field)
        else:
            row[field] = value
        reject(name, lambda row=row: profile.collate([row]))
    for name, mutate in (
            ('wrong_labels', lambda r: r['labels'].__setitem__(r['completion_start'], -100)),
            ('genuine_eos_masked', lambda r: r['labels'].__setitem__(-2, -100)),
            ('prompt_supervised', lambda r: r['labels'].__setitem__(0, r['input_ids'][0])),
            ('changed_answer', lambda r: r['messages'][-1].update(content='Changed answer')),
            ('appended_eos', lambda r: r['input_ids'].append(100257)),
            ('newline_stripped', lambda r: r['input_ids'].pop())):
        row = copy.deepcopy(mapped[0]); mutate(row)
        reject(name, lambda row=row: profile.collate([row]))
    for name, mutate in (
            ('development_record_id', lambda r: r.update(id='splc.full.dev3.syntax.latest-error')),
            ('missing_completion_boundary', lambda r: r.pop('completion_start')),
            ('boolean_completion_boundary', lambda r: r.update(completion_start=True)),
            ('changed_completion_boundary', lambda r: r.update(completion_start=r['completion_start'] + 1)),
            ('nontoken_integer', lambda r: r['input_ids'].__setitem__(0, True)),
            ('extra_source_metadata', lambda r: r.update(training_admitted=True)),
            ('raw_answer_rewrite', lambda r: r['messages'][-1].update(content='{"answer":"Changed"}'))):
        row = copy.deepcopy(source[0]); mutate(row)
        reject(name, lambda row=row: profile.load_record(row))
    reject('duplicate_batch_record', lambda: profile.collate([mapped[0], mapped[0]]))
    reject('empty_batch', lambda: profile.collate([]))
    reject('oversized_batch', lambda: profile.collate(mapped[:17]))
    reject('duplicate_json_key', lambda: strict_json('{"id":"a","id":"b"}'))
    reject('nonfinite_json', lambda: strict_json('{"input_ids":[NaN]}'))
    # These are in-memory negative controls only. No authority/export is edited.
    original = copy.deepcopy(profile.admission)
    for name, field, value in (
            ('conflicting_authority_split', 'split', 'development'),
            ('development_source_class', 'source_use_class', 'DEVELOPMENT'),
            ('unverified_provenance', 'eligibility', 'UNKNOWN'),
            ('unready_authority', 'validation_status', 'CANDIDATE')):
        profile.admission = copy.deepcopy(original)
        profile.admission['records'][0][field] = value
        reject(name, profile._validate_authority)
    profile.admission = copy.deepcopy(original)
    profile.admission['records'][0].pop('eligibility')
    reject('missing_authority_provenance', profile._validate_authority)
    profile.admission = original
    profile._validate_authority()

    import torch
    assert not torch.cuda.is_initialized(), 'GPU initialization forbidden'
    return {'schema_version': 'LEGION_GRANITE_CURRICULUM_COMPATIBILITY_V1',
            'profile_id': profile.profile['id'], 'profile_version': profile.profile['version'],
            'data_compatibility': 'PASS', 'outcome': 'completed',
            'code': 'CURRICULUM_DATA_COMPATIBLE_RUNTIME_STOP_RETAINED',
            'admission_scope': 'Exact existing READY training-data records; not runtime/training permission',
            'authority_files': profile.admission['authority_files'],
            'manifest_sha256': profile.profile['export_manifest_sha256'],
            'train_sha256': profile.profile['train_sha256'],
            'admission_sha256': profile.profile['admission_sha256'],
            'selected_record_count': len(mapped), 'selected_ids_sha256': digest(profile.ids),
            'selected_task_types': dict(Counter(x['task_type'] for x in original['records'])),
            'actual_tokenizer_examples_checked': len(mapped), 'actual_loader_examples_checked': len(mapped),
            'actual_collator_examples_checked': len(checked_ids), 'cpu_tensor_batches_checked': batches,
            'mixed_length_batches_checked': mixed_batches, 'padding_positions_masked': padded_positions,
            'prompt_header_prefix_positions_masked': prompt_masked,
            'genuine_eos_supervised_examples': eos_supervised, 'suffix': '<|im_end|>\n',
            'all_suffixes_exactly_preserved': True, 'all_model_visible_fields_exactly_preserved': True,
            'labels_unshifted': True, 'labels_sha256': digest([{'id': x['id'], 'labels': x['labels']} for x in mapped]),
            'sequence_cap': 512, 'maximum_complete_tokens': max(len(x['input_ids']) for x in mapped),
            'truncated_examples': 0, 'json_wrapping': False, 'eos_appended': False, 'newline_stripped': False,
            'negative_controls': negatives, 'negative_control_scope': 'In-memory data mutations; no frozen file changes',
            'tokenizer_revision': profile.manifest['model_config']['tokenizer_revision'],
            'chat_template_sha256': profile.manifest['model_config']['chat_template_sha256'],
            'gpu_initialized': False, 'model_loaded': False, 'inference_calls': 0,
            'optimizer_steps': 0, 'training_started': False,
            'runtime_readiness': 'BLOCKED_FROZEN_NF4_IDENTITY_MISMATCH',
            'gpu_capacity_qualified': False, 'training_eligible': False,
            'scope': 'Actual installed native-worker loader and CPU tensor collator; data compatibility only'}
