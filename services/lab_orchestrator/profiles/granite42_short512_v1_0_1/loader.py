"""Granite curriculum data profile v1. CPU-only; no model or training entrypoint.

Admission here means eligibility of an exact frozen training row. It grants no
GPU/runtime qualification. The separate frozen-NF4 STOP remains binding.
"""
import copy
import hashlib
import json
from pathlib import Path

PROFILE = 'legion-granite42-short512-v1.0.1'
VERSION = '1.0.1'
RELEASE_SHA = '60c64edb215ab8f1de5db5b011656800dc2a3826f6557ed6d210c119e8b6d47c'
EXPORT_SHA = 'ecd0b83a95d9532a9b8078fb04b822dc0e70a47020403b2730619ca803c9e812'
DATA_SHA = 'ada0407dfa815249867483cb409a5d135fac1a4fdb0c608270463adc280f1a57'
ADMISSION_SHA = '5c464416cc086d23e07164aa57ec71a273bd225076dbb2402bab4732941b8ee7'
RAW_FIELDS = {'id', 'messages', 'text', 'input_ids', 'completion_start'}


class ProfileError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise ProfileError(reason)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def strict_json(raw):
    def pairs(items):
        require(len(items) == len({k for k, _ in items}), 'Duplicate JSON key')
        return dict(items)

    def bad_constant(_):
        raise ProfileError('Nonfinite JSON constant')

    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad_constant)
    except (TypeError, json.JSONDecodeError, UnicodeDecodeError):
        raise ProfileError('Malformed JSON') from None


def pinned_bytes(path, pin):
    path = Path(path)
    require(not path.is_symlink() and path.is_file(), 'Pinned member missing or symlinked')
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == pin, 'Pinned member checksum differs')
    return raw


class CurriculumProfile:
    """Load only this approved 118-row export and collate admitted rows on CPU."""
    def __init__(self, export_dir, tokenizer_dir, profile_dir=None):
        self.profile_dir = Path(profile_dir or Path(__file__).parent)
        self.export_dir = Path(export_dir)
        self.tokenizer_dir = Path(tokenizer_dir)
        self.manifest = strict_json(pinned_bytes(self.export_dir / 'export.json', EXPORT_SHA))
        data = pinned_bytes(self.export_dir / 'train.jsonl', DATA_SHA)
        self.admission = strict_json(pinned_bytes(self.profile_dir / 'admission.json', ADMISSION_SHA))
        profile_path = self.profile_dir / 'profile.json'
        require(not profile_path.is_symlink(), 'Profile manifest symlink forbidden')
        self.profile = strict_json(profile_path.read_bytes())
        require(self.profile['id'] == PROFILE and self.profile['version'] == VERSION and
                self.profile['admission_sha256'] == ADMISSION_SHA, 'Wrong curriculum profile')
        pinned_bytes(Path(__file__), self.profile['files']['loader.py'])
        self._validate_authority()
        self._source_wire = {}
        self._mapped_wire = {}
        parsed = [strict_json(line) for line in data.splitlines()]
        require(len(parsed) == 118, 'Exactly 118 selected records required')
        require(all(type(row) is dict and type(row.get('id')) is str for row in parsed), 'Malformed source record')
        ids = [row['id'] for row in parsed]
        require(ids == self.ids and len(set(ids)) == 118, 'Selection, duplicates or order differ')
        self._source_wire = {row['id']: canonical(row) for row in parsed}
        self.tokenizer = self._load_tokenizer()
        self.vocabulary_size = len(self.tokenizer)
        require(self.tokenizer.eos_token_id == self.tokenizer.pad_token_id == 100257, 'Pinned EOS/padding identity differs')

    def _validate_authority(self):
        m, a = self.manifest, self.admission
        require(a['schema_version'] == 'LEGION_CURRICULUM_ADMISSION_PROJECTION_V1', 'Unverified admission format')
        require(m['release_manifest_sha256'] == a['release_manifest_sha256'] == RELEASE_SHA and
                a['export_manifest_sha256'] == EXPORT_SHA and a['train_sha256'] == DATA_SHA and
                m['files']['train.jsonl'] == DATA_SHA, 'Authority origin differs')
        require(m['release_id'] == a['release_id'] == 'curriculum-0.3.2-20261026' and
                m['source_commit'] == a['source_commit'], 'Authority revision differs')
        require(m['selection']['validation_sha256'] == a['authority_files']['evidence/validation.json'], 'Validation evidence differs')
        require(m['protected_answers_in_training'] is False, 'Protected-answer boundary differs')
        require(m['sequence_profile']['id'] == 'short512' and
                type(m['sequence_profile']['max_complete_tokens']) is int and
                m['sequence_profile']['max_complete_tokens'] == 512, 'short512 contract differs')
        require(m['model_config']['id'] == 'granite42-3b' and
                m['model_config']['output_contract'] == 'query-or-clarification-v1; explanations when requested' and
                m['model_config']['template_kwargs'] == {'enable_thinking': False}, 'Output/template contract differs')
        require(digest(m['model_config']) == m['model_config_sha256'], 'Model configuration differs')
        self.ids = m['selection']['selected_ids']
        require(len(self.ids) == len(set(self.ids)) == 118 and self.ids == a['selected_ids'], 'Exact selected population differs')
        require([x['id'] for x in a['records']] == self.ids and [x['id'] for x in m['records']] == self.ids, 'Authority record membership differs')
        require(set(m['selection']['splits']) == set(self.ids), 'Split membership differs')
        self.authorized = {x['id']: x for x in a['records']}
        exported = {x['id']: x for x in m['records']}
        require(len(m['token_lengths']) == 118 and len({x['id'] for x in m['token_lengths']}) == 118, 'Length membership differs')
        self.lengths = {x['id']: x for x in m['token_lengths']}
        require(set(self.lengths) == set(self.ids), 'Length record IDs differ')
        for rid in self.ids:
            proof = self.authorized[rid]
            require(proof['split'] == m['selection']['splits'][rid] == exported[rid]['split'] == 'train', 'Development or conflicting split rejected')
            require(proof['source_use_class'] == 'TRAINING_GENERATION' and
                    proof['eligibility'] == 'INTERNAL_AUTHORIZED' and
                    proof['validation_status'] == 'READY' and proof['validation_failures'] == [], 'Missing or unverified admission')
            require(proof['model_sha256'] == exported[rid]['model_sha256'], 'Admitted model identity differs')

    def _load_tokenizer(self):
        cfg = self.manifest['model_config']
        for name in ('tokenizer.json', 'tokenizer_config.json', 'special_tokens_map.json',
                     'vocab.json', 'merges.txt', 'chat_template.jinja', 'config.json', 'generation_config.json'):
            path = self.tokenizer_dir / name
            require(path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == cfg['tokenizer_files'][name], 'Installed tokenizer checksum differs')
        # This is the only ML-related import in loading; no model class is used.
        from transformers import AutoTokenizer
        tok = AutoTokenizer.from_pretrained(str(self.tokenizer_dir), local_files_only=True, trust_remote_code=False)
        require(hashlib.sha256(tok.chat_template.encode()).hexdigest() == cfg['chat_template_sha256'], 'Installed template differs')
        return tok

    def source_rows(self):
        return [strict_json(self._source_wire[rid]) for rid in self.ids]

    def load_record(self, row):
        require(type(row) is dict and set(row) == RAW_FIELDS, 'Malformed source fields')
        rid = row['id']
        require(type(rid) is str and rid in self.authorized, 'Unselected or development record rejected')
        require(canonical(row) == self._source_wire[rid], 'Frozen source row changed')
        ids, boundary = row['input_ids'], row['completion_start']
        require(type(ids) is list and all(type(x) is int and 0 <= x < self.vocabulary_size for x in ids), 'Malformed token IDs')
        require(type(boundary) is int and 0 < boundary < len(ids) <= 512, 'Invalid completion boundary or sequence length')
        require(len(ids) == self.lengths[rid]['total_tokens'] and boundary == self.lengths[rid]['prompt_tokens'], 'Manifest-bound full length differs')
        messages = row['messages']
        require(type(messages) is list and len(messages) == 3 and
                all(type(x) is dict and set(x) == {'role', 'content'} and type(x['content']) is str for x in messages) and
                [x['role'] for x in messages] == ['system', 'user', 'assistant'], 'Malformed messages')
        require(messages[0]['content'] == self.manifest['model_config']['system_prompt'], 'System instruction changed')
        visible = {'id': rid, 'input': strict_json(messages[1]['content']), 'target': messages[2]['content']}
        require(digest(visible) == self.authorized[rid]['model_sha256'], 'Validated answer or input changed')
        kw = self.manifest['model_config']['template_kwargs']
        text = self.tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=False, **kw)
        actual = self.tokenizer.apply_chat_template(messages, tokenize=True, add_generation_prompt=False, **kw)
        prompt = self.tokenizer.apply_chat_template(messages[:-1], tokenize=True, add_generation_prompt=True, **kw)
        require(text == row['text'] and actual == ids and ids[:boundary] == prompt and len(prompt) == boundary, 'Actual template or prefix boundary differs')
        require(ids[-2:] == [100257, 198] and text.endswith('<|im_end|>\n'), 'Exact EOS-plus-newline suffix required')
        proof = self.authorized[rid]
        # Values are derived only after authoritative joins and actual tokenizer
        # reconstruction. They never override a worker's separate runtime STOP.
        admitted = (proof['split'] == 'train' and proof['source_use_class'] == 'TRAINING_GENERATION' and
                    proof['eligibility'] == 'INTERNAL_AUTHORIZED' and proof['validation_status'] == 'READY' and
                    proof['validation_failures'] == [])
        require(admitted, 'Record not admitted for training data')
        mapped = copy.deepcopy(row)
        mapped.update(split=proof['split'], training_admitted=admitted,
                      labels=[-100] * boundary + ids[boundary:])
        self._mapped_wire[rid] = canonical(mapped)
        return mapped

    def load_all(self):
        return [self.load_record(row) for row in self.source_rows()]

    def collate(self, rows, *, return_tensors=True):
        require(type(rows) is list and 0 < len(rows) <= 16, 'Bounded nonempty batch required')
        require(all(type(row) is dict and type(row.get('id')) is str for row in rows), 'Malformed batch record')
        require(len({row['id'] for row in rows}) == len(rows), 'Duplicate batch record')
        for row in rows:
            require(row.get('split') == 'train' and row.get('training_admitted') is True, 'Nontraining batch record rejected')
            require(row['id'] in self._mapped_wire and canonical(row) == self._mapped_wire[row['id']], 'Unverified or altered loaded row')
        lengths = [len(row['input_ids']) for row in rows]
        width = max(lengths)
        require(width <= 512, 'Batch exceeds short512; truncation forbidden')
        batch = {'input_ids': [], 'labels': [], 'attention_mask': []}
        for row, length in zip(rows, lengths):
            padding = width - length
            batch['input_ids'].append(row['input_ids'] + [self.tokenizer.pad_token_id] * padding)
            # Padding is a position/length decision. EOS is also the pad ID and
            # must remain supervised at its genuine assistant-end position.
            batch['labels'].append(row['labels'] + [-100] * padding)
            batch['attention_mask'].append([1] * length + [0] * padding)
        if return_tensors:
            import torch
            return {name: torch.tensor(value, dtype=torch.long, device='cpu') for name, value in batch.items()}
        return batch
