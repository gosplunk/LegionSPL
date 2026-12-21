"""Bounded non-content image-operation journal in the protected exchange database.

Only fixed stages/codes and validated identities enter this journal. Provider
prose, prompts, image bytes and exception messages are deliberately excluded.
Rows inherit the operation's authorization and retention (no separate public API).
"""
import json
import re
import time

STAGES = {'input_validation', 'authorization_before', 'queue_wait', 'authorization_dispatch',
          'provider_dispatch', 'provider_response', 'completion_normalization', 'schema_validation',
          'authorization_after', 'analysis_validated', 'persistence', 'persisted', 'failed'}
KINDS = {'timeout', 'transport_failure', 'interrupted_response', 'provider_failure',
         'output_contract_failure', 'completion_unknown', 'reasoning_only_exhaustion',
         'authorization', 'input_validation', 'schema_validation', 'persistence', 'internal'}
SAFE_ID = re.compile(r'^[A-Za-z0-9_.:/@+\-]{1,300}$')


class Journal:
    def __init__(self, db, operation):
        self.db, self.operation, self.started = db, operation, time.monotonic()
        self.value = {'operation_id': operation, 'stage': 'input_validation', 'events': [],
                      'dispatch_attempted': False, 'response_received': False, 'completion_validated': False}
        with db() as conn:
            conn.execute('CREATE TABLE IF NOT EXISTS vision_diagnostics(operation_id TEXT PRIMARY KEY, receipt TEXT NOT NULL)')

    def record(self, stage=None, **values):
        if stage:
            if stage not in STAGES: raise ValueError('invalid_diagnostic_stage')
            self.value['stage'] = stage
        for key in ('dispatch_attempted', 'response_received', 'completion_validated'):
            if values.get(key) is True: self.value[key] = True
        for key in ('task_id', 'requested_model', 'responding_model', 'provider', 'role', 'error_code', 'completion_sha256'):
            value = values.get(key)
            if isinstance(value, str) and SAFE_ID.fullmatch(value): self.value[key] = value
        if values.get('error_kind') in KINDS: self.value['error_kind'] = values['error_kind']
        if isinstance(values.get('http_status'), int): self.value['http_status'] = values['http_status']
        self.value['elapsed_ms'] = round((time.monotonic() - self.started)*1000, 3)
        if stage:
            self.value['events'] = [*self.value['events'], {'stage': stage, 'elapsed_ms': self.value['elapsed_ms']}][-24:]
        with self.db() as conn:
            conn.execute('INSERT INTO vision_diagnostics VALUES(?,?) ON CONFLICT(operation_id) DO UPDATE SET receipt=excluded.receipt',
                         (self.operation, json.dumps(self.value, sort_keys=True)))

    def failure(self, error):
        stage = self.value['stage']
        kind = getattr(error, 'failure_kind', None) or getattr(error, 'inference_failure_kind', None)
        if kind not in KINDS:
            kind = ('authorization' if stage.startswith('authorization') else 'schema_validation' if stage == 'schema_validation'
                    else 'persistence' if stage in {'persistence','persisted'} else 'input_validation' if stage == 'input_validation' else 'internal')
        # Exception text is never retained, even for a known exception type.
        self.value['failed_stage'] = stage
        self.record('failed', error_kind=kind, error_code=getattr(error, 'safe_code', None) or 'vision_'+kind,
                    http_status=getattr(error, 'http_status', None))


def read(db, operation):
    with db() as conn:
        exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='vision_diagnostics'").fetchone()
        row = conn.execute('SELECT receipt FROM vision_diagnostics WHERE operation_id=?', (operation,)).fetchone() if exists else None
    return json.loads(row[0]) if row else None
