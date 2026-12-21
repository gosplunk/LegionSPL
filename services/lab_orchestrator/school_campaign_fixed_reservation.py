"""Fixed focused32 model reservations in the ORIGINAL program counters.

No queue, dispatch, lease, transport, model or program-state mutation occurs here.
Later typed delivery must use returned actor/request/job and assert_dispatch.
"""
import contextlib
import copy
import hashlib
import json
import math
import os
from pathlib import PureWindowsPath
import re
import stat
import time

from spl_qlora_model_lab.store import Conflict, canonical, digest
from . import school

PROGRAM = 'lab_95e16491cfffb8e82ff8ab09381a7002'
SESSION = '01a1a4d4-9832-7873-b6d8-e52daa579b82'
INSTALLATION = '139ebb8ad9ea45c3af60dfc8a22c9736'
END = 1794025500.0
INPUTS = 'jupiter-focused-reservation-inputs.json'
COPIES = {
    'root_prospective_authority_ref': 'jupiter-focused-root-authority.json',
    'runtime_acceptance_ref': 'jupiter-focused-runtime-acceptance.json',
    'runtime_publication_ref': 'jupiter-focused-runtime-publication.json',
}
ASSOCIATION = 'jupiter_focused_model_association'
OWNER_EVENT = 'PROGRAM_FOCUSED_OWNER_ASSOCIATED'
COST = {'train': {'loads': 1, 'updates': 32, 'exposures': 128},
        'assess': {'loads': 1, 'responses': 12}}

# One retained CPU-native predecessor used its ORIGINAL native publisher, not
# the model school_publication namespace. These are immutable historical pins;
# this reader neither republishes nor changes the failed/UNKNOWN result.
_NATIVE_ID = 'lab_68241860ccdb04b0c35aab59eb5103db'
_NATIVE_JOB = 'lab_7a636a16d18e207fd03f6ad1e8e94499'
_NATIVE_COMPARISON = 'lab_2470631e756ad455ef321ecacd4b4399'
_NATIVE_PINS = {
    'operation': 'd2035a37eb49ab7eb30b03cbf10dae22e9b4c76fdd68f91c1e15ad24121ecdb6',
    'result': '0afe9ba6cf999ad06ca97b8274a563a8df8a433a429933954346f45c685610b6',
    'comparison': 'a659ec8df0f71703c7d22c621135f3b1bf9cc0bda327f3d88c00d5fe4a61124e',
    'comparison_result': 'bdefe9f57ab5f59dbf049624fd82f82dfd4757756d523665743daee668583258',
    'reconciliation': '08dc67d5a714731bb21fc1f6c12b210355e90bb113b2a65fc6cacb611791e7ca',
    'bundle': '19d95c67a1ed9e77176cb1228a9005eb053758a8e408ff0f2ed0671b1ac26a2f',
    'publication': '642eb13b0e4a920a0b5e5fe53a4d044a504c97fe5f05622302a31c739131ce93',
    'manifest': '62d80223516670cb1a1a72f9fcd10cd48292221882ebcd3c478962e73d04cf60',
}
_NATIVE_NAS = ('/srv/ai-storage/data/legionspl/curriculum/reports/'
               'legion-orchestrator-20261027/granite-training/' + _NATIVE_JOB + '/run')


def need(value, why):
    if not value:
        raise Conflict(why)


def hash_value(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'Duplicate installed document key')
        result[key] = value
    return result


def _protected(c, name):
    path = c.state / name
    for ancestor in (path, *path.parents):
        need(not ancestor.is_symlink(), 'Installed reservation path is a symlink')
    row = path.stat()
    need(stat.S_ISREG(row.st_mode) and row.st_uid == os.geteuid()
         and stat.S_IMODE(row.st_mode) == 0o600 and 0 < row.st_size <= 65536,
         'Installed reservation document owner/mode/type/size differs')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        actual = os.fstat(stream.fileno())
        need((actual.st_dev, actual.st_ino) == (row.st_dev, row.st_ino)
             and stat.S_ISREG(actual.st_mode) and actual.st_uid == os.geteuid()
             and stat.S_IMODE(actual.st_mode) == 0o600, 'Installed document changed during open')
        raw = stream.read(65537)
    need(0 < len(raw) <= 65536, 'Installed document size differs')
    value = json.loads(raw, object_pairs_hook=_pairs,
                       parse_constant=lambda _: need(False, 'Nonfinite installed document'))
    need(type(value) is dict, 'Installed document must be an object')
    return value, hashlib.sha256(raw).hexdigest()


def _reference(value):
    need(type(value) is dict and set(value) == {'path', 'sha256'} and hash_value(value['sha256']),
         'Exact static Root source reference required')
    need(type(value['path']) is str, 'Static Root reference path differs')
    path = PureWindowsPath(value['path'])
    root = PureWindowsPath(r'E:\Legion\ornith-managed\programs') / PROGRAM
    need(path.is_absolute() and path.is_relative_to(root) and '..' not in path.parts
         and value['path'] == str(path) and ':' not in ''.join(path.parts[1:])
         and all(not part.endswith(('.', ' ')) and '~' not in part for part in path.parts[1:]),
         'Static Root reference outside campaign or noncanonical')


def _load_inputs(c):
    inputs, inputs_sha = _protected(c, INPUTS)
    fields = {'schema', 'program_id', 'decision_session', 'installation_id',
              'execution_enabled', 'data_admission', 'original_authorization_sha256',
              'original_syllabus_sha256', 'plan_ref', 'runtime_package_ref',
              'root_prospective_authority_ref', 'runtime_acceptance_ref',
              'runtime_publication_ref', 'operations'}
    need(set(inputs) == fields and inputs['schema'] == 'ROOT_FIXED_FOCUSED_RESERVATION_INPUTS_V1',
         'Exact installed static reservation inputs required')
    need(inputs['program_id'] == PROGRAM and inputs['decision_session'] == SESSION
         and inputs['installation_id'] == INSTALLATION
         and inputs['execution_enabled'] is True and inputs['data_admission'] is True,
         'Final admitted/enabled Root inputs required')
    need(hash_value(inputs['original_authorization_sha256']) and hash_value(inputs['original_syllabus_sha256']),
         'Retained controller grant/syllabus pins required')
    for name in ('plan_ref', 'runtime_package_ref', *COPIES):
        _reference(inputs[name])
    documents = {}
    for name, filename in COPIES.items():
        doc, sha = _protected(c, filename)
        need(sha == inputs[name]['sha256'], 'Exact Root source copy differs: ' + name)
        documents[name] = doc
    authority = documents['root_prospective_authority_ref']
    need(authority.get('kind') == 'ROOT_PROSPECTIVE_FOCUSED32_AUTHORITY_NOT_UI_APPROVAL'
         and authority.get('decision') == 'AUTHORIZE_FIXED_WORKER_DERIVATION_AND_ONE_CYCLE'
         and authority.get('program_id') == PROGRAM
         and authority.get('allowed_derivation') == 'focused-worker-derived-v1',
         'Actual prospective Root model authority required')
    need(authority.get('budget') == {'loads': 2, 'updates': 32, 'exposures': 128, 'responses': 12, 'native_searches': 0}
         and all(type(v) is int for v in authority['budget'].values())
         and authority.get('allow_matched_saved_baseline_credit') is True,
         'Exact bounded focused32 cost authority required')
    need(authority.get('plan_sha256') == inputs['plan_ref']['sha256']
         and authority.get('runtime_package_ref') == inputs['runtime_package_ref'],
         'Root plan/runtime model authority differs')
    accepted = documents['runtime_acceptance_ref']; published = documents['runtime_publication_ref']
    need(accepted.get('decision') == 'ACCEPT_ONE_FOCUSED_BREADTH32_CYCLE'
         and accepted.get('runtime_package_ref') == inputs['runtime_package_ref'],
         'Final qualified/admitted runtime acceptance missing')
    need(published.get('verified') is True
         and published.get('runtime_package_sha256') == inputs['runtime_package_ref']['sha256'],
         'Final runtime publication receipt missing')
    slots = inputs['operations']
    need(type(slots) is dict and set(slots) == {'train', 'assess'}, 'Only fixed train/assess reservations')
    ids = {}
    for kind, slot in slots.items():
        need(type(slot) is dict and set(slot) == {'kind', 'run_id', 'configuration_projection_sha256',
             'prospective_authority_sha256', 'configuration_derivation'}, 'Fixed slot schema differs')
        need(slot['kind'] == kind and type(slot['run_id']) is str
             and re.fullmatch('lab_[a-f0-9]{32}', slot['run_id'])
             and hash_value(slot['configuration_projection_sha256'])
             and slot['prospective_authority_sha256'] == inputs['root_prospective_authority_ref']['sha256']
             and slot['configuration_derivation'] == 'focused-worker-derived-v1', 'Fixed slot identity differs')
        ids[kind] = slot['run_id']
    need(len(set(ids.values())) == 2 and authority.get('operation_ids') == ids, 'Root fixed run IDs differ')
    from .jupiter_managed import settings
    need(settings(c)['installation_id'] == INSTALLATION, 'Original enrolled installation differs')
    return inputs, inputs_sha


def _entity(db, kind, oid):
    row = db.execute('SELECT body,digest FROM entities WHERE kind=? AND id=?', (kind, oid)).fetchone()
    if row is None:
        return None
    body = json.loads(row['body'])
    need(digest(body) == row['digest'], 'Immutable entity digest differs')
    return body


def _put(db, ledger, kind, oid, value):
    # Same immutable digest/create rule as Ledger.put, using THIS transaction.
    prior = _entity(db, kind, oid)
    need(prior is None or prior == value, 'Immutable fixed reservation entity differs')
    db.execute('INSERT OR IGNORE INTO entities VALUES(?,?,?,?,?)',
               (kind, oid, digest(value), canonical(value), ledger.clock()))


def _complete(db, oid):
    rows = db.execute("SELECT body FROM events WHERE run_id=? AND event='PROGRAM_RESERVED' AND json_extract(body,'$.id')=?",
                      (PROGRAM, oid)).fetchall()
    owners = db.execute("SELECT body FROM events WHERE run_id=? AND event=? AND json_extract(body,'$.id')=?",
                        (PROGRAM, OWNER_EVENT, oid)).fetchall()
    op = _entity(db, 'school_operation', oid); owner = _entity(db, ASSOCIATION, oid)
    if not rows and not owners and op is None and owner is None:
        return None
    need(len(rows) == len(owners) == 1 and op is not None and owner is not None,
         'Partial fixed reservation/owner association is ambiguous; reconcile without repair')
    need(json.loads(rows[0]['body']) == op and json.loads(owners[0]['body']) == owner
         and owner.get('operation_sha256') == digest(op)
         and op.get('id') == oid and op.get('program_id') == PROGRAM,
         'Fixed reservation/event/owner association differs')
    return op, owner


def association(c, oid):
    """Read immutable reservation association only; this is not live GPU ownership."""
    with c.ledger._connect() as db:
        result = _complete(db, oid)
    need(result is not None, 'No exact fixed reservation association')
    return copy.deepcopy(result[1])


def pending_delivery(c, op):
    """Skip ONLY exact fixed pre-queue reservations in the generic observer.

    Original unrelated operations retain their existing behavior. No queue repair
    or invented delivery-reconciliation row is created for a not-yet-queued job.
    """
    try:
        owner = c.ledger.get(ASSOCIATION, op['id'])
    except KeyError:
        return False
    need(association(c, op['id']) == owner and owner['operation_sha256'] == digest(op),
         'Fixed observation owner association differs')
    # inspect() KeyError alone is ambiguous: queue() writes lab_operation
    # before create_run(). Verify BOTH sides and the exact task in one snapshot.
    with c.ledger._connect() as db:
        db.execute('BEGIN')  # Explicit read snapshot; sqlite SELECT alone is autocommit.
        spec = _entity(db, 'lab_operation', owner['job_id'])
        run = db.execute('SELECT id FROM runs WHERE id=?', (owner['job_id'],)).fetchone()
        tasks = db.execute('SELECT case_id FROM tasks WHERE run_id=?', (owner['job_id'],)).fetchall()
    if spec is None and run is None and not tasks:
        return True
    need(spec is not None and run is not None and len(tasks) == 1
         and tasks[0]['case_id'] == owner['job_id'],
         'Partial fixed typed queue is ambiguous; reconcile without hiding it')
    try:
        task = c.inspect(owner['job_id'])
    except KeyError as exc:
        raise Conflict('Fixed queue changed after verified snapshot; reconcile') from exc
    record = c.ledger.get('lab_operation', owner['job_id'])
    need(record['operation'] == 'school_campaign_execute' and record['actor'] == owner['actor']
         and record['request_id'] == owner['request_id'], 'Fixed delivery must use its exact typed queue identity')
    from .school_campaign_execute import validate_arguments
    args = validate_arguments(record['arguments'])
    need(args['kind'] == op['kind'] and task['operation'] == 'school_campaign_execute',
         'Fixed queued delivery kind differs')
    return False


def _native_predecessor_settled(c, s, old):
    """Read exact original native publication provenance in one SQL snapshot.

    An original native ACK is not a model-publication boolean or a new NAS
    readback. This predicate gives no dispatch authority and writes no history.
    Missing/partial/drifted evidence remains a reconciliation hold.
    """
    with contextlib.closing(c.ledger._connect()) as db:
        db.execute('BEGIN')
        values = {}
        for name, kind, oid in (
            ('operation', 'school_operation', _NATIVE_ID),
            ('result', 'school_result', _NATIVE_ID),
            ('comparison', 'school_native_comparison_evidence', _NATIVE_JOB),
            ('reconciliation', 'school_native_saved_answer_reconciliation', _NATIVE_ID),
            ('publication', 'studio_native_publication', _NATIVE_JOB),
        ):
            value = _entity(db, kind, oid)
            need(type(value) is dict and digest(value) == _NATIVE_PINS[name],
                 'Exact native predecessor evidence missing/different: ' + name)
            values[name] = value
        op = values['operation']; result = values['result']
        comparison = values['comparison']; reconciliation = values['reconciliation']
        publication = values['publication']
        need(op.get('id') == _NATIVE_ID and op.get('program_id') == PROGRAM
             and op.get('kind') == 'native' and op.get('key') == 'boundary-8-native'
             and op.get('worker') == 'jupiter' and op.get('job_id') == _NATIVE_JOB
             and op.get('authorization_sha256') == s['authorization']
             and op.get('syllabus_sha256') == s['syllabus_sha256'],
             'Native predecessor operation/authorization identity differs')
        need(type(op.get('cost')) is dict and set(op['cost']) == {'native_searches'}
             and type(op['cost']['native_searches']) is int and op['cost']['native_searches'] == 11,
             'Native predecessor must retain its exact native-only charge')
        payload = op.get('payload')
        need(type(payload) is dict and payload.get('comparison_id') == _NATIVE_COMPARISON
             and digest(payload) == _NATIVE_PINS['bundle']
             and all(type(payload.get(k)) is int and payload[k] == 0
                     for k in ('model_loads', 'training_updates', 'new_responses')),
             'Native predecessor payload/model-free scope differs')
        need(result.get('id') == _NATIVE_ID and result.get('state') == 'failed'
             and 'publication' not in result and 'attempt' not in result
             and old == {**op, **result}
             and digest(result.get('result')) == _NATIVE_PINS['comparison_result'],
             'Original failed native result/projection must remain unchanged')
        need(comparison.get('id') == _NATIVE_JOB and comparison.get('plan_id') == _NATIVE_ID
             and comparison.get('comparison_id') == _NATIVE_COMPARISON
             and comparison.get('bundle_sha256') == _NATIVE_PINS['bundle']
             and digest(comparison.get('result')) == _NATIVE_PINS['comparison_result'],
             'Original native comparison association differs')
        need(reconciliation.get('id') == _NATIVE_JOB
             and reconciliation.get('plan_id') == _NATIVE_ID
             and reconciliation.get('comparison_id') == _NATIVE_COMPARISON
             and reconciliation.get('bundle_sha256') == _NATIVE_PINS['bundle']
             and reconciliation.get('original_receipt_sha256') == _NATIVE_PINS['comparison']
             and type(reconciliation.get('searches_new')) is int
             and reconciliation['searches_new'] == 10
             and type(reconciliation.get('searches_total')) is int
             and reconciliation['searches_total'] == 11,
             'Original saved-answer reconciliation differs; never regrade/replay')
        manifest = {'artifact_kind': 'saved_answer_native_benchmark',
                    'files': {'evidence.json': digest(comparison)}}
        need(set(publication) == {'id', 'manifest_sha256', 'path', 'verified_at'}
             and publication['id'] == _NATIVE_JOB and publication['path'] == _NATIVE_NAS
             and publication['manifest_sha256'] == digest(manifest) == _NATIVE_PINS['manifest']
             and type(publication['verified_at']) in (int, float)
             and math.isfinite(publication['verified_at']) and publication['verified_at'] > 0,
             'Original verified native-publisher ACK/derived manifest differs')
        spec = _entity(db, 'lab_operation', _NATIVE_JOB)
        request = 'school-' + _NATIVE_ID[4:]
        need(type(spec) is dict and spec.get('id') == _NATIVE_JOB
             and spec.get('operation') == 'school_execute'
             and spec.get('arguments') == {'operation_id': _NATIVE_ID}
             and spec.get('actor') == s['actor'] and spec.get('request_id') == request
             and 'lab_' + hashlib.sha256((s['actor'] + '\0' + request).encode()).hexdigest()[:32] == _NATIVE_JOB,
             'Original native task/spec/actor association differs')
        run = db.execute('SELECT * FROM runs WHERE id=?', (_NATIVE_JOB,)).fetchone()
        tasks = db.execute('SELECT * FROM tasks WHERE run_id=?', (_NATIVE_JOB,)).fetchall()
        need(run is not None and run['state'] == 'COMPLETED'
             and run['checkpoint_id'] == 'LEGION_OPERATION_V1'
             and len(tasks) == 1 and tasks[0]['case_id'] == _NATIVE_JOB
             and tasks[0]['state'] == 'COMPLETED'
             and all(tasks[0][k] is None for k in ('owner', 'lease', 'lease_until')),
             'Original native task/run is partial, live or leased; reconcile')
        reserved = db.execute("SELECT body FROM events WHERE run_id=? AND event='PROGRAM_RESERVED' AND json_extract(body,'$.id')=?",
                              (PROGRAM, _NATIVE_ID)).fetchall()
        need(len(reserved) == 1 and json.loads(reserved[0]['body']) == op,
             'Original native reservation/accounting association differs')


def _prior_active_settled(c, s, old_id, old):
    need(old.get('program_id') == PROGRAM and old.get('state') in school.TERMINAL,
         'Prior active owner is not settled/published')
    if old_id == _NATIVE_ID:
        _native_predecessor_settled(c, s, old)
    else:
        need((old.get('publication') or {}).get('verified') is True,
             'Prior active owner is not settled/published')


def reserve_fixed(c, kind):
    """Reserve train32/128 or assess12 once, WITHOUT creating a lab task.

    Original program controls, counters/caps and grant remain authoritative.
    The returned stable actor/request/job is for LATER reviewed typed delivery.
    """
    need(type(kind) is str and kind in COST, 'Only fixed train/assess reservation')
    inputs, inputs_sha = _load_inputs(c)
    slot = inputs['operations'][kind]; oid = slot['run_id']
    with school.locked(c):
        s = school.get(c, PROGRAM)
        need(s['id'] == PROGRAM and s['worker'] == 'jupiter' and s['intent'] == 'run'
             and s.get('control_revision') == 6 and s['phase'] == 'Blocked'
             and (s.get('decision') or {}).get('veto') is True,
             'Exact original RUN/rev6/held veto required; never cleared')
        grant = school.retained_start(c, s); plan = school.syllabus(c, s)
        need(grant is not None and s['actor'] == grant['actor']
             and s['authorization'] == inputs['original_authorization_sha256']
             and s['syllabus_sha256'] == inputs['original_syllabus_sha256'],
             'Original program grant/syllabus/actor association differs')
        fixed_ids = {v['run_id'] for v in inputs['operations'].values()}
        for old_id in s['active']:
            need(old_id not in fixed_ids, 'Fixed owner may not enter legacy auto-delivery active list')
            old = school.operation(c, old_id)
            _prior_active_settled(c, s, old_id, old)
        payload = {key: copy.deepcopy(inputs[key]) for key in
                   ('plan_ref', 'runtime_package_ref', 'root_prospective_authority_ref',
                    'runtime_acceptance_ref', 'runtime_publication_ref')}
        payload.update(fixed_campaign='root-focused32-v1', decision_session=SESSION,
                       configuration_projection_sha256=slot['configuration_projection_sha256'],
                       configuration_derivation=slot['configuration_derivation'],
                       reservation_inputs_sha256=inputs_sha)
        key = 'jupiter-focused32-v1-' + kind
        from .school_review_recovery import assert_retry
        assert_retry(c, s, payload, key)  # No caller payload/retry path exists.
        request = 'school-' + oid[4:]
        jid = 'lab_' + hashlib.sha256((s['actor'] + '\0' + request).encode()).hexdigest()[:32]
        op = dict(id=oid, program_id=PROGRAM, worker='jupiter', kind=kind, key=key,
                  payload=payload, cost=copy.deepcopy(COST[kind]), job_id=jid,
                  syllabus_sha256=s['syllabus_sha256'], authorization_sha256=s['authorization'])
        owner = dict(id=oid, program_id=PROGRAM, worker='jupiter', kind=kind,
                     job_id=jid, request_id=request, actor=s['actor'], operation_sha256=digest(op),
                     reservation_inputs_sha256=inputs_sha, ownership_state='reserved_not_execution_evidence')
        with c.ledger.transaction() as db:
            # No source drift during the lock/reservation window; preserve ambiguity.
            need(_load_inputs(c) == (inputs, inputs_sha), 'Static reservation inputs changed')
            for row in db.execute('SELECT id FROM entities WHERE kind=?', (ASSOCIATION,)):
                existing = _complete(db, row['id'])
                need(existing is not None and existing[1].get('id') in fixed_ids
                     and existing[1].get('program_id') == PROGRAM
                     and existing[1].get('reservation_inputs_sha256') == inputs_sha,
                     'Foreign fixed owner association requires reconciliation')
            old = _complete(db, oid)
            if old is not None:
                need(old == (op, owner), 'Same fixed run has different reservation; no second charge')
                return {'operation': copy.deepcopy(op), 'association': copy.deepcopy(owner), 'created': False}
            need(0 < time.time() < END, 'Original campaign pause-lead boundary reached')
            totals = dict.fromkeys(school.COUNTERS, 0)
            for row in db.execute("SELECT body FROM events WHERE run_id=? AND event='PROGRAM_RESERVED'", (PROGRAM,)):
                prior_cost = json.loads(row['body'])['cost']
                need(type(prior_cost) is dict, 'Prior program accounting malformed')
                for name, count in prior_cost.items():
                    need(name in totals and type(count) is int and count >= 0, 'Prior accounting requires reconciliation')
                    totals[name] += count
            for name, count in op['cost'].items():
                cap = plan['envelope'][name]
                need(type(cap) is int and cap >= 0 and totals[name] + count <= cap,
                     'Original program allowance exhausted: ' + name)
            c.ledger._event(db, PROGRAM, 'PROGRAM_RESERVED', op)
            _put(db, c.ledger, 'school_operation', oid, op)
            _put(db, c.ledger, ASSOCIATION, oid, owner)
            c.ledger._event(db, PROGRAM, OWNER_EVENT, owner)
        return {'operation': copy.deepcopy(op), 'association': copy.deepcopy(owner), 'created': True}
