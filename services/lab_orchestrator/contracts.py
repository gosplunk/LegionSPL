"""Small, closed operation contracts. No shell or model-authored commands."""
import re
import math

VERSION = 'LEGION_LAB_V1'
CHECKPOINT = 'LEGION_OPERATION_V1'
JOB_ID = re.compile(r'lab_[a-f0-9]{32}\Z')
OPERATIONS = {
    'codex_connection_check': {},
    'school_execute': {'operation_id': str},
    'school_campaign_preflight': {'program_id':str,'decision_session':str,'binding_sha256':str,'nonce':str,'issued_at':float,'expires_at':float},
    'school_campaign_execute': {'program_id':str,'decision_session':str,'binding_sha256':str,'mapping_sha256':str,'kind':str,'nonce':str,'issued_at':float,'expires_at':float},
    'school_control': {'operation_id': str, 'action': str},
    'school_resume': {'operation_id': str, 'recovery_id': str},
    'campaign_review_run': {'review_id':str,'input_sha256':str},
    'campaign_next_prepare': {'plan_id':str},
    'campaign_comparison_prepare': {'campaign_id':str},
    'ornith_comparison_prepare': {'run_id':str},
    'ornith_comparison_collect': {'run_id':str},
    'ornith_trial_review': {},
    'ornith_trial_prepare': {'run_id':str,'configuration_sha256':str},
    'ornith_trial_collect': {'run_id':str},
    'codex_review_prepare': {'run_id':str},
    'codex_review_run': {'review_id':str,'input_sha256':str},
    'studio_evidence': {},
    'comparison_prepare': {},
    'comparison_prepare_corrected': {'source_comparison':str},
    'comparison_cancel': {'run_id':str,'configuration_sha256':str},
    'comparison_start': {'run_id':str,'configuration_sha256':str},
    'comparison_grade': {'run_id':str,'question_id':str,'side':str,'grade':str,'answer_sha256':str},
    'training_prepare': {},
    'jupiter_training_prepare': {},
    'jupiter_qualification_prepare': {},
    'jupiter_qualification_authorize': {'run_id':str,'configuration_sha256':str,'scope':str,'availability':str},
    'jupiter_qualification_collect': {'run_id':str},
    'training_prepare_recovery': {},
    'training_recovery_verify': {},
    'training_launch': {'run_id':str,'configuration_sha256':str},
    'training_stop': {'run_id':str},
    'training_pause': {'run_id':str},
    'training_checkpoint': {'run_id':str},
    'training_resume_exact': {'run_id':str,'configuration_sha256':str,'checkpoint':str},
    'jupiter_discover': {},
    'jupiter_telemetry': {},
    'jupiter_logs': {},
    'training_observe': {},
    'training_catalog': {'release': str, 'export': str},
    'training_preflight': {'worker': str, 'release': str, 'export': str},
    'inventory': {},
    'curriculum_verify': {'release': str},
    'curriculum_candidates': {'release': str},
    'curriculum_compatibility': {'release': str, 'worker': str, 'export': str},
    'worker_readiness': {'worker': str},
    'synthetic_canary': {'environment_id': str},
    'campaign_review_cancel': {'review_id': str},
    'studio_answer_benchmark': {'benchmark_id': str},
    'native_development': {'scenario_id': str},
    'companion_regression': {},
    'model_probe': {'worker': str, 'model': str},
}
RELEASE = 'curriculum-0.3.2-20261026'
WORKERS = {'jupiter', 'granite-amd'}  # Retired WSL lane is excluded, never a readiness blocker.


def validate_operation(operation, args):
    if operation not in OPERATIONS or not isinstance(args, dict) or set(args) != set(OPERATIONS[operation]):
        raise ValueError('Unsupported operation or argument fields')
    if operation == 'school_campaign_execute':
        from .school_campaign_execute import validate_arguments
        return validate_arguments(args)
    if operation == 'school_campaign_preflight':
        # Static shape only: retained receipts remain valid after request expiry.
        if args['program_id'] != 'lab_95e16491cfffb8e82ff8ab09381a7002' or args['decision_session'] != '01a1a4d4-9832-7873-b6d8-e52daa579b82':
            raise ValueError('Campaign preflight scope differs')
        if not isinstance(args['binding_sha256'],str) or not re.fullmatch(r'[a-f0-9]{64}',args['binding_sha256']):
            raise ValueError('Invalid installed worker binding')
        if not isinstance(args['nonce'],str) or not re.fullmatch(r'[a-f0-9]{32}',args['nonce']):
            raise ValueError('Invalid campaign preflight nonce')
        if any(type(args[k]) not in (int,float) or not math.isfinite(args[k]) for k in ('issued_at','expires_at')):
            raise ValueError('Invalid campaign preflight times')
        if not 0 < args['expires_at']-args['issued_at'] <= 120 or args['issued_at'] <= 0 or args['expires_at'] > 1794025500.0:
            raise ValueError('Campaign preflight validity bound differs')
        return args
    for key, kind in OPERATIONS[operation].items():
        value = args[key]
        if type(value) is not kind or not 1 <= len(value) <= 160 or not re.fullmatch(r'[A-Za-z0-9_.:/-]+', value):
            raise ValueError('Invalid bounded argument: ' + key)
    if 'operation_id' in args and not JOB_ID.fullmatch(args['operation_id']):raise ValueError('Invalid school operation identity')
    if operation == 'school_control' and args['action'] not in {'pause','stop'}:raise ValueError('Unsupported school control')
    if 'run_id' in args and not JOB_ID.fullmatch(args['run_id']):raise ValueError('Invalid managed run ID')
    if 'review_id' in args and not JOB_ID.fullmatch(args['review_id']):raise ValueError('Invalid review identity')
    if 'input_sha256' in args and not re.fullmatch(r'[a-f0-9]{64}',args['input_sha256']):raise ValueError('Invalid review input hash')
    if 'configuration_sha256' in args and not re.fullmatch(r'[a-f0-9]{64}',args['configuration_sha256']):raise ValueError('Invalid configuration hash')
    if 'checkpoint' in args and not re.fullmatch(r'checkpoint-[0-9]{6}',args['checkpoint']):raise ValueError('Invalid checkpoint')
    if 'release' in args and args['release'] != RELEASE:
        raise ValueError('Only the pinned existing frozen release is registered')
    if 'worker' in args and args['worker'] not in WORKERS:
        raise ValueError('Unknown worker')
    if 'export' in args and not re.fullmatch(r'(granite42-3b|ornith15-9b)-(foundations|mixed-skills|remediation-sequences)-(short512|short768|medium2048|long32768)', args['export']):
        raise ValueError('Unknown frozen export profile')
    if 'environment_id' in args and not re.fullmatch(r'(factory2|profile1)_[a-f0-9]{24}', args['environment_id']):
        raise ValueError('Invalid saved environment identity')
    if 'scenario_id' in args and not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', args['scenario_id']):
        raise ValueError('Invalid registered development scenario')
    return args


def validate_receipt(receipt, task):
    if not isinstance(receipt, dict) or receipt.get('schema_version') != VERSION:
        raise ValueError('Invalid operation receipt contract')
    if receipt.get('job_id') != task['run_id'] or receipt.get('case_id') != task['case_id']:
        raise ValueError('Operation receipt identity differs')
    if receipt.get('outcome') not in {'completed', 'failed', 'blocked', 'needs_reconciliation'}:
        raise ValueError('Invalid operation outcome')
    validate_operation(receipt.get('operation'), receipt.get('arguments'))
    if receipt.get('evidence_class') != 'diagnostic_development':
        raise ValueError('Invalid operational evidence class')
    if receipt.get('operation') == 'school_campaign_execute':
        if receipt.get('dispatch_acknowledgement_only') is not True or 'training_started' in receipt:
            raise ValueError('Fixed model receipt must be acknowledgement-only, never a training claim')
    elif receipt.get('training_started') is not False:
        raise ValueError('Operational evidence cannot assert training or certification')
    if not isinstance(receipt.get('result'), dict):
        raise ValueError('Operation result must be an object')
    times = [receipt.get(k) for k in ('started_at','finished_at')]
    if any(type(t) not in {int,float} or not math.isfinite(t) for t in times) or times[1]<times[0]:
        raise ValueError('Operation receipt requires finite ordered timestamps')
    if not re.fullmatch(r'[a-f0-9]{64}',receipt.get('registry_sha256','')):
        raise ValueError('Operation receipt requires its exact registry digest')
