"""Bounded exchange validation and RFC 8785 content addressing."""
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import urlencode
import rfc8785

PROTOCOL = 'legion.case-exchange/1.0'
MAX_BODY = 15 * 1024 * 1024  # base64 transport for a single 10 MiB image
MAX_BUNDLE = 1024 * 1024
MAX_TEXT = 1024 * 1024
MAX_IMAGE = 10 * 1024 * 1024
MAX_PIXELS = 20_000_000
MAX_CASE_BYTES = 10 * 1024 * 1024
MAX_CASE_BLOBS = 50 * 1024 * 1024


class Error(Exception):
    def __init__(self, code, message, status=422, **details):
        super().__init__(message)
        self.code, self.message, self.status, self.details = code, message, status, details

    def body(self):
        return dict(schema_version=PROTOCOL, code=self.code, message=self.message,
                    retryable=False, **self.details)


def require(condition, message, code='invalid_payload', status=422, **details):
    if not condition:
        raise Error(code, message, status, **details)


def now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def canonical(value):
    try:
        return rfc8785.dumps(value)
    except (ValueError, TypeError, OverflowError) as exc:
        raise Error('invalid_json', 'JSON must use finite I-JSON values.') from exc


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON property.', 'invalid_json')
        result[key] = value
    return result


def parse(raw, maximum=MAX_BODY):
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    require(len(raw) <= maximum, 'Request exceeds the byte limit.', 'too_large', 413)
    try:
        value = json.loads(raw, object_pairs_hook=_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise Error('invalid_json', 'Invalid UTF-8 JSON.') from exc
    def depth(v, n=0):
        require(n <= 16, 'JSON nesting exceeds 16.')
        if isinstance(v, dict):
            for x in v.values(): depth(x, n + 1)
        elif isinstance(v, list):
            for x in v: depth(x, n + 1)
    depth(value)
    canonical(value)
    require(isinstance(value, dict), 'JSON object required.')
    return value


def fields(obj, allowed, required=()):
    require(isinstance(obj, dict), 'Object required.')
    require(set(obj) <= set(allowed), 'Unknown field: ' + ', '.join(sorted(set(obj) - set(allowed))))
    require(set(required) <= set(obj), 'Missing required fields: ' + ', '.join(sorted(set(required) - set(obj))))


def text(value, limit, label='text', empty=False):
    require(isinstance(value, str) and (empty or value.strip()) and len(value.encode('utf-8')) <= limit,
            '%s must be text within %d bytes.' % (label, limit))
    require('\x00' not in value, 'NUL is not permitted in text.')
    return value


def integer(value, low, high, label):
    require(type(value) is int and low <= value <= high, '%s is out of bounds.' % label)
    return value


def identity(obj):
    fields(obj, ['workspace_id', 'origin_instance_id', 'case_id'], ['workspace_id', 'origin_instance_id', 'case_id'])
    for key in obj: text(obj[key], 200, key)
    return dict(obj)


def case_key(obj):
    return digest(identity({k: obj[k] for k in ('workspace_id', 'origin_instance_id', 'case_id')}))


def operation_id(value):
    try: uuid.UUID(value)
    except (ValueError, TypeError, AttributeError) as exc: raise Error('invalid_operation_id', 'A UUID operation_id is required.') from exc
    return value


def timestamp(value):
    require(isinstance(value, str) and value.endswith('Z'), 'UTC RFC3339 timestamp required.')
    try: return datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as exc: raise Error('invalid_time', 'Invalid timestamp.') from exc


def bounds(obj):
    fields(obj, ['earliest', 'latest'], ['earliest', 'latest'])
    for key in obj: integer(obj[key], 0, 253402300799, key)
    require(obj['earliest'] < obj['latest'], 'Absolute earliest must precede latest.')
    return obj


def policy(obj):
    fields(obj, ['owner', 'readers', 'annotators', 'executors', 'sharing_policy_id', 'retention_days'],
           ['owner', 'readers', 'annotators', 'executors', 'sharing_policy_id', 'retention_days'])
    text(obj['owner'], 200, 'owner')
    for name in ('readers', 'annotators', 'executors'):
        require(isinstance(obj[name], list) and len(obj[name]) <= 100, 'Bounded principal list required.')
        for user in obj[name]: text(user, 200, 'principal')
    text(obj['sharing_policy_id'], 200, 'sharing policy')
    integer(obj['retention_days'], 1, 365, 'retention_days')
    require(set(obj['annotators'] + obj['executors']) <= set(obj['readers'] + [obj['owner']]),
            'Annotators and executors must be readers.')
    return obj


def bundle(obj):
    fields(obj, ['schema_version', 'operation_id', 'expected_parent', 'manifest', 'evidence', 'history', 'policy'],
           ['schema_version', 'operation_id', 'expected_parent', 'manifest', 'evidence', 'history', 'policy'])
    require(obj['schema_version'] == PROTOCOL, 'Unsupported exchange schema.', 'unsupported_schema')
    operation_id(obj['operation_id'])
    require(len(canonical(obj)) <= MAX_BUNDLE, 'Publication exceeds 1 MiB.', 'too_large', 413)
    m = obj['manifest']
    fields(m, ['schema_version', 'workspace_id', 'origin_instance_id', 'case_id', 'revision', 'parent_revision',
               'title', 'original_question', 'owner', 'status', 'scope', 'entities', 'brief', 'open_questions',
               'evidence_ids', 'source_node_ids', 'created_at', 'updated_at', 'expires_at', 'extensions'],
           ['schema_version', 'workspace_id', 'origin_instance_id', 'case_id', 'revision', 'parent_revision',
            'title', 'original_question', 'owner', 'status', 'scope', 'entities', 'brief', 'open_questions',
            'evidence_ids', 'source_node_ids', 'created_at', 'updated_at', 'expires_at'])
    require(m['schema_version'] == 'legion.case/1.0', 'Unsupported case schema.', 'unsupported_schema')
    case_key(m)
    integer(m['revision'], 1, 50, 'revision')
    require(m['parent_revision'] == (m['revision'] - 1 or None), 'Revisions must form a contiguous parent chain.')
    require(obj['expected_parent'] == m['parent_revision'], 'Parent precondition differs from manifest.')
    text(m['title'], 200, 'title'); text(m['original_question'], 8192, 'original_question')
    text(m['brief'], 32768, 'brief', empty=True)
    require(m['status'] in ['open', 'in_progress', 'closed'], 'Unsupported case status.')
    require(isinstance(m['owner'], dict) and set(m['owner']) == {'issuer', 'subject'}, 'Owner identity required.')
    for v in m['owner'].values(): text(v, 200, 'owner')
    fields(m['scope'], ['connection_id', 'sources', 'earliest', 'latest', 'time_basis'], ['connection_id', 'sources', 'earliest', 'latest', 'time_basis'])
    text(m['scope']['connection_id'], 200, 'connection_id')
    require(m['scope']['time_basis'] in ['absolute', 'not_recorded'], 'Unknown time basis.')
    if m['scope']['time_basis'] == 'absolute': bounds({k:m['scope'][k] for k in ['earliest','latest']})
    else: require(m['scope']['earliest'] is None and m['scope']['latest'] is None, 'Missing times must remain null.')
    require(isinstance(m['scope']['sources'], list) and len(m['scope']['sources']) <= 100, 'Bounded source list required.')
    require(isinstance(m['entities'], list) and len(m['entities']) <= 100, 'At most 100 entities.')
    require(isinstance(m['open_questions'], list) and len(m['open_questions']) <= 100, 'At most 100 questions.')
    for q in m['open_questions']: text(q, 8192, 'question')
    require(isinstance(m['source_node_ids'], list) and len(m['source_node_ids']) <= 100, 'Bounded source node IDs required.')
    for n in m['source_node_ids']: text(n, 200, 'source node')
    for key in ['created_at', 'updated_at', 'expires_at']: timestamp(m[key])
    require(timestamp(m['created_at']) <= timestamp(m['updated_at']) < timestamp(m['expires_at']), 'Invalid snapshot time order.')
    require(isinstance(obj['evidence'], list) and len(obj['evidence']) <= 100, 'At most 100 evidence documents.')
    ids = []
    for e in obj['evidence']:
        require(isinstance(e, dict), 'Evidence object required.')
        text(e.get('evidence_id'), 200, 'evidence_id')
        require(len(canonical(e)) <= 256 * 1024, 'Evidence chunk exceeds 256 KiB.', 'too_large', 413)
        require(e.get('schema_version') == 'legion.evidence/1.0', 'Unsupported evidence schema.', 'unsupported_schema')
        require(e.get('case_id') == m['case_id'], 'Evidence belongs to another case.')
        if e.get('expires_at') is not None:
            require(timestamp(m['expires_at'])<=timestamp(e['expires_at']),'Manifest retention exceeds evidence expiry.')
        records = e.get('records', [])
        require(isinstance(records, list) and len(records) <= 100, 'At most 100 rows/chunk.')
        require(len({row.get('record_id') for row in records if isinstance(row,dict)})==len(records),'Record identities must remain distinct within a retained chunk.')
        for row in records:
            text(row.get('record_id'), 200, 'record_id')
            integer(row.get('ordinal'), 0, 2**31-1, 'ordinal')
            require(len(canonical(row)) <= 65536, 'Retained row exceeds 64 KiB.', 'too_large', 413)
        if e.get('executed_search'):
            search = e['executed_search']; text(search.get('spl'), 65536, 'executed SPL')
            if search.get('earliest') is not None: bounds({k:search.get(k) for k in ['earliest','latest']})
        ids.append(e['evidence_id'])
    require(len(ids) == len(set(ids)) and m['evidence_ids'] == ids, 'Evidence IDs must match ordered manifest membership.')
    require(isinstance(obj['history'], list) and len(obj['history']) <= 1000, 'Bounded original history required.')
    require(len(canonical(obj['history'])) <= 256*1024, 'History exceeds 256 KiB.', 'too_large', 413)
    policy(obj['policy'])
    return obj


def search_url(search):
    text(search.get('spl'), 65536, 'saved SPL')
    require(search.get('earliest') is not None and search.get('latest') is not None,
            'Absolute bounds were not recorded; copy the saved SPL instead.', 'absolute_time_unavailable', 409)
    bounds({k:search[k] for k in ['earliest','latest']})
    # Splunk Search editor route; auto-run explicitly disabled. No dispatch API is called.
    return '/app/search/search?' + urlencode({'q':search['spl'], 'earliest':search['earliest'],
        'latest':search['latest'], 'display.page.search.mode':'verbose'})


def references(snap):
    refs=set()
    for e in snap['evidence']:
        refs.add(e['evidence_id']);refs.update(r['record_id'] for r in e.get('records',[]))
    for a in snap['activities']:
        if a['type']=='evidence_intake': refs.add(a['content']['evidence_id'])
    return refs



def validate_execution(snap,payload):
    fields(payload,['operation_id','base_revision','base_manifest_sha256','kind','selected_evidence_refs','questions','entities','proposed_sources','absolute_bounds','expansion','limits','input_images','workflow_check_id','workflow_plan_sha256'],['operation_id','base_revision','base_manifest_sha256','kind','selected_evidence_refs','limits'])
    operation_id(payload['operation_id'])
    require(payload['kind'] in ['collect_evidence','review_case','analyze_attachments'],'Unsupported operation kind.')
    require('input_images' not in payload or payload['kind']=='analyze_attachments','Images are permitted only for image analysis.')
    kind=payload['kind'];m=snap['manifest']
    refs=payload.get('selected_evidence_refs',[])
    require(isinstance(refs,list) and 0<len(refs)<=200 and set(refs)<=references(snap),'Select existing retained evidence.')
    if kind=='collect_evidence':
        bounds(payload.get('absolute_bounds',{}))
        text(payload.get('questions'),8192,'questions')
        sources=payload.get('proposed_sources');entities=payload.get('entities')
        require(isinstance(sources,list) and len(sources)<=20 and isinstance(entities,list) and len(entities)<=100,'Bounded source/entity selection required.')
        old=m['scope'];new=payload['absolute_bounds'];expansion=payload.get('expansion',{})
        added_sources=[s for s in sources if s not in old['sources']]
        added_entities=[e for e in entities if e not in m['entities']]
        time_expanded=old['time_basis']!='absolute' or new['earliest']<old['earliest'] or new['latest']>old['latest']
        fields(expansion,['time_expanded','sources_added','entities_added','confirmed_by_analyst'],['time_expanded','sources_added','entities_added','confirmed_by_analyst'])
        require(expansion['time_expanded']==time_expanded and expansion['sources_added']==added_sources and expansion['entities_added']==added_entities,'Expansion must enumerate actual changes.')
        require(not(time_expanded or added_sources or added_entities) or expansion['confirmed_by_analyst'] is True,'Explicit scope expansion confirmation is required.')
        limits=payload.get('limits',{});fields(limits,['max_searches','max_runtime_seconds','max_retained_rows','max_retained_bytes'],['max_searches','max_runtime_seconds','max_retained_rows','max_retained_bytes'])
        for name,maximum in [('max_searches',3),('max_runtime_seconds',120),('max_retained_rows',100),('max_retained_bytes',1048576)]:integer(limits[name],1,maximum,name)
    else:
        limits=payload.get('limits',{});fields(limits,['max_records','max_context_tokens','max_output_tokens'],['max_records','max_context_tokens','max_output_tokens'])
        for name,maximum in [('max_records',100),('max_context_tokens',16384),('max_output_tokens',2048)]:integer(limits[name],1,maximum,name)
        if kind=='analyze_attachments':
            images={a['content']['evidence_id'] for a in snap['activities'] if a['type']=='evidence_intake' and a['content']['kind']=='image'}
            require(set(refs)<=images,'Image analysis requires selected image attachments.')
