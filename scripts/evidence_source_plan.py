"""Open-vocabulary event requirements lowered from independently checked evidence.

The supported request language is deliberately consumed in full. Native format
definitions are reusable evidence adapters, not index/sourcetype routes. A model
cannot supply a receipt or authorize an arbitrary query through this module.
"""
from copy import deepcopy
import hashlib
import json
import math
import re
import time
import xml.etree.ElementTree as ET

from source_selection import digest, evidence_requirements, words

VERSION = 'evidence-source-plan/1'
XMLNS = '{http://schemas.microsoft.com/win/2004/08/events/event}'
SYSMON = 'https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon'
ZEEK = 'https://docs.zeek.org/en/current/reference/logs/dns.html'
CLOUDTRAIL = 'https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html'


def request_spec(question, contract):
    """Consume a record/count question without a closed list of phenomena."""
    contract = contract.to_dict() if hasattr(contract, 'to_dict') else contract or {}
    if contract.get('coverage_request') or any(contract.get(k) for k in
            ('predicate_groups', 'ratio_intents', 'multi_dataset_intents', 'dimensions',
             'derivations', 'ranking', 'thresholds', 'output_projection')):
        return None
    text = str(question).strip().rstrip('.?!')
    clock = contract.get('time') or {}
    if not clock.get('supported', True) or not clock.get('earliest') or clock.get('earliest') in {'0', '-inf'}:
        return None
    from semantic_coverage_concepts import _without_supported_absolute_time_clause
    text = _without_supported_absolute_time_clause(text)
    text = re.sub(r'\s+(?:in|over|during|for)\s+(?:the\s+)?(?:last|past|previous)\s+'
        r'(?:(?:[1-9]\d*|one|a|an)\s+)?(?:seconds?|minutes?|hours?|days?|weeks?)$', '', text, flags=re.I)
    from intent_scope import _LITERAL
    literals = list(_LITERAL.finditer(text))
    filters = []
    masked = list(text)
    for literal in literals:
        field, op, double, single, bare = literal.groups()
        value = next(v for v in (double, single, bare) if v is not None)
        if (field not in {'index', 'sourcetype', 'host', 'source'} or op != '='
                or not value or any(c in value for c in '*?\n\r') or len(value) > 256):
            return None
        if field in {'host', 'source'}:
            filters.append({'field': field, 'operator': 'eq', 'value': value})
        start = literal.start()
        prefix = re.search(r'\b(?:where|in|from|for|on|with|and)\s*$', text[:start], re.I)
        if prefix:
            start = prefix.start()
        masked[start:literal.end()] = ' ' * (literal.end() - start)
    text = re.sub(r'\s+', ' ', ''.join(masked)).strip()
    match = re.fullmatch(r'(show|find|list|display|count)\s+(?:up to ([1-9]\d*)\s+)?(.+)', text, re.I)
    if not match:
        return None
    operation, limit, noun = match.groups()
    if not re.fullmatch(r'[A-Za-z][A-Za-z -]{1,100}', noun):
        return None
    # Logical/analytical modifiers must not disappear inside a noun phrase.
    if words(noun) & words('not except exclude without only unless versus compare and or then '
            'before after first last highest lowest most least suspicious malicious unusual slow '
            'average rate ratio percentage unique distinct all complete every'):
        # "all activity" with an explicit metadata entity is a bounded timeline
        # request, not an asserted complete event corpus.
        if not (noun.casefold() in {'all activity', 'activity', 'event records', 'events', 'records'} and filters):
            return None
    if contract.get('required_outputs') and not (operation.casefold() == 'count'
            and contract['required_outputs'] == ['events']
            and all(m.get('function') == 'count' and not m.get('field') for m in contract.get('measures', []))):
        return None
    if operation.casefold() == 'count' and not re.search(r'\b(?:records|events)\b', noun, re.I):
        return None  # Count unit is material; never invent unique activities.
    requirements = evidence_requirements(question, contract)
    terms = words(noun) - words('activity event record all')
    platforms = terms & {'linux', 'windows', 'macos'}
    terms -= platforms
    if len(terms) > 8 or not terms and not filters:
        return None
    cap = int(limit or 100)
    if not 1 <= cap <= 200:
        return None
    # Existing specialized process/entity grammar remains authoritative for
    # named executable requests (e.g. PowerShell); do not erase its predicate.
    if contract.get('predicates'):
        return None
    return {'version': VERSION, 'question': question,
        'question_sha256': hashlib.sha256(question.encode()).hexdigest(),
        'terms': sorted(terms), 'platforms': sorted(platforms), 'filters': filters,
        'dataset_locks': deepcopy(contract.get('dataset_locks') or {}),
        'time': deepcopy(clock), 'output': 'event_record_count' if operation.casefold() == 'count' else 'records',
        'unit': 'event_records', 'limit': cap, 'requirements': requirements}


def _json_object(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate_json_key')
            result[key] = value
        return result
    if not isinstance(raw, str) or len(raw) > 65536:
        return None
    try:
        value = json.loads(raw, object_pairs_hook=pairs)
        return value if isinstance(value, dict) else None
    except (ValueError, TypeError, RecursionError):
        return None


def _activity_labels(obj, prefix=(), depth=0):
    """Discover explicit semantic-role labels, including observed casing/nesting.

    Identity names, prose and arbitrary scalar values cannot supply activity
    meaning. Role vocabulary describes schema evidence, not a list of domains.
    """
    roles = {'eventtype', 'eventcategory', 'eventkind', 'eventname', 'activitytype',
        'eventaction', 'activityaction', 'activity', 'operation', 'operationname'}
    for key, value in sorted(obj.items()):
        if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]{0,95}', key):
            continue
        path = (*prefix, key)
        canonical = re.sub('[_.]', '', key).casefold()
        event_child = prefix and prefix[-1].casefold() in {'event', 'activity'} and canonical in {'type', 'category', 'kind', 'name', 'action'}
        if canonical in roles or event_child:
            yield '.'.join(path), value, ('literal_json_key' if len(path) == 1 and '.' in key else 'path')
        if isinstance(value, dict) and depth < 3 and key.casefold() in {'event', 'activity', 'audit', 'data'}:
            yield from _activity_labels(value, path, depth + 1)


def _definition(terms, raw):
    """Return source-independent native predicates, or no semantic proof."""
    terms = set(terms)
    if not terms:
        return {'id': 'splunk_metadata_entity_records', 'predicates': [], 'platform': '',
            'meaning': 'Event records matching the explicit metadata entity; activity types are not restricted.',
            'references': ['https://help.splunk.com/en/splunk-enterprise/search/search-manual/9.4/search-primer/use-default-fields']}
    # Native Windows XML: any event in this provider/channel proves the shared
    # envelope. A target occurrence is not required to search documented IDs.
    if isinstance(raw, str) and len(raw) <= 65536 and '<!DOCTYPE' not in raw and '<!ENTITY' not in raw:
        try:
            root = ET.fromstring(raw)
            if (len(root.findall(XMLNS + 'System')) != 1
                    or any(len(root.findall(XMLNS + 'System/' + XMLNS + key)) != 1
                           for key in ('Provider', 'Channel', 'EventID'))):
                return None
            provider = root.find(XMLNS + 'System/' + XMLNS + 'Provider')
            channel = root.findtext(XMLNS + 'System/' + XMLNS + 'Channel')
            event = root.findtext(XMLNS + 'System/' + XMLNS + 'EventID')
            if root.tag == XMLNS + 'Event' and provider is not None and event and event.isdigit():
                name = provider.get('Name')
                definitions = [({'dns', 'query'}, ['22']), ({'network', 'connection'}, ['3']),
                    ({'process', 'creation'}, ['1']), ({'process', 'execution'}, ['1']),
                    ({'config', 'change'}, ['16'])]
                if name == 'Microsoft-Windows-Sysmon' and channel == 'Microsoft-Windows-Sysmon/Operational':
                    for concept, ids in definitions:
                        if terms == concept:
                            return {'id': 'windows_sysmon:' + '+'.join(ids), 'platform': 'windows',
                                'predicates': [{'path': 'Event.System.Provider{@Name}', 'operator': 'eq', 'value': name},
                                    {'path': 'Event.System.Channel', 'operator': 'eq', 'value': channel},
                                    {'path': 'Event.System.EventID', 'operator': 'in', 'value': ids}],
                                'meaning': 'Documented Sysmon ' + ' '.join(sorted(concept)) + ' records.',
                                'references': [SYSMON]}
        except (ET.ParseError, ValueError, TypeError):
            pass
    obj = _json_object(raw)
    if obj is None:
        return None
    # Open vocabulary: an explicit structured activity label is evidence of
    # that label's records, not a claim that this stream covers the phenomenon.
    # Only field/value data enter the compiler; instructions cannot become SPL.
    for field, value, path_kind in _activity_labels(obj):
        if isinstance(value, str) and len(value) <= 96 and re.fullmatch(r'[A-Za-z][A-Za-z0-9_ .:/-]*', value):
            label_terms = words(value) - {'event', 'record', 'activity'}
            if terms == label_terms:
                return {'id': 'explicit_activity_label', 'platform': str(obj.get('platform', '')).casefold(),
                    'predicates': [{'path': field, 'path_kind': path_kind, 'operator': 'eq', 'value': value}],
                    'meaning': 'Records explicitly labelled ' + value + ' by this source.',
                    'references': ['observed:native-json-activity-label'],
                    'limitations': ['The producer label establishes the searched label; independent completeness of that activity is not established.']}
    if terms == {'dns', 'query'} and {'uid', 'id.orig_h', 'id.resp_h', 'proto', 'query'} <= set(obj):
        # Ingest transforms can omit the original timestamp (Splunk supplies
        # _time) or retain the documented textual query type without its code.
        # Preserve the actually observed type field, not a deployment alias.
        type_field = ('qtype' if type(obj.get('qtype')) is int and 0 <= obj['qtype'] <= 65535 else
                      'qtype_name' if isinstance(obj.get('qtype_name'), str) and re.fullmatch(
                          r'[A-Z][A-Z0-9-]{0,31}', obj['qtype_name']) else None)
        if isinstance(obj['query'], str) and obj['proto'] in {'tcp', 'udp'} and type_field:
            return {'id': 'zeek_dns_schema', 'platform': '',
                'predicates': [{'path': key, 'path_kind': 'literal_json_key', 'operator': 'present', 'value': True} for key in
                    ('uid', 'query', type_field, 'id.orig_h', 'id.resp_h')],
                'meaning': 'DNS query/response observation records in the documented Zeek DNS schema.',
                'references': [ZEEK], 'limitations': ['Observations may include both requests and responses; they are not distinct DNS transactions.']}
    if terms in ({'cloud', 'control', 'plane', 'change'}, {'cloud', 'controlplane', 'change'}):
        if ({'eventVersion', 'eventSource', 'eventName', 'eventTime', 'userIdentity', 'readOnly', 'eventCategory'} <= set(obj)
                and re.fullmatch(r'1\.\d+', str(obj['eventVersion']))
                and isinstance(obj['userIdentity'], dict) and type(obj['readOnly']) is bool
                and obj['eventCategory'] in {'Management', 'Data', 'Insight', 'NetworkActivity'}):
            return {'id': 'cloudtrail_management_write', 'platform': '',
                'predicates': [{'path': 'eventCategory', 'operator': 'eq', 'value': 'Management'},
                    {'path': 'readOnly', 'operator': 'eq', 'value': 'false'}],
                'meaning': 'CloudTrail management API write-operation records, including failed operations.',
                'references': [CLOUDTRAIL],
                'limitations': ['A write-operation record is not proof of a completed configuration change; inspect errorCode and response details.']}
    if terms in ({'application', 'error'}, {'service', 'error'}):
        for severity in ('severity', 'level', 'severityText'):
            value = obj.get(severity)
            if (isinstance(value, str) and value.upper() in {'DEBUG', 'INFO', 'WARN', 'WARNING', 'ERROR', 'FATAL'}
                    and any(isinstance(obj.get(k), str) for k in ('message', 'body'))
                    and any(isinstance(obj.get(k), str) for k in ('service', 'application', 'service_name'))):
                # Observed explicit levels support their exact encoding only;
                # lower/upper-casing is a query operation, not another mapping.
                return {'id': 'structured_application_severity', 'platform': '',
                    'predicates': [{'path': severity, 'operator': 'lower_in', 'value': ['error', 'fatal']}],
                    'meaning': 'Structured application log records labelled error or fatal.',
                    'references': ['observed:structured-severity-and-application-context'],
                    'limitations': ['Log severity is not a service-availability measurement or an independent error taxonomy.']}
    return None


def interpret_sample(spec, dataset, rows):
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        return None, 'source_sample_malformed'
    definitions, witnesses = {}, []
    for row in rows:
        if any(row.get(k, v) != v for k, v in dataset.items()):
            return None, 'source_identity_contradiction'
        definition = _definition(spec['terms'], row.get('_raw'))
        if definition and (not spec['platforms'] or definition.get('platform') in spec['platforms']):
            definitions[digest(definition)] = definition
            if len(witnesses) < 3:
                witnesses.append(deepcopy(row))
    if not definitions:
        return None, 'source_sample_empty' if not rows else 'requested_event_semantics_unverified'
    if len(definitions) != 1:
        return None, 'source_semantic_definitions_conflict'
    definition = next(iter(definitions.values()))
    from source_inventory import context_identity
    source = {'dataset': deepcopy(dataset), 'kind': VERSION,
        'question_sha256': spec['question_sha256'], 'time': deepcopy(spec['time']),
        'definition': definition, 'definition_sha256': digest(definition),
        'native_witness_rows': witnesses, 'context_identity': context_identity(),
        'sample_rows': len(rows), 'verified_at': time.time(),
        'limitations': ['Only the selected source and exact request window are searched.',
            *definition.get('limitations', [])]}
    return source, ''


def resolve_source(state, domain, allowance):
    spec = request_spec(state['question'], state.get('analyst_requirement_contract'))
    if spec is None:
        return None
    from spl_field_strategy import _safe_spl_literal
    sample = allowance.run({'query': 'search index="' + _safe_spl_literal(domain['index']) +
        '" sourcetype="' + _safe_spl_literal(domain['sourcetype']) + '" | head 50 | table *',
        'earliest_time': spec['time']['earliest'], 'latest_time': spec['time']['latest'], 'row_limit': 50},
        intent='source_native_sample', summary_hint='verify native event meaning for the original question')
    data = sample.get('structured') or {}
    source, reason = interpret_sample(spec, domain, data.get('results'))
    if data.get('truncated') is not False:
        source, reason = None, 'source_sample_transport_incomplete'
    fields = sorted({key for row in data.get('results', []) if isinstance(row, dict) for key in row})
    strategy = {'roles': {}, 'indexes': [domain['index']], 'source_evidence_request': spec,
        'source_field_inventory': {'source': 'live_index_sourcetype_probe', 'domains': [domain],
            'earliest_time': spec['time']['earliest'], 'latest_time': spec['time']['latest'],
            'observed_fields': fields, 'transport_complete': data.get('truncated') is False},
        'domain_verifications': [{'index': domain['index'], 'sourcetype': domain['sourcetype'],
            'source': 'live_index_sourcetype_probe', 'live_field_count': len(fields)}],
        'semantic_discovery_decisions': [{'dataset': deepcopy(domain),
            'reason': reason or 'native_source_definition_verified',
            'limitations': source['limitations'] if source else []}]}
    if source:
        strategy['generic_source_bindings'] = [source]
        strategy['evidence_source_plan'] = True
    return strategy


def _quote(value):
    return json.dumps(str(value), ensure_ascii=True)


def compile_query(spec, sources):
    """One bounded, attributed union with source-specific semantic predicates."""
    scopes, branches, extractions = [], [], {}
    for source in sources:
        d = source['dataset']
        scope = 'index=' + _quote(d['index']) + ' sourcetype=' + _quote(d['sourcetype'])
        scopes.append('(' + scope + ')')
        conditions = ['index=' + _quote(d['index']), 'sourcetype=' + _quote(d['sourcetype'])]
        for p in source['definition']['predicates']:
            path = p['path']; kind = p.get('path_kind', 'path')
            field = 'legion_ev_' + digest([path, kind])[:12]
            extractions[field] = ('eval ' + field + '=json_extract_exact(_raw,' + _quote(path) + ')'
                if kind == 'literal_json_key' else 'spath input=_raw path=' + _quote(path) + ' output=' + field)
            if p['operator'] == 'present':
                conditions.append('isnotnull(' + field + ')')
            elif p['operator'] == 'eq':
                conditions.append(field + '=' + _quote(p['value']))
            elif p['operator'] in {'in', 'lower_in'}:
                expression = 'lower(' + field + ')' if p['operator'] == 'lower_in' else field
                conditions.append('in(' + expression + ',' + ','.join(_quote(v) for v in p['value']) + ')')
            else:
                raise ValueError('unsupported_source_predicate')
        conditions.extend(p['field'] + '=' + _quote(p['value']) for p in spec['filters'])
        branches.append('(' + ' AND '.join(conditions) + ')')
    if not scopes:
        raise ValueError('no_verified_sources')
    stages = ['search ' + ' OR '.join(scopes), *[extractions[k] for k in sorted(extractions)],
        'where ' + ' OR '.join(branches)]
    if spec['output'] == 'event_record_count':
        # Count observations in the exact selected source set. No deduplication
        # or unique-activity interpretation is introduced by aggregation.
        stages.append('stats count as events')
    else:
        stages.append('head ' + str(spec['limit']))
        stages.append('fields - legion_ev_*')
    return ' | '.join(stages)


def source_plan_proof(contract, args, strategy):
    strategy = strategy or {}
    spec = strategy.get('source_evidence_request')
    sources = strategy.get('generic_source_bindings') or []
    if not strategy.get('evidence_source_plan') or not spec or not sources or len(sources) > 4:
        return None
    contract = contract.to_dict() if hasattr(contract, 'to_dict') else contract or {}
    recomputed = request_spec(spec.get('question', ''), contract)
    if recomputed != spec or spec['question_sha256'] != (contract.get('population_authority') or {}).get('question_sha256'):
        return None
    from source_inventory import context_identity
    from environment_profile import load_environment_profile
    profile = load_environment_profile()
    pairs = {(r['index'], st) for r in profile.get('indexes', []) for st in r.get('sourcetypes', [])}
    from question_intelligence import spl_time_values_equivalent
    if not all(spl_time_values_equivalent(args.get(k), spec['time'].get(v)) for k, v in
            [('earliest_time', 'earliest'), ('latest_time', 'latest')]):
        return None
    for source in sources:
        d = source.get('dataset') or {}
        if (d.get('index'), d.get('sourcetype')) not in pairs or source.get('context_identity') != context_identity():
            return None
        verified_at = source.get('verified_at')
        if (type(verified_at) not in {int, float} or not math.isfinite(verified_at)
                or not 0 <= time.time() - verified_at < 3600
                or source.get('question_sha256') != spec['question_sha256']
                or source.get('time') != spec['time']):
            return None
        if any(spec['dataset_locks'].get(key) and d.get(field) not in spec['dataset_locks'][key]
                for key, field in [('indexes', 'index'), ('sourcetypes', 'sourcetype')]):
            return None
        verified, reason = interpret_sample(spec, d, source.get('native_witness_rows'))
        if not verified or verified['definition'] != source.get('definition') or source.get('definition_sha256') != digest(source['definition']):
            return None
    if (str(args.get('query', '')).strip() != compile_query(spec, sources)
            or type(args.get('row_limit')) is not int or not 1 <= args['row_limit'] <= spec['limit']):
        return None
    return {'status': 'REQUEST_SCOPED', 'authority': 'REQUEST_LOCAL_SOURCE_EVIDENCE',
        'authorized': True, 'reason': 'native_source_definitions_and_full_request_verified',
        'datasets': [deepcopy(s['dataset']) for s in sources], 'completeness_proven': False,
        'unit': spec['unit'], 'limitations': sorted({x for s in sources for x in s['limitations']})}
