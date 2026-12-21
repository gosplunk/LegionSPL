"""Native format evidence used by the existing discovery and SPL proof loop.

The local catalog supplies event meaning. Actual bounded native records prove
its applicability to one source. Neither source names nor model output do so.
"""
from copy import deepcopy
import hashlib
import json
import re

XML_NAMESPACE = 'http://schemas.microsoft.com/win/2004/08/events/event'
IMAGE_XPATH = ("/*[local-name()='Event' and namespace-uri()='" + XML_NAMESPACE
    + "']/*[local-name()='EventData' and namespace-uri()='" + XML_NAMESPACE
    + "']/*[local-name()='Data' and namespace-uri()='" + XML_NAMESPACE
    + "' and @Name='Image']/text()")


def requested_event_activity(question):
    from intent_scope import raw_record_request
    if raw_record_request(question):return ''  # Quoted log text is a literal search, not activity intent.
    if re.search(r'\bprocess\s+(?:creation|create|start(?:up)?|execution)\b|\bprocesses\s+(?:created|started)\b', question, re.I):
        return 'process_creation'
    return ''


def native_process_population_complete(question, *, indexes=(), sourcetypes=()):
    """Consume the entire bounded record-request language before compiling.

    Capturing a process name is not proof that other population, projection or
    analysis clauses were understood. Only independently recognized time and
    exact metadata clauses can be removed from this whole-request check.
    """
    if requested_event_activity(question) != 'process_creation':return False
    from analyst_requirements import extract_process_name_predicates
    from intent_scope import _LITERAL
    from spl_summary_authority import strip_referential_interpretation_clause
    text=strip_referential_interpretation_clause(str(question).strip())
    preface=re.match(r'^in\s+(?:the\s+)?(?:historical\s+)?([A-Za-z0-9_.:-]+)\s+dataset\s*,\s*',text,re.I)
    if preface:
        if preface[1].casefold() not in {str(index).casefold() for index in indexes}:return False
        text=text[preface.end():]
    predicates=extract_process_name_predicates(text)
    if len(predicates)>1:return False
    entity=re.escape(str(predicates[0].value)) if predicates else ''
    entity_clause=rf'(?:"{entity}"|\'{entity}\'|{entity})\s+' if entity else r'(?:(?:windows|sysmon|all)\s+)?'
    prefix=re.match(rf'^(?:show|find|list|return|display)\s+(?:up\s+to\s+[1-9]\d*\s+)?{entity_clause}'
        r'process\s+(?:creation|create|start(?:up)?|execution)(?:\s+(?:records|events|activity))?\b', text, re.I)
    if not prefix:return False
    remainder=text[prefix.end():]
    masked=list(remainder)
    for match in _LITERAL.finditer(remainder):
        field, operator, double, single, bare=match.groups()
        value=next(item for item in (double,single,bare) if item is not None).rstrip('.?!')
        if field.casefold() not in {'index','sourcetype','host','source'} or operator!='=':return False
        if any(c in value for c in '*?'):return False
        if field.casefold()=='index' and value.casefold() not in {str(v).casefold() for v in indexes}:return False
        if field.casefold()=='sourcetype' and value.casefold() not in {str(v).casefold() for v in sourcetypes}:return False
        masked[match.start():match.end()]=' '*(match.end()-match.start())
    remainder=''.join(masked)
    from question_intelligence import _match_utc_datetime_range, _DATETIME_RANGE_INTENT_RE, _DATETIME_ONE_SIDED_INTENT_RE
    normalized=re.sub(r'\b(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)\s+UTC\b',
        lambda m:m[1]+'T'+m[2]+'Z', remainder, flags=re.I).casefold()
    parsed,error=_match_utc_datetime_range(normalized)
    if parsed is not None and not error:
        remainder=_DATETIME_ONE_SIDED_INTENT_RE.sub(' ',_DATETIME_RANGE_INTENT_RE.sub(' ',normalized))
    remainder=re.sub(r'\b(?:last|past|previous)\s+(?:(?:[1-9]\d*|one|a|an)\s+)?(?:seconds?|minutes?|hours?|days?|weeks?)\b',' ',remainder,flags=re.I)
    # Conjunctions connect already consumed clauses. Negation, alternatives,
    # modifiers, other projections and additional questions remain visible.
    remainder=re.sub(r'\b(?:in|from|where|with|and|over|during|for|the)\b',' ',remainder,flags=re.I)
    return not remainder.strip(' \t\r\n.,?!')


def _request(contract):
    payload = contract.to_dict() if hasattr(contract, 'to_dict') else contract or {}
    if not (payload.get('population_authority') or {}).get('native_event_population_complete'):
        return None
    activities = [p.get('value') for p in payload.get('required_literals', []) if p.get('kind') == 'event_activity']
    if activities != ['process_creation'] or any(payload.get(k) for k in (
            'measures', 'dimensions', 'ranking', 'thresholds', 'derivations', 'predicate_groups',
            'ratio_intents', 'multi_dataset_intents', 'required_outputs', 'output_projection')):
        return None
    predicates = payload.get('predicates') or []
    if any(p.get('semantic_role') != 'process_name' or p.get('operator') != 'eq' for p in predicates) or len(predicates) > 1:
        return None
    if any(p.get('kind') not in {'event_activity', 'process_name', 'record_limit', 'result_shape'}
           for p in payload.get('required_literals', [])):
        return None
    population = payload.get('population_authority', {}).get('predicates', [])
    if any(p.get('field') not in {'index', 'sourcetype', 'host', 'source'}
           or p.get('operator') != '=' or p.get('authority') != 'USER_EXPLICIT' for p in population):
        return None
    metadata_filters = [deepcopy(p) for p in population if p.get('field') in {'host', 'source'}]
    if any(not isinstance(p.get('value'), str) or not p['value'] or any(c in p['value'] for c in '*?') for p in metadata_filters):
        return None
    caps = [int(p['value']) for p in payload.get('required_literals', []) if p.get('kind') == 'record_limit' and str(p.get('value')).isdigit()]
    if len(caps) > 1 or caps and not 1 <= caps[0] <= 200:
        return None
    return {'activity': activities[0], 'entity': str(predicates[0]['value']) if predicates else '',
            'limit': caps[0] if caps else 100, 'time': payload.get('time') or {},
            'dataset_locks': payload.get('dataset_locks') or {},
            'metadata_filters': metadata_filters,
            'question_sha256': payload.get('population_authority', {}).get('question_sha256')}


def _definition():
    from windows_event_code_catalog import load_catalog
    catalog = load_catalog()
    rows = [r for r in catalog.get('entries', []) if r.get('intent') == 'windows_process_activity']
    if len(rows) != 1 or rows[0].get('event_codes') != ['1'] or rows[0].get('channel') != 'Microsoft-Windows-Sysmon/Operational':
        return None
    return {'entry': rows[0], 'version': catalog['version'], 'provenance': deepcopy(catalog.get('provenance', {})), 'sha256': hashlib.sha256(
        json.dumps([catalog['version'], rows[0]], sort_keys=True).encode()).hexdigest()}


def _quote(value):
    from spl_field_strategy import _safe_spl_literal
    return '"' + _safe_spl_literal(str(value)) + '"'


def native_context_query(dataset):
    definition = _definition()
    if not definition:
        return ''
    return ('search index=' + _quote(dataset['index']) + ' sourcetype=' + _quote(dataset['sourcetype'])
        + ' | spath input=_raw path=Event.System.EventID output=legion_event_id'
        + ' | spath input=_raw path=Event.System.Channel output=legion_channel'
        + ' | spath input=_raw path=Event.System.Provider{@Name} output=legion_provider'
        + ' | search legion_event_id=' + _quote(definition['entry']['event_codes'][0])
        + ' legion_channel=' + _quote(definition['entry']['channel'])
        + ' legion_provider="Microsoft-Windows-Sysmon"')


def native_event_query(contract, dataset):
    request = _request(contract)
    context = native_context_query(dataset)
    if not request or not context:
        return ''
    if request['metadata_filters']:
        selected = ''.join(' ' + row['field'] + '=' + _quote(row['value']) for row in request['metadata_filters'])
        context = context.replace(' | ', selected + ' | ', 1)
    # Named selection does not shift when an earlier Data element is empty.
    # Splunk omits empty values from spath's values array, so parallel
    # Data/@Name and Data arrays are not a sound positional extraction.
    query = (context + ' | xpath outfield=legion_process_path '
        + _quote(IMAGE_XPATH)
        + ' field=_raw')
    if request['entity']:
        entity = request['entity'].casefold()
        # The documented current executable Image is distinct from ParentImage.
        # A program name without an extension accepts its Windows .exe spelling.
        pattern = '(?i)(^|[\\\\/])' + re.escape(entity) + ('' if '.' in entity else '(?:[.]exe)?') + '$'
        query += ' | where match(legion_process_path,' + _quote(pattern) + ')'
    outputs = list(dict.fromkeys(['_time', 'host', *[p['field'] for p in request['metadata_filters']],
        'legion_event_id', 'legion_process_path', '_raw']))
    return query + ' | head ' + str(request['limit']) + ' | table ' + ' '.join(outputs)


def native_sample_evidence(data):
    from spl_field_discovery import field_inventory_completeness_error
    from investigation_evidence import _native_event_fields, _native_definition_context
    error = field_inventory_completeness_error(data)
    if error:
        return [], error
    rows = data['structured']['results']
    if any(not isinstance(row, dict) for row in rows):
        return [], 'native_sample_malformed'
    witnesses = []
    for row in rows:
        native = _native_event_fields(row)
        if native is None:
            continue
        definition = _native_definition_context(native, row)
        if definition is None:
            # Contradictory extracted fields cannot be hidden by a source name.
            if _native_definition_context(native, {'_raw': row.get('_raw')}):
                return [], 'native_format_contradictory_extraction'
            continue
        witnesses.append({'row': deepcopy(row), 'native': native, 'definition': definition})
    return witnesses, '' if witnesses else 'native_format_unverified'


def resolve_native_source(state, domain, allowance):
    """One interpreter, replayed by the existing discovery action cursor."""
    contract = state.get('analyst_requirement_contract') or {}
    request = _request(contract)
    if not request or not _definition():
        return None
    cap = min(50, request['limit'])
    base = 'search index=' + _quote(domain['index']) + ' sourcetype=' + _quote(domain['sourcetype'])
    args = {'query': base + ' | head ' + str(cap) + ' | table *',
            'earliest_time': allowance.bounds['earliest'], 'latest_time': allowance.bounds['latest'], 'row_limit': cap}
    sample = allowance.run(args, intent='source_native_sample',
        summary_hint='identify the native record family and independently check its extracted fields')
    witnesses, reason = native_sample_evidence(sample)
    if not witnesses:
        return {'roles': {}, 'semantic_discovery_decisions': [{'dataset': domain, 'reason': reason, 'limitations': []}]}
    target = [w for w in witnesses if w['definition']['name'] == _definition()['entry']['name']]
    context_rows = len(sample['structured']['results']) if target else None
    if not target:
        targeted = allowance.run({**args, 'query': native_context_query(domain) + ' | head ' + str(cap) + ' | table *'},
            intent='native_documented_context_sample',
            summary_hint='inspect the catalog-defined event kind using native XML paths; a matching entity is not required')
        context_rows = len(targeted.get('structured', {}).get('results', []))
        target, error = native_sample_evidence(targeted)
        if error and error != 'native_format_unverified' or context_rows and not target:
            return {'roles': {}, 'semantic_discovery_decisions': [{'dataset': domain,
                'reason': error or 'native_target_context_unverified', 'limitations': []}]}
        if any(w['definition']['name'] != _definition()['entry']['name'] for w in target):
            return {'roles': {}, 'semantic_discovery_decisions': [{'dataset': domain,
                'reason': 'native_context_query_mismatch', 'limitations': []}]}
    retained = [witnesses[0]['row'], *[w['row'] for w in target[:1]]]
    observed = sorted({field for row in sample['structured']['results'] for field in row})
    if any(not any(isinstance(row.get(p['field']), str) for row in retained) for p in request['metadata_filters']):
        return {'roles': {}, 'semantic_discovery_decisions': [{'dataset': domain,
            'reason': 'requested_metadata_field_unverified', 'limitations': []}]}
    evidence = {'dataset': deepcopy(domain), 'time': deepcopy(request['time']),
        'question_sha256': request['question_sha256'], 'definition_sha256': _definition()['sha256'],
        'catalog_version': _definition()['version'], 'catalog_provenance': _definition()['provenance'], 'native_witness_rows': retained,
        'context_rows_observed': context_rows, 'context_results_complete': True,
        'meaning_source': _definition()['provenance'].get('selected_path', ''),
        'extraction': 'native XML spath for System and named XPath for Image; existing EventID/Image aliases are not assumed searchable',
        'limitations': ['Only this verified source is searched; complete environment coverage is not established.',
            'The catalog defines process creation independently of whether the requested program appears in a sample.']}
    query = native_event_query(contract, domain)
    return {'intent': 'windows_process_activity', 'roles': {}, 'indexes': [domain['index']],
        'sourcetype': domain['sourcetype'], 'trusted_fields': ['_raw', '_time', 'host'],
        'generic_source_bindings': [evidence], 'grounded_event_query': query,
        'source_field_inventory': {'domains': [domain], 'observed_fields': observed,
            'earliest_time': allowance.bounds['earliest'], 'latest_time': allowance.bounds['latest'],
            'transport_complete': True, 'population_inventory_complete': False},
        'domain_verifications': [{'index': domain['index'], 'sourcetype': domain['sourcetype'],
            'source': 'live_native_definition_sample', 'live_field_count': len(observed), 'probe_error': ''}],
        'semantic_discovery_decisions': [{'dataset': domain, 'reason': 'live_native_semantics_verified',
            'limitations': evidence['limitations']}]}


def native_event_query_proof(contract, args, strategy):
    """Check every supported request constraint and exact executable lowering.

    This proves one bounded language subset, like the existing numeric/event
    proof projections. Any changed expression returns to normal strict proof.
    """
    request = _request(contract)
    sources = (strategy or {}).get('generic_source_bindings') or []
    if not request or len(sources) != 1 or not _definition():
        return None
    source = sources[0]
    domain = source.get('dataset') or {}
    if set(domain) != {'index', 'sourcetype'} or any(not isinstance(v, str) or not v for v in domain.values()):
        return None
    if source.get('question_sha256') != request['question_sha256'] or source.get('time') != request['time']:
        return None
    if (source.get('definition_sha256') != _definition()['sha256']
            or source.get('catalog_provenance') != _definition()['provenance']
            or source.get('context_results_complete') is not True):
        return None
    for key, name in (('indexes', 'index'), ('sourcetypes', 'sourcetype')):
        locks = request['dataset_locks'].get(key) or []
        if locks and locks != [domain[name]]:
            return None
    rows = source.get('native_witness_rows') or []
    if any(not isinstance(row, dict) or any(row.get(key, value) != value for key, value in domain.items()) for row in rows):
        return None
    witnesses, error = native_sample_evidence({'structured': {'results': rows, 'total_rows': len(rows), 'truncated': False}})
    if error or not witnesses:
        return None
    if any(not any(isinstance(row.get(p['field']), str) for row in rows) for p in request['metadata_filters']):
        return None
    if (source.get('catalog_version') != _definition()['version']
            or type(source.get('context_rows_observed')) is not int or source['context_rows_observed'] < 0
            or source['context_rows_observed'] and not any(w['definition']['name'] == _definition()['entry']['name'] for w in witnesses)):
        return None
    from question_intelligence import spl_time_values_equivalent
    if not all(spl_time_values_equivalent(args.get(k), request['time'].get(v))
               for k, v in (('earliest_time', 'earliest'), ('latest_time', 'latest'))):
        return None
    if type(args.get('row_limit')) is not int or not 1 <= args['row_limit'] <= request['limit']:
        return None
    if str(args.get('query', '')).strip() != native_event_query(contract, domain):
        return None
    return {'status': 'REQUEST_SCOPED', 'authority': 'REQUEST_LOCAL_NATIVE_DEFINITION', 'authorized': True,
        'reason': 'native_catalog_and_exact_query_lowering_verified', 'datasets': [deepcopy(domain)],
        'completeness_claimed': False, 'limitations': deepcopy(source.get('limitations') or []),
        'catalog_version': source['catalog_version'], 'definition_sha256': source['definition_sha256'],
        'catalog_provenance': deepcopy(source['catalog_provenance'])}


def validate_native_event_result(contract, args, strategy, data):
    """Independently check the returned extraction against each native record."""
    if not (strategy or {}).get('grounded_event_query'):
        return
    if not native_event_query_proof(contract, args, strategy):
        raise ValueError('native_result_query_proof_missing')
    from investigation_evidence import _native_event_fields, _native_definition_context
    rows = (data.get('structured') or {}).get('results')
    if not isinstance(rows, list):
        raise ValueError('native_result_records_missing')
    request = _request(contract)
    for row in rows:
        native = _native_event_fields(row) if isinstance(row, dict) else None
        context = _native_definition_context(native, row) if native else None
        if not context or context['name'] != _definition()['entry']['name']:
            raise ValueError('native_result_context_mismatch')
        image = native['event_data'].get('Image')
        if row.get('legion_process_path') != image or str(row.get('legion_event_id')) != native['system']['EventID']:
            raise ValueError('native_result_extraction_mismatch')
        if any(row.get(p['field']) != p['value'] for p in request['metadata_filters']):
            raise ValueError('native_result_metadata_mismatch')
        if request['entity']:
            name = re.split(r'[\\/]', image)[-1].casefold()
            entity = request['entity'].casefold()
            if name not in {entity, entity + '.exe' if '.' not in entity else entity}:
                raise ValueError('native_result_entity_mismatch')
    data['native_result_validation'] = {'rows_verified': len(rows),
        'method': 'independent_native_XML_definition_and_extraction_comparison',
        'catalog_version': _definition()['version'], 'catalog_provenance': _definition()['provenance']}
