"""Question-owned evidence requirements and source decision receipts.

This module never grants search authority. Inventory, descriptions, model
proposals and field names are untrusted relevance hints. Native/schema verifiers
and the ordinary query/identity gates own execution authority.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import re

VERSION = 'source-selection/1'


def verified_platform(source):
    """Native meaning, never an index name or a source description."""
    definition = source.get('definition') or {}
    if str(definition.get('id', '')).startswith('windows_sysmon:') and definition.get('platform') == 'windows':
        return 'windows'  # Issued by the native envelope verifier; never a dataset-name hint.
    binding = source.get('binding') or {}
    if binding.get('binding_kind') == 'native_event_field_map':
        from native_authentication_evidence import validate
        return 'windows' if validate(source) else ''
    if (binding.get('binding_kind') == 'documented_value_map'
            and any(e.get('definition_id') == 'linux_audit_user_auth' for e in binding.get('evidence', []))):
        return 'linux'  # The normal binding validator still checks this receipt.
    return ''


def coverage_has_unassessed_sources(authority, discovery=None):
    """Execution completion is independent of unanswered source coverage."""
    if not isinstance(authority, dict):
        return False
    discovery = discovery if isinstance(discovery, dict) else {}
    return bool(discovery.get('unprobed_datasets') or discovery.get('candidates_truncated')
        or discovery.get('ranked_deferred_candidates') or authority.get('unverified_candidate_count')
        or authority.get('unsearched_datasets')
        or authority.get('candidates_truncated')
        or authority.get('truncated_candidate_count'))


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
        ensure_ascii=True, allow_nan=False).encode()).hexdigest()


def words(value):
    """Language normalization, independent of vendor and physical source names."""
    text = re.sub(r'([a-z])([A-Z])', r'\1 \2', str(value))
    aliases = {'auth': 'authentication', 'login': 'authentication', 'logon': 'authentication',
        'signin': 'authentication', 'failed': 'failure', 'failures': 'failure',
        'errors': 'error', 'queries': 'query', 'processes': 'process',
        'connections': 'connection', 'changes': 'change', 'events': 'event',
        'records': 'record', 'privileges': 'privilege', 'configuration': 'config',
        'created': 'creation', 'create': 'creation', 'started': 'start'}
    return {aliases.get(w, w) for w in re.findall(r'[a-z][a-z0-9]*', text.casefold())}


def evidence_requirements(question, contract=None):
    """Represent all request parts without substituting a physical source.

    The verbatim question and existing immutable analytical contract remain the
    authority. Open vocabulary terms guide discovery only; they do not certify
    an interpretation, an event predicate or an analytical transformation.
    """
    from question_intelligence import extract_explicit_dataset_locks
    from intent_scope import explicit_population_predicates
    contract = contract.to_dict() if hasattr(contract, 'to_dict') else contract or {}
    locks = contract.get('dataset_locks') or extract_explicit_dataset_locks(question)
    time = deepcopy(contract.get('time') or {})
    text = str(question)
    # The time parser may retain the whole sentence as original_phrase.
    # Remove only recognized time clauses, never the phenomenon itself.
    from semantic_coverage_concepts import _without_supported_absolute_time_clause
    text = _without_supported_absolute_time_clause(text)
    text = re.sub(r'\b(?:last|past|previous)\s+(?:(?:\d+|a|an|one)\s+)?(?:seconds?|minutes?|hours?|days?|weeks?)\b', ' ', text, flags=re.I)
    from intent_scope import _LITERAL
    text = _LITERAL.sub(' ', text)
    excluded = words('show find list return display count how many up to all activity event record '
        'in the a an from for of on with where during over and by last past previous hour day week '
        'number total distinct unique compare comparison trend timeline relationship between')
    terms = sorted(words(text) - excluded)
    # Explicit platform prose is a restriction, never an implicit routing hint.
    restrictions = sorted(words(text) & {'linux', 'windows', 'macos'})
    phenomenon = [v for v in terms if v not in restrictions]
    predicates = [deepcopy(p) for p in contract.get('predicates', [])]
    entities = [p.__dict__ for p in explicit_population_predicates(question)[0]
                if p.field not in {'index', 'sourcetype', 'earliest', 'latest'}]
    output = ('relationships' if contract.get('multi_dataset_intents') else
        'trends' if time.get('time_bin') or re.search(r'\btrend|\bover time\b', question, re.I) else
        'comparison' if re.search(r'\bcompare|\bversus\b', question, re.I) else
        'timeline' if re.search(r'\btimeline\b', question, re.I) else
        'aggregates' if contract.get('measures') else 'records')
    unit = ('distinct_entities' if any(p.get('function') in {'dc', 'distinct_count'}
        for p in contract.get('measures', [])) else 'event_records')
    return {'version': VERSION, 'question': question, 'question_sha256': digest(question),
        'phenomenon': {'text': text.strip(), 'terms': phenomenon, 'authority': 'request_text'},
        'explicit_restrictions': {'datasets': deepcopy(locks), 'platforms': restrictions},
        'entities': entities, 'time': time, 'output': output, 'unit': unit,
        'semantic_predicates': predicates,
        'evidence_needed': [{'id': 'activity', 'requirement': 'Establish the requested event meaning for each selected source'},
            *[{'id': 'predicate:' + str(i), 'requirement': p} for i, p in enumerate(predicates)],
            {'id': 'scope', 'requirement': 'Preserve explicit entities, restrictions and fixed time bounds'},
            {'id': 'coverage', 'requirement': 'Assess complementary sources and disclose unassessed scope'}],
        'ambiguities': list((contract.get('population_authority') or {}).get('unresolved_population_terms', [])),
        'interpretation_complete': False, 'model_proposals_are_authority': False}


def candidate_evidence(dataset, profile, requirements):
    """Rank semantic evidence before labels; no names are execution proof."""
    index, source = dataset['index'], dataset['sourcetype']
    card = ((profile.get('index_sourcetype_semantics') or {}).get(index) or {}).get(source) or (profile.get('sourcetype_semantics') or {}).get(source) or {}
    scoped = ((profile.get('index_sourcetype_field_inventory') or {}).get(index) or {}).get(source)
    inventory = scoped if isinstance(scoped, dict) else (profile.get('sourcetype_field_inventory') or {}).get(source) or {}
    if not isinstance(inventory, dict):
        inventory = {'fields': inventory if isinstance(inventory, list) else []}
    descriptions = ' '.join(str(v) for v in [card.get('description', ''), *card.get('use_cases', [])])
    requested = set(requirements['phenomenon']['terms'])
    # Outcome is a predicate on an activity, not a replacement for that activity.
    activity = requested - {'failure', 'successful', 'success', 'error'}
    description_terms = words(descriptions)
    field_terms = words(' '.join(str(r.get('field', '')) for r in inventory.get('fields', []) if isinstance(r, dict)))
    field_names = {str(r.get('field', '')).casefold() for r in inventory.get('fields', []) if isinstance(r, dict)}
    paired_labels = ('authentication' in activity
        and bool(field_names & {'outcome', 'result', 'decision', 'action', 'res', 'status'})
        and bool(field_names & {'event_kind', 'event_type', 'event_category', 'activity', 'operation', 'type'}))
    label_terms = words(index + ' ' + source)
    observed_labels = card.get('observed_source_labels') or []
    path_terms = words(' '.join(v for v in observed_labels[:8] if isinstance(v, str)))
    evidence = []
    if activity & description_terms:
        evidence.append({'kind': 'source_description', 'terms': sorted(activity & description_terms),
            'references': list(card.get('sources') or [])[:8], 'supports': 'relevance_only'})
    if activity & field_terms:
        evidence.append({'kind': 'schema_observation', 'terms': sorted(activity & field_terms),
            'scope': 'exact_dataset' if isinstance(scoped, dict) else 'unscoped_hint', 'supports': 'relevance_only'})
    if paired_labels:
        evidence.append({'kind': 'co_occurring_schema_fields', 'terms': ['authentication'],
            'supports': 'relevance_only', 'reason': 'Event-context and outcome fields make a bounded semantic probe informative.'})
    if activity & label_terms:
        evidence.append({'kind': 'inventory_label', 'terms': sorted(activity & label_terms), 'supports': 'relevance_only'})
    if activity & path_terms:
        evidence.append({'kind': 'observed_source_label', 'terms': sorted(activity & path_terms),
            'supports': 'relevance_only', 'scope': 'exact_dataset'})
    platforms = requirements['explicit_restrictions']['platforms']
    platform_match = not platforms or set(platforms) <= description_terms
    # Field and value evidence may later establish a platform absent in metadata.
    # Until then do not silently admit a different explicit platform.
    platform_status = 'not_restricted' if not platforms else 'description_supported' if platform_match else 'unresolved'
    matching = activity & description_terms
    level = ('supported_hint' if matching else 'schema_hint' if activity & field_terms or paired_labels
             else 'name_hint' if activity & (label_terms | path_terms) else 'unknown')
    # An ordinal evidence ordering, not a probability or confidence percentage.
    priority = (3 if matching else 2 if activity & field_terms or paired_labels else 1 if activity & (label_terms | path_terms) else 0)
    family = digest([sorted(description_terms), sorted(field_terms), sorted(path_terms)])
    return {'relevance': level, 'supporting_evidence': evidence,
        'semantic_status': 'unverified', 'authorization': 'connection_enforced_not_yet_observed',
        'time_availability': 'unknown', 'execution_readiness': 'unverified',
        'coverage_contribution': sorted(matching or activity & field_terms),
        'platform_scope': platform_status, 'priority': priority,
        'evidence_family': family, 'evidence_identity': digest([descriptions, inventory, sorted(path_terms)])}


def order_candidates(candidates, profile, requirements):
    """Evidence ordering with complementary schema diversity; permutation stable."""
    from domain_investigation import visible_settings
    domain_settings = {(s['index'], s['sourcetype']): s for s in
                       visible_settings(requirements.get('question', ''), profile) if s['enabled']}
    decorated = []
    for candidate in candidates:
        row = deepcopy(candidate)
        assessment = candidate_evidence(row['dataset'], profile, requirements)
        pair = (row['dataset']['index'], row['dataset']['sourcetype'])
        if pair in domain_settings:
            setting = domain_settings[pair]
            assessment['priority'] = 4
            assessment['supporting_evidence'].append({
                'kind': 'operator_domain_setting', 'scope': 'exact_dataset',
                'terms': [setting['capability']], 'supports': 'probe_priority_only',
                'mapping_sha256': digest(setting),
            })
        row['assessment'] = assessment
        decorated.append(row)
    decorated.sort(key=lambda r: (-r['assessment']['priority'],
        0 if r['assessment']['platform_scope'] == 'description_supported' else 1,
        -len(r['assessment']['coverage_contribution']),
        -r.get('probe_rank', 0), r['assessment']['evidence_identity'], digest(r['dataset'])))
    # Diversify only within equal relevance classes. Unknown inventory cannot
    # displace complementary evidence merely by having a different schema.
    output = []
    for priority in (4, 3, 2, 1, 0):
        rows = [r for r in decorated if r['assessment']['priority'] == priority]
        seen, first, siblings = set(), [], []
        for row in rows:
            family = row['assessment']['evidence_family']
            (siblings if family in seen else first).append(row)
            seen.add(family)
        output.extend(first + siblings)
    return output


def decision_receipts(cursor, sources):
    selected = {(s['dataset']['index'], s['dataset']['sourcetype']): s for s in sources}
    decisions = {(r['dataset']['index'], r['dataset']['sourcetype']): r for r in cursor.get('decisions', [])}
    receipts = []
    for row in cursor['discovery'].get('candidates', []):
        dataset = row['dataset']; pair = dataset['index'], dataset['sourcetype']
        source, decision = selected.get(pair), decisions.get(pair)
        assessment = deepcopy(row.get('assessment') or {})
        binding = (source or {}).get('binding') or {}
        reuse = binding.get('evidence_level') == 'recent_verified'
        definition = (source or {}).get('definition') or {}
        evidence = binding.get('evidence') or []
        references = list(definition.get('references') or [])
        references.extend(ref for item in evidence if isinstance(item, dict) for ref in item.get('references', []) if isinstance(ref, str))
        meaning = definition.get('meaning') or ('Windows Security logon outcome records, verified against native XML and extracted fields.'
            if binding.get('binding_kind') == 'native_event_field_map' else
            'HTTP response status verified against the native request/response record.' if binding.get('semantic_role') == 'http_status' else
            'Authentication context and outcome predicates verified for this exact source.' if source else '')
        receipts.append({'candidate': deepcopy(dataset), **assessment,
            'status': 'selected' if source else 'unresolved' if decision and decision.get('verification_performed') is not False else 'not_assessed',
            'reason': ('compatible_saved_semantics_reused' if reuse else decision.get('reason')) if decision else
                'not_assessed_' + (cursor.get('stop_reason') or cursor.get('completion_reason') or 'pending'),
            'verification': deepcopy(evidence), 'semantic_summary': meaning,
            'evidence_references': list(dict.fromkeys(references))[:8],
            'authorization': 'observed_with_request_connection' if source else 'not_established',
            'semantic_status': 'verified' if source else 'unverified',
            'execution_readiness': 'ready' if source else 'unresolved',
            'saved_knowledge_reused': reuse,
            'time_availability': deepcopy(binding.get('occurrence_evidence') or 'unknown'),
            'limitations': deepcopy((decision or {}).get('limitations') or [])})
    for key, status in [('excluded_candidates', 'excluded'), ('ranked_deferred_candidates', 'not_assessed')]:
        for row in cursor['discovery'].get(key, []):
            receipts.append({'candidate': deepcopy(row['dataset']), 'status': status,
                'reason': row['reason'], 'semantic_status': 'unverified',
                'execution_readiness': 'not_selected', 'saved_knowledge_reused': False})
    return receipts


def compile_verified_record_plan(contract, strategy, *, limit=100):
    """Lower the whole supported occurrence request from validated source receipts.

    Analytical clauses and entity-role mappings stay with their existing typed
    compiler. This lowering cannot reinterpret them as an unfiltered record list.
    """
    from analyst_requirements import parse_analyst_requirement_contract
    from coverage_runtime import resolve_coverage
    contract = parse_analyst_requirement_contract(contract)
    if contract is None:
        return None
    request = dict(contract.coverage_request)
    record_limits = [p.value for p in contract.required_literals if p.kind == 'record_limit' and p.required]
    if record_limits:
        if len(record_limits) != 1 or not str(record_limits[0]).isdigit() or not 1 <= int(record_limits[0]) <= 200:
            return None
        limit = int(record_limits[0])
    if (request.get('operation') not in {'show', 'find'}
            or request.get('coverage_requirement') == 'complete'
            or request.get('concept_id') not in {'AUTHENTICATION_ACTIVITY', 'HTTP_ACTIVITY'}
            or any((contract.measures, contract.dimensions, contract.ranking,
                    contract.thresholds, contract.derivations, contract.ratio_intents,
                    contract.multi_dataset_intents, contract.predicate_groups))):
        return None
    if any(p.field not in {'index', 'sourcetype', 'host', 'source'}
            for p in contract.population_authority.predicates):
        return None
    resolution = resolve_coverage(contract, field_strategy=strategy)
    if not resolution or not resolution['proof']['authorized']:
        return None
    from spl_field_strategy import _safe_spl_literal
    def atom(p):
        field = p['field']; operator = p['operator']; value = p['value']
        quoted = lambda v: '"' + _safe_spl_literal(str(v)) + '"'
        if operator == 'eq': return field + '=' + quoted(value)
        if operator == 'in': return field + ' IN (' + ','.join(quoted(v) for v in value) + ')'
        if operator in {'gte', 'lt'} and type(value) in {int, float}:
            return field + ('>=' if operator == 'gte' else '<') + str(value)
        raise ValueError('unsupported_source_predicate')
    branches = []
    for row in resolution['proof'].get('source_predicates', []):
        d = row['dataset']
        predicates = row.get('predicates') or [*row.get('context_predicates', []), row['outcome_predicate']]
        terms = [atom({'field': k, 'operator': 'eq', 'value': v}) for k,v in d.items()]
        terms.extend(atom(p) for p in predicates)
        for p in contract.population_authority.predicates:
            if p.field in {'host', 'source'}:
                if p.operator != '=':
                    return None
                terms.append(atom({'field':p.field,'operator':'eq','value':p.value}))
        branches.append('(' + ' '.join(terms) + ')')
    if not branches:
        return None
    return {'query': 'search ' + ' OR '.join(branches) + ' | head ' + str(limit),
        'earliest_time': contract.time.earliest, 'latest_time': contract.time.latest, 'row_limit': limit}
