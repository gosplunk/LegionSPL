"""Request-visible domain candidates and native execution for grouped event counts.

The planner proposes source IDs and semantic roles. Only enabled operator mappings,
current-window witnesses and the analyst's count criterion authorize the search.
"""
from __future__ import annotations

import hashlib
import json
import re

import domain_investigation as domains
from authentication_sequence import _field, _value
from domain_catalog_context import _authorized_inventory, _permitted_sources
from mcp_result_status import mcp_backend_failure
from query_policy import validate_query_args
from source_selection import digest


def _words(value):
    return set(re.findall(r'[^\W_]+', value.casefold()))


PLANNER_CHOICE_LIMIT = 8


def _population_key(row):
    # A shared operator name can describe partitions with different physical schemas.
    # Without one, require the same sourcetype, bindings, event values and scope.
    names = row.get('source_aliases') or []
    semantic = [row['capability']]
    if names:
        semantic.extend([names[0].casefold(), 'realm' in row['bindings']])
    else:
        semantic.extend([row['sourcetype'], row['bindings'], row['outcomes'], row['context']])
    return 'population_' + digest(semantic)[:20]


def _catalog_groups(state):
    inventory = state.get('source_environment') or {}
    if not _authorized_inventory(inventory):
        return {}, []
    question = state['question']
    settings = [row for row in domains.load_domain_settings() if row['enabled']]
    mapped_pairs = {(row['index'], row['sourcetype']) for row in settings}
    visible = {(c['dataset']['index'], c['dataset']['sourcetype'])
               for c in _permitted_sources(question, inventory, allowed_pairs=mapped_pairs)}
    words = _words(question)
    groups, representatives = {}, {}
    for row in settings:
        index, st = row['index'], row['sourcetype']
        if (index, st) not in visible:
            continue
        info = (inventory.get('index_sourcetype_semantics') or {}).get(index, {}).get(st) or {}
        general = (inventory.get('sourcetype_semantics') or {}).get(st) or {}
        description = (info.get('description') or general.get('description') or '')[:180]
        labels = [v for v in info.get('observed_source_labels', []) if isinstance(v, str)][:3]
        aliases = row.get('source_aliases', [])
        categories = [term['value'].strip("'\"").replace('-', ' ') for term in row['context']]
        category = max((v for v in categories if re.fullmatch(r'[A-Za-z][A-Za-z ]+', v) and not v.isupper()),
                       key=len, default='')
        label = aliases[0] if aliases else ' '.join(filter(None, [category or description.split(';')[0] or st, row['capability']]))
        population = _population_key(row)
        groups.setdefault(population, []).append(row)
        if population in representatives:
            # Expose available semantic roles while retaining only one example
            # binding per role. Physical binding proofs are produced separately.
            for facet in ('bindings', 'outcomes'):
                for role, value in row[facet].items():
                    representatives[population][facet].setdefault(role, value)
            continue
        notes = sorted(row.get('field_notes', {}).items(), key=lambda item:
                       (-len(words & _words(json.dumps(item, ensure_ascii=False))), item[0]))
        # Retain exact identities and bindings. Free-form lineage hints are bounded.
        card = {'id': population, 'dataset': {'index': index, 'sourcetype': st},
                'index': index, 'sourcetype': st, 'label': label[:125], 'capability': row['capability'],
                'source_aliases': aliases[:4], 'description': description, 'observed_source_labels': labels,
                'bindings': dict(row['bindings']), 'outcomes': dict(row['outcomes']), 'context': row['context'],
                'field_notes': {field: {'description': note['description'][:96], 'aliases': note['aliases'][:3]}
                                for field, note in notes[:3]}}
        representatives[population] = card
    for key, card in representatives.items():
        card['member_count'] = len(groups[key])
    ranked = sorted(representatives.values(), key=lambda c: (-len(words & _words(json.dumps(c, ensure_ascii=False))), c['id']))
    return groups, ranked


def catalog(state):
    return _catalog_groups(state)[1][:PLANNER_CHOICE_LIMIT]


def _selection(state, decision):
    groups, ranked = _catalog_groups(state)
    offered = {c['id'] for c in ranked[:PLANNER_CHOICE_LIMIT]}
    selected = decision.get('source_ids')
    if (not isinstance(selected, list) or not selected or any(not isinstance(key, str) or key not in offered for key in selected)
            or len(set(selected)) != len(selected)):
        return {}, []
    rows = {(row['index'], row['sourcetype']): (key, row) for key in selected for row in groups[key]}
    limits = []
    receipt = state['source_environment']['inventory_receipt']
    if receipt.get('truncated') or receipt.get('interface') == 'bounded_authorized_event_inventory':
        limits.append('Source inventory was incomplete. Additional authorized mappings may remain unresolved.')
    if len(ranked) > PLANNER_CHOICE_LIMIT and not (decision.get('source_phrase') or
            (state.get('clarification_context') or {}).get('environment_choice_id')):
        if any(decision.get('group_role') in c['bindings'] and decision.get('outcome') in c['outcomes']
               for c in ranked[PLANNER_CHOICE_LIMIT:]):
            limits.append('Additional mapped populations were outside the displayed choices and remain unresolved.')
    return rows, limits


def measure(state):
    contract = state.get('analyst_requirement_contract') or {}
    thresholds = contract.get('thresholds') or []
    if len(thresholds) != 1 or thresholds[0].get('operator') != 'gte':
        return None
    minimum = thresholds[0].get('value')
    if type(minimum) is not int or not 1 <= minimum <= 1000000:
        return None
    if any(contract.get(k) for k in ('authentication_sequence', 'ratio_intents', 'multi_dataset_intents',
                                     'derivations', 'predicate_groups', 'output_projection', 'required_outputs')):
        return None
    if any(p.get('semantic_role') != 'authentication_outcome' or p.get('operator') != 'eq'
           for p in contract.get('predicates', [])):
        return None
    authority = contract.get('population_authority') or {}
    if authority.get('unresolved_population_terms') or any(
            p.get('field') not in {'index', 'sourcetype'} or p.get('operator') != '='
            for p in authority.get('predicates', [])):
        return None
    if any(m.get('function', m.get('name')) != 'count' for m in contract.get('measures', [])):
        return None
    text = state['question']
    # An inclusive comparison on a value or scored metric does not count events.
    # Additional exclusions, sequence constraints and field predicates need their own plan.
    if re.search(r'\b(?:except|excluding|exclude|without|before|after|preceding|followed|only when|'
                 r'average|sum|median|rate|percentage|distinct|stored|score of|score is|lowest|ascending|fewest|bottom|not|excepting|only|where|whose|starts? with|ends? with|matching|ordered by|sort by)\b|[|<>!`]', text, re.I):
        return None
    if len(re.findall(r'\bat least\b', text, re.I)) != 1 or re.search(r'\b(?:on|from|at|using|for|by)\s+(?:the\s+)?same\b', text, re.I):
        return None
    stripped = re.sub(r'\b(?:index|sourcetype|earliest|latest)\s*=\s*(?:"[^"]+"|[\w.:-]+)', '', text, flags=re.I)
    if '=' in stripped:
        return None
    # Only an event class following the cardinal can be counted; an unqualified
    # threshold on a stored risk score has no following event noun phrase.
    counted = re.search(r'\bat least\s+(?:\d+|[a-z]+(?:[- ](?:one|two|three|four|five|six|seven|eight|nine))?)\s+([\w-]+(?:\s+[\w-]+){0,3})', text, re.I)
    if not counted or counted[1].split()[0].casefold() in {'in', 'for', 'per', 'by', 'over', 'on', 'at', 'points', 'and', 'or'}:
        return None
    counted_tail = re.split(r'[.!?;\n]|\s+(?:in|from|by|for|over|during|per|using)\b', text[counted.start(1):], maxsplit=1, flags=re.I)[0]
    if re.search(r'\b(?:and|or|unless|with|but)\b', counted_tail, re.I):
        return None
    # Collection caps do not change the analytical top-N. Do not drop a limit
    # merely because the older shape parser only recognizes a few ranked nouns.
    ranking = contract.get('ranking') or {}
    if ranking.get('direction') not in {None, 'desc'}:
        return None
    limit = ranking.get('limit')
    if re.search(r'\btop\b', text, re.I):
        top = re.search(r'\btop\s+(\d+|[a-z-]+)\b', text, re.I)
        if not top:
            return None
        from question_intelligence import _parse_cardinal_words
        raw = top[1]
        number = int(raw) if raw.isdigit() else _parse_cardinal_words(raw)
        if not number or not 1 <= number <= 200 or limit not in {None, number}:
            return None
        limit = number
    result = {'minimum': minimum, 'counted_phrase': re.split(r'\s+(?:in|on|by|over|per|from|for|with|during)\b', counted[1], maxsplit=1, flags=re.I)[0]}
    if limit:
        result['limit'] = limit
    return result


def _population(source, group):
    # A host name and a domain name with the same spelling denote different
    # namespaces. A logical population can span multiple physical partitions.
    namespace = 'realm' if group == 'account' and source.get('realm_field') else 'host'
    return source.get('population_id', 'mapped') + '/' + namespace


def _uses_native_xml_identity(sources):
    return all(s.get('evidence', {}).get('basis') == 'Windows Security Auditing native XML and saved domain mapping'
               for s in sources)


def _overlap_note(sources):
    if len(sources) == 1:
        return ''
    if _uses_native_xml_identity(sources):
        return ('Byte-identical Windows XML records with an originating computer, channel, creation time and record number '
                'were counted once. Copies lacking these identifiers or serialized differently may increase counts.')
    return ('Counts include matching records across the searched sources. A common event identifier was unavailable; '
            'copies of one event may increase counts.')


def _identity_columns(sources, group):
    if len(sources) == 1:
        return ['index', 'sourcetype', 'realm', group]
    populations = {_population(source, group) for source in sources}
    return (['population'] if len(populations) > 1 else []) + ['realm', group]


def _compile(sources, group, outcome, minimum, limit=None):
    # Factor the selectors by binding program. Renaming a partition only
    # changes its selector. No ranking limit applies until all rows are pooled.
    programs = {}
    for source in sources:
        namespace = (source.get('realm_field') or source.get('destination_field')) if group == 'account' else ''
        terms = [(p['field'], p['value']) for p in source['context_predicates']]
        terms.append((source['outcome_field'], source[outcome + '_value']))
        key = (source[group + '_field'], namespace, tuple(sorted(terms)), _population(source, group))
        data = source['dataset']
        programs.setdefault(key, {}).setdefault(data['sourcetype'], []).append(data['index'])

    selections, entities, realms, populations = [], [], [], []
    columns = _identity_columns(sources, group)
    for (entity, namespace, predicates, population), pairs in programs.items():
        clauses, eval_clauses = [], []
        for st, indexes in sorted(pairs.items()):
            names = [_value(i) for i in sorted(indexes)]
            any_index = ' OR '.join('index=' + name for name in names)
            clauses.append(f'(({any_index}) AND sourcetype={_value(st)})')
            eval_clauses.append(f'(in(index,{",".join(names)}) AND sourcetype={_value(st)})')
        terms = [f'{_field(field)[1:-1]}={_value(value)}' for field, value in predicates]
        selections.append('((' + ' OR '.join(clauses) + ') AND ' + ' AND '.join(terms) + ')')
        # Preserve case-sensitive eval equality for event values even when
        # the leading search's indexed equality is case insensitive.
        exact = [f'{_field(field)}={_value(value)}' for field, value in predicates]
        exact.insert(0, '(' + ' OR '.join(eval_clauses) + ')')
        match = ' AND '.join(exact)
        entities.extend((match, _field(entity)))
        realms.extend((match, _field(namespace) if namespace else '"(source-local)"'))
        populations.extend((match, _value(population)))
    query = ('search ' + ' OR '.join(selections) + ' | eval lg_group=case(' + ', '.join(entities)
             + '), lg_realm=case(' + ', '.join(realms) + f') | eval {group}=lg_group, realm=lg_realm')
    if 'population' in columns:
        query += ', population=case(' + ', '.join(populations) + ')'
    query += f' | where len(trim({group}))>0 AND trim({group})!="-" AND len(trim(realm))>0 AND trim(realm)!="-"'
    keys = ' '.join(columns)
    if len(sources) > 1 and _uses_native_xml_identity(sources):
        # Fingerprint the full original native XML only when it contains the
        # record's producer identifiers. Missing keys retain their multiplicity.
        identifiers = [r'<EventRecordID>[0-9]+</EventRecordID>', r'<Computer>[^<]+</Computer>',
                       r'<Channel>[^<]+</Channel>', r'<TimeCreated\s+SystemTime=[^>]+>']
        known = ' AND '.join(f'match(_raw,{_value(pattern)})' for pattern in identifiers)
        query += (f' | eval lg_event=if({known},sha256(_raw),"unknown")'
                  f' | stats count AS lg_records BY {keys} lg_event'
                  ' | eval lg_count=if(lg_event="unknown",lg_records,1)'
                  f' | stats sum(lg_count) AS event_count BY {keys}')
    else:
        query += f' | stats count AS event_count BY {keys}'
    tie_breakers = ' '.join('+' + key for key in [group, *[k for k in columns if k != group]])
    query += f' | where event_count>={minimum} | sort 0 -event_count {tie_breakers}'
    return query + (f' | head {limit}' if limit else '')


def _receipt(query_args):
    from scripts.mcp_dispatch_ledger import dispatch_snapshot
    from scripts.investigation_checkpoint import current_run
    fingerprint = hashlib.sha256(query_args['query'].encode()).hexdigest()
    calls = (dispatch_snapshot() or {}).get('calls', [])
    run = current_run()
    if run:
        calls = [*run.receipts('mcp'), *calls]
    for call in reversed(calls):
        if (call.get('query_sha256') == fingerprint and call.get('purpose') == 'environment_grouped_event_count'
                and call.get('graph_node') == 'environment_grouped_count'
                and call.get('status') == 'completed' and call.get('response_received')
                and all(str(call.get(k)) == str(query_args[k]) for k in ('earliest_time', 'latest_time'))):
            return {k: call.get(k) for k in ('operation_id', 'query_sha256', 'earliest_time', 'latest_time', 'purpose', 'status')}
    return {}


def execute(state, decision, runner):
    from semantic_candidate_select import new_query_budget, reserve_query
    from result_collection_budget import build_result_collection_budget, trusted_collection_limit
    from scripts.investigation_checkpoint import pin_rolling_time
    from scripts.investigation_search_budget import InvestigationSearchBudgetExceeded, authorized_answer_dispatch
    from scripts.case_operation_budget import CaseOperationBudgetExceeded
    from scripts.investigation_context import InvestigationCancelled
    from scripts.runtime_config import InvestigationTimeout

    budget = state.get('query_budget_output') or new_query_budget()
    proof = {'verified_sources': [], 'unverified_sources': []}
    result = {'status': 'blocked', 'query_args': {}, 'rows': [], 'tool_result': {}, 'coverage': proof,
              'verified_sources': proof['verified_sources'], 'reason': '', 'answer_receipt': {}, 'source_proofs': [], 'query_budget_output': budget}

    def stop(reason, code='count_contract_unverified'):
        result.update(reason=reason, reason_code=code)
        return result

    expected = measure(state)
    if decision.get('action') != 'verify' or not expected or decision.get('measure') != expected:
        return stop('The event count criterion is unconfirmed.')
    group, outcome = decision.get('group_role'), decision.get('outcome')
    if group not in ('account', 'destination') or outcome not in ('failure', 'success'):
        return stop('The grouping or event class is unconfirmed.')
    contract = state['analyst_requirement_contract']
    if any(p['value'] != outcome for p in contract.get('predicates', [])):
        return stop('The proposed event class differs from the analyst’s condition.')
    time = contract.get('time') or {}
    original = {'earliest_time': time.get('earliest'), 'latest_time': time.get('latest')}
    bounds = pin_rolling_time(original)
    if bounds != decision.get('time_bounds'):
        return stop('The original investigation window changed during planning.')
    from investigation_clarification import _absolute_epoch
    from minimal_question_to_answer import normalize_splunk_execution_time_args
    epochs = {k: _absolute_epoch(v) for k, v in normalize_splunk_execution_time_args(original).items()}
    if (any(value is None or value != int(value) for value in epochs.values())
            or epochs['earliest_time'] >= epochs['latest_time']):
        return stop('The original investigation window could not be verified.', 'time_window_unverified')
    bounds = {k: str(int(v)) for k, v in epochs.items()}
    earliest, latest = bounds['earliest_time'], bounds['latest_time']
    members, limits = _selection(state, decision)
    if not members:
        return stop('The selected population is unavailable in the current search permissions or configuration.', 'population_unavailable')
    proof.update(selected_source_count=len(members), limitations=limits,
                 scope='Authorized, inventory-visible mappings for the selected populations.')
    items = []
    for pair, (_, setting) in sorted(members.items()):
        items.append({'dataset': {'index': pair[0], 'sourcetype': pair[1]},
                      'mapping': domains._binding_setting(setting), 'persisted': True})
    # Validate lexical group and event-class evidence from question and installed
    # field aliases. Model assignments cannot reverse an explicit binding.
    words = _words(state['question'])
    roles = {r for r in ('account', 'destination') if {r, r + 's'} & words}
    def mentions_entity(row):
        name = row['bindings'].get(group)
        terms = [group, *([name] if name else []), *(row.get('field_notes', {}).get(name, {}).get('aliases', []))]
        return any(re.search(r'(?<!\w)' + re.escape(term) + r'(?:s|es)?(?!\w)', state['question'], re.I)
                   for term in terms)
    if roles != {group} and (roles or not all(mentions_entity(row) for _, row in members.values())):
        return stop('The proposed grouping differs from the analyst’s objective.')
    # The contract already accounts for explicit time, source selectors and
    # the single event threshold. A free-text scope modifier needs its own
    # proof. Only a corroborated population reference can absorb one here.
    text = state['question']
    phrase = decision.get('source_phrase') or ''
    if phrase:
        text = re.sub(re.escape(phrase), '', text, flags=re.I)
    if re.search(r'(?<![\w-])(?:on|from|for|within|in)\s+(?!(?:(?:the|my|our)\s+)?(?:past|previous|last|index|sourcetype)\b)(?:the\s+)?[\w.-]+', text, re.I):
        return stop('The requested population includes another qualifier that this count could not verify.')
    for match in re.finditer(r'\b([\w-]+)\s+(?:accounts?|destinations?)\b', text, re.I):
        prefix = match[1].casefold()
        if prefix not in {'the','which','what','all','any','show','list','find','return','by','rank','count','of','risk','highest-risk','highest','these','those','per'} and not prefix.isdigit():
            from question_intelligence import _parse_cardinal_words
            if _parse_cardinal_words(prefix) is None:
                return stop('The requested entity has an additional restriction that the mapping does not verify.')
    # Outside a normalized analyst predicate, the planner interprets the exact
    # counted phrase. Only configured values and native witnesses can supply SPL.
    if budget.get('remaining', 0) < 2:
        return stop('The remaining search budget cannot verify the source and execute an answer.', 'search_budget_insufficient')
    transport_block = {}

    def dispatch(args, **kwargs):
        # Checkpoint ownership requires the original symbolic arguments and pins
        # them to this same epoch pair on every real dispatch, including retries.
        symbolic = any(_absolute_epoch(v) is None for v in original.values())
        try:
            reply = runner({**args, **(original if symbolic else bounds)}, **kwargs)
        except (CaseOperationBudgetExceeded, InvestigationSearchBudgetExceeded):
            transport_block.update(reason='The remaining search allowance could not complete the source check and answer.',
                                   code='search_budget_insufficient')
            raise
        except Exception as exc:
            failure = getattr(exc, 'terminal_metadata', {}) or {}
            if (isinstance(exc, PermissionError) or failure.get('status_code') in (401, 403)
                    or re.search(r'\bHTTP (401|403)\b', str(exc))):
                transport_block.update(reason='Splunk denied access to this population.',
                                       code='source_access_denied')
            raise
        failure = mcp_backend_failure(reply) or {}
        if failure.get('status_code') in (401, 403):
            transport_block.update(reason='Splunk denied access to this population.', code='source_access_denied')
        return reply

    confirmed = []
    pending = items
    while pending and budget.get('remaining', 0) >= 2 and not transport_block:
        _, budget = reserve_query(budget, purpose='domain_mapping_verification')
        result['query_budget_output'] = budget
        checked = domains.verify_sequence_sources(pending, earliest, latest, dispatch, group_role=group, outcome=outcome)
        confirmed.extend(checked['verified_sources'])
        deferred = set()
        for gap in checked['unverified_sources']:
            if gap.get('deferred'):
                deferred.add((gap['dataset']['index'], gap['dataset']['sourcetype']))
            else:
                proof['unverified_sources'].append(gap)
        pending = [item for item in pending if (item['dataset']['index'], item['dataset']['sourcetype']) in deferred]
    proof['unverified_sources'].extend({'dataset': item['dataset'], 'reason': 'Verification stopped before this mapping could be checked.'}
                                     for item in pending)
    sources = []
    for source in confirmed:
        if not domains.validate_sequence_source(source, earliest, latest, group_role=group):
            proof['unverified_sources'].append({'dataset': source['dataset'], 'reason': 'Mapping proof or dispatch changed.'})
            continue
        pair = source['dataset']['index'], source['dataset']['sourcetype']
        source = {**source, 'population_id': members[pair][0]}
        sources.append(source)
        proof['verified_sources'].append({'dataset': source['dataset'], 'group_field': source[group + '_field'],
            'realm_field': source.get('realm_field', ''), 'namespace_field': (source.get('realm_field') or source['destination_field']) if group == 'account' else '',
            'outcome_field': source['outcome_field'], 'outcome_value': source[outcome + '_value'],
            'context_predicates': source['context_predicates'], 'evidence': source['evidence']})
    if not sources:
        if transport_block:
            return stop(**transport_block)
        return stop('The native records did not verify the requested grouping and event class in this window.', 'source_binding_unverified')
    # The provider validates the full SPL length before searching. Keep the
    # executed population and each excluded mapping in the same coverage proof.
    query = _compile(sources, group, outcome, expected['minimum'], expected.get('limit'))
    while len(query) > domains.MCP_QUERY_CHARACTER_LIMIT:
        excluded = sources.pop()
        proof['verified_sources'].pop()
        proof['unverified_sources'].append({
            'dataset': excluded['dataset'],
            'reason': 'Binding verified; this source could not fit in the native answer search.',
        })
        if not sources:
            return stop('The verified mapping exceeds the native answer search length limit.', 'answer_query_too_long')
        query = _compile(sources, group, outcome, expected['minimum'], expected.get('limit'))
    proof['overlap_note'] = _overlap_note(sources)
    args = {**bounds, 'query': query,
            'row_limit': trusted_collection_limit(state.get('result_collection_budget')) or build_result_collection_budget(contract)['row_limit']}
    allowed, reason = validate_query_args(args, question=state['question'])
    if not allowed:
        return stop('The answer search failed policy validation (' + reason + ').', 'query_policy_denied')
    _, budget = reserve_query(budget, purpose='selected_candidate_execution')
    result['query_budget_output'] = budget
    try:
        with authorized_answer_dispatch():
            reply = dispatch(args, intent='environment_grouped_event_count', max_attempts=1)
    except (InvestigationCancelled, InvestigationTimeout):
        raise
    except Exception as exc:
        if transport_block:
            return stop(**transport_block)
        return stop('Native answer search failed (' + type(exc).__name__ + ').', 'answer_search_unavailable')
    structured = reply.get('structured') or {}
    if transport_block:
        return stop(**transport_block)
    if mcp_backend_failure(reply) or not isinstance(structured.get('results'), list):
        return stop('The answer search did not return a native result.', 'answer_result_unavailable')
    result.update(query_args=args, tool_result=reply, answer_receipt=_receipt(args))
    from scripts.mcp_dispatch_ledger import dispatch_snapshot
    if dispatch_snapshot() and not result['answer_receipt']:
        result['status'] = 'incomplete'
        return stop('The answer search has no matching completed native receipt.', 'answer_receipt_unavailable')
    rows = structured['results']
    pairs = {(source['dataset']['index'], source['dataset']['sourcetype']) for source in sources}
    try:
        counts = [int(str(row['event_count'])) for row in rows]
        columns = _identity_columns(sources, group)
        keys = [tuple(row[col] for col in columns) for row in rows]
        populations = {_population(source, group) for source in sources}
        complete = (all(all(isinstance(value, str) and value.strip() not in {'', '-'} for value in key) for key in keys)
                    and (len(sources) > 1 or all(key[:2] in pairs for key in keys))
                    and ('population' not in columns or all(row['population'] in populations for row in rows))
                    and len(set(keys)) == len(rows) and counts == sorted(counts, reverse=True)
                    and all(n >= expected['minimum'] for n in counts)
                    and int(structured.get('total_rows', len(rows))) == len(rows))
    except (KeyError, ValueError, TypeError):
        complete = False
    if not complete or structured.get('truncated') is not False:
        result['status'] = 'incomplete'
        return stop('The native result is incomplete or does not match the verified grouping and threshold.', 'answer_results_incomplete')
    result.update(status='verified', rows=structured['results'], source_proofs=sources, response_sha256=digest(structured))
    return result

def completion(state, query_args):
    """Certify only this controller-produced plan and its matching native result.

    Reuse the same verifier as execution. The private native witnesses never appear
    in either the planner packet or this public analytical completion report.
    """
    from result_collection_budget import build_result_collection_budget, trusted_collection_limit
    from minimal_question_to_answer import normalize_splunk_execution_time_args
    from investigation_clarification import _absolute_epoch

    def failed(code):
        return {'passed': False, 'failures': [code], 'hard_blocks': [code]}

    checked = state.get('environment_verification') or {}
    decision = state.get('environment_interpretation') or {}
    requested = measure(state)
    group, outcome = decision.get('group_role'), decision.get('outcome')
    if (not requested or requested != decision.get('measure') or checked.get('status') != 'verified'
            or decision.get('action') != 'verify' or group not in {'account', 'destination'}
            or outcome not in {'failure', 'success'} or query_args != checked.get('query_args')):
        return failed('GROUPED_EVENT_COUNT_CONTRACT_UNVERIFIED')
    raw = state['analyst_requirement_contract']
    time = raw['time']
    original = {'earliest_time': time.get('earliest'), 'latest_time': time.get('latest')}
    normalized = normalize_splunk_execution_time_args(original)
    epochs = [_absolute_epoch(normalized.get(key)) for key in original]
    if any(v is None or v != int(v) for v in epochs):
        return failed('GROUPED_EVENT_COUNT_WINDOW_UNVERIFIED')
    earliest, latest = (str(int(value)) for value in epochs)
    if (earliest, latest) != (query_args.get('earliest_time'), query_args.get('latest_time')):
        return failed('GROUPED_EVENT_COUNT_WINDOW_CHANGED')
    members, limits = _selection(state, decision)
    if not members:
        return failed('GROUPED_EVENT_COUNT_POPULATION_CHANGED')
    sources = state.get('environment_source_proofs') or []
    public_sources = checked.get('verified_sources') or []
    if len(sources) != len(public_sources) or not sources:
        return failed('GROUPED_EVENT_COUNT_SOURCE_UNVERIFIED')
    coverage = checked.get('coverage') or {}
    selected_pairs = set(members)
    reported_pairs = {(item.get('dataset', {}).get('index'), item.get('dataset', {}).get('sourcetype'))
                      for item in [*public_sources, *coverage.get('unverified_sources', [])]}
    if (coverage.get('verified_sources') != public_sources or selected_pairs != reported_pairs
            or coverage.get('selected_source_count') != len(members)
            or not all(limit in coverage.get('limitations', []) for limit in limits)):
        return failed('GROUPED_EVENT_COUNT_COVERAGE_CHANGED')
    for source, public in zip(sources, public_sources):
        pair = tuple((source.get('dataset') or {}).get(k) for k in ('index', 'sourcetype'))
        if (pair not in members or source.get('population_id') != members[pair][0]
                or source.get('dataset') != public.get('dataset') or source.get('evidence') != public.get('evidence')
                or source.get(group + '_field') != public.get('group_field')
                or source.get('outcome_field') != public.get('outcome_field')
                or source.get(outcome + '_value') != public.get('outcome_value')
                or source.get('context_predicates') != public.get('context_predicates')
                or not source.get('evidence', {}).get('operation_id')
                or not domains.validate_sequence_source({k: v for k, v in source.items() if k != 'population_id'},
                                                       earliest, latest, group_role=group)):
            return failed('GROUPED_EVENT_COUNT_SOURCE_UNVERIFIED')
    expected_query = _compile(sources, group, outcome, requested['minimum'], requested.get('limit'))
    limit = trusted_collection_limit(state.get('result_collection_budget')) or build_result_collection_budget(raw)['row_limit']
    if (query_args.get('query') != expected_query or query_args.get('row_limit') != limit
            or not validate_query_args(query_args, question=state['question'])[0]):
        return failed('GROUPED_EVENT_COUNT_SEARCH_CHANGED')
    native = _receipt(query_args)
    if not native.get('operation_id') or native != checked.get('answer_receipt'):
        return failed('GROUPED_EVENT_COUNT_ANSWER_RECEIPT_UNVERIFIED')
    reply = state.get('splunk_data') or {}
    structured = reply.get('structured') or {}
    if (mcp_backend_failure(reply) or structured.get('truncated') is not False
            or not isinstance(structured.get('results'), list) or digest(structured) != checked.get('response_sha256')):
        return failed('GROUPED_EVENT_COUNT_RESULT_CHANGED')
    return {'passed': True, 'failures': [], 'hard_blocks': [], 'source': 'verified_environment_grouped_count',
            'verified_scope': [s['dataset'] for s in sources], 'answer_operation_id': native['operation_id']}
