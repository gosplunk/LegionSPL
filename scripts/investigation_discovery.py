"""Request-local use of the existing field probes and shared query allowance.

Inventory is relevance evidence, not an authentication mapping or permission
grant. No model output is consumed as a semantic witness here.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import re
import time
from datetime import datetime, timezone

from semantic_candidate_select import (
    new_query_budget, reserve_query, TOTAL_PROBE_BUDGET_SECONDS,
    PROBE_TIMEOUT_SECONDS, _bounded_env_float,
)


def discovery_enabled(state):
    from mcp_deterministic_routing import classify_mcp_deterministic_eligibility
    metadata = classify_mcp_deterministic_eligibility(state.get('question', ''))
    if metadata.get('eligible') and metadata.get('selected_tool') in {'splunk_get_info', 'splunk_get_indexes', 'splunk_get_metadata'}:
        return False
    from analyst_requirements import authoritative_requirement_preflight
    if authoritative_requirement_preflight(state.get('analyst_requirement_contract')):
        return False
    proof = state.get('coverage_authority') or {}
    if proof.get('planning_allowed') and not proof.get('authorized'):
        return True
    contract = state.get('analyst_requirement_contract') or {}
    if not contract or contract.get('coverage_request') or proof.get('authorized'):
        return False
    # Precise field/aggregate requests already have a population and an
    # established evidence/validation pipeline. Source discovery must not
    # replace that pipeline with a requirement for an event-format binding.
    if established_analytical_request(contract):
        return False
    planner = state.get('planner_output') or {}
    tool = planner.get('selected_tool') or planner.get('tool')
    from evidence_source_plan import request_spec
    event_requested = request_spec(state.get('question', ''), contract) is not None or any(item.get('kind') in {'event_activity', 'result_shape', 'raw_search_term'}
        for item in contract.get('required_literals', []))
    if tool and tool != 'splunk_run_query' and not event_requested:
        return False
    from intent_scope import scalar_native_field_strategy
    return scalar_native_field_strategy(contract, state.get('field_bind_output') or {}) is None


def established_analytical_request(contract):
    # Routing supplies no intent or access authority. The existing exact
    # contract/environment validators retain unresolved clauses and denials.
    return bool((contract.get('dataset_locks') or {}).get('indexes')
        and not any(row.get('kind')=='event_activity' for row in contract.get('required_literals', []))
        and any(contract.get(key) for key in ('measures','dimensions','derivations','required_outputs','output_projection')))


def generic_discovery_candidates(state):
    """Metadata ranks hypotheses; all evidence actions use the normal cursor."""
    from environment_profile import load_environment_profile
    from sourcetype_cards import cards_for_question, _score_card
    profile = load_environment_profile()
    contract = state.get('analyst_requirement_contract') or {}
    question = state['question']
    intent = (state.get('planner_output') or {}).get('intent', '')
    cards = {r['sourcetype']: r for r in cards_for_question(question, intent=intent, max_cards=128)}
    candidates = []
    for index in profile.get('indexes', []):
        for source in index.get('sourcetypes', []):
            card = cards.get(source) or (profile.get('sourcetype_semantics') or {}).get(source) or {}
            words = ' '.join([str(card.get('description', '')), *card.get('use_cases', [])])
            rank = _score_card(question, intent, {**card, 'sourcetype': source,
                'card_text': card.get('card_text', words)})
            candidates.append({'dataset': {'index': index['index'], 'sourcetype': source},
                'relevance_score': rank, 'authority': False,
                'evidence': [{'kind': 'SOURCE_CARD' if card else 'INVENTORY', 'supports': 'RELEVANCE_ONLY'}]})
    return permitted_candidates(question, {'discovery': {'concept_id': 'GENERIC_EVENT_ACTIVITY',
        'earliest_time': contract.get('time', {}).get('earliest'),
        'latest_time': contract.get('time', {}).get('latest'), 'candidates': candidates,
        'total_candidates': len(candidates)}}, profile=profile)


def permitted_candidates(question, proof, *, profile=None, explicit=None, candidate_limit=64):
    """Apply normal query policy before considering an exact inventory pair."""
    from query_policy import validate_query_args
    from question_intelligence import extract_explicit_dataset_locks
    from spl_field_strategy import _safe_spl_literal
    from environment_profile import (KNOWN_SOURCETYPE_SEMANTICS, KNOWN_EVENT_FORMAT_SEMANTICS,
        load_environment_profile, load_dataset_provenance_registry, classify_dataset_provenance)
    explicit = explicit if explicit is not None else extract_explicit_dataset_locks(question)
    profile = profile if profile is not None else load_environment_profile()
    registry = load_dataset_provenance_registry(environment_id=proof.get('environment_id'))
    candidates, seen = [], set()
    discovery = deepcopy(proof.get('discovery') or {})
    from source_selection import evidence_requirements, order_candidates
    requirements = evidence_requirements(question) if question else discovery.get('evidence_requirements') or evidence_requirements(question)
    # Coverage callers can use an immutable concept projection when no raw
    # question is available; the original request is attached by field binding.
    if not requirements['phenomenon']['terms']:
        requirements['phenomenon']['terms'] = ('authentication' if discovery.get('concept_id') == 'AUTHENTICATION_ACTIVITY'
            else 'http' if discovery.get('concept_id') == 'HTTP_ACTIVITY' else '').split()
    discovery['evidence_requirements'] = requirements
    source_context = discovery.get('source_context', '')
    from semantic_coverage_concepts import clarification_source_descriptors, clarification_descriptor_terms
    source_descriptions = clarification_source_descriptors(source_context,
        earliest=discovery.get('earliest_time'), latest=discovery.get('latest_time'),
        qualifier=discovery.get('source_qualifier')) if source_context else ()
    # Prose must retain the original event concept as well as its source words.
    # A package-management card's "patching_audit" is not an authentication
    # source just because both cards mention Linux and audit. Exact analyst-
    # selected inventory identities remain a separate relevance-only path.
    from semantic_coverage_concepts import discover_concept_candidates
    concept_cards=discover_concept_candidates(profile,discovery.get('concept_id'),limit=None) if source_context else {}
    concept_card_pairs={(row['dataset']['index'],row['dataset']['sourcetype'])
        for row in concept_cards.get('candidates',[]) if any(
            evidence.get('kind')=='SOURCE_CARD' for evidence in row.get('evidence',[]))}
    inventory_pairs={(row['index'],st) for row in profile.get('indexes', [])
        if isinstance(row,dict) and isinstance(row.get('index'),str) and row['index']
        for st in (row.get('sourcetypes') if isinstance(row.get('sourcetypes'),list) else []) if isinstance(st,str)}
    identity_matches={}
    for selected in source_descriptions or ():
        source_pairs={pair for pair in inventory_pairs if selected==pair[1]}
        qualified_pairs={pair for pair in inventory_pairs if selected==pair[0]+'/'+pair[1]}
        identity_matches[selected]=(set() if qualified_pairs and
            (len(qualified_pairs)!=1 or source_pairs and source_pairs!=qualified_pairs)
            else source_pairs or qualified_pairs)
    raw_candidates=deepcopy(discovery.get('candidates', []))
    # A source-selection clarification can inspect inventory labels even when
    # no concept/card hint exists, so the analyst can choose an exact source.
    # Only a whole-identity/descriptor match below admits an event probe.
    for pair in sorted(inventory_pairs if source_context else set()):
        raw_candidates.append({'dataset':{'index':pair[0],'sourcetype':pair[1]},
            'evidence':[{'kind':'INVENTORY_SOURCE_SELECTION','supports':'RELEVANCE_ONLY'}],
            'authority':False})
    source_choices=[]
    excluded = deepcopy(discovery.get('excluded_candidates') or [])
    scope_error = registry.get('reason', 'dataset_provenance_invalid') if registry.get('status') in {'invalid', 'environment_mismatch'} else ''
    for row in raw_candidates:
        dataset = row.get('dataset') or {}
        index, st = dataset.get('index'), dataset.get('sourcetype')
        if not isinstance(index, str) or not isinstance(st, str) or not index or not st or any(c in index + st for c in '*?'):
            continue
        pair = (index, st)
        if pair in seen:
            continue
        seen.add(pair)
        # This existing historical lab dataset is never an implicit substitute
        # for the connected environment's records. Explicit demo requests keep it.
        provenance = classify_dataset_provenance(dataset, registry)
        row = {**row, 'dataset_provenance': provenance}
        selected_explicitly = index in explicit['indexes'] or (st in explicit['sourcetypes']
            and {r.get('index') for r in profile.get('indexes', []) if st in r.get('sourcetypes', [])} == {index})
        reason = scope_error
        if not reason and source_context and pair not in inventory_pairs:
            reason = 'outside_current_inventory'
        if not reason and provenance.get('reason') == 'dataset_provenance_conflict':
            reason = 'dataset_provenance_conflict'
        if not reason and provenance.get('kind') == 'synthetic' and not selected_explicitly:
            reason = 'synthetic_dataset_not_explicitly_selected'
        if not reason and explicit['indexes'] and index not in explicit['indexes']:
            reason = 'outside_explicit_index_scope'
        if not reason and explicit['sourcetypes'] and st not in explicit['sourcetypes']:
            reason = 'outside_explicit_sourcetype_scope'
        args = {'query': f'search index="{_safe_spl_literal(index)}" sourcetype="{_safe_spl_literal(st)}" | head 1',
                'earliest_time': '-1s', 'latest_time': 'now', 'row_limit': 1}
        # Time here is a policy-only placeholder; no search is performed.
        ok, policy_reason = validate_query_args(args, question=question)
        if not reason and not ok:
            reason = policy_reason
        if not reason and source_context:
            # Source cards constrain relevance only. Dataset names never prove
            # this description, and the native semantic verifier still runs.
            card=(profile.get('sourcetype_semantics') or {}).get(st, {})
            sources=card.get('sources') if isinstance(card, dict) else None
            description=' '.join([str(card.get('description', '')), *[str(value) for value in card.get('use_cases', [])]]) if isinstance(card,dict) and isinstance(card.get('use_cases', []),list) else ''
            cited=isinstance(sources,list) and bool(sources) and all(isinstance(source,str) and source.strip() for source in sources)
            label=card['description'][:200] if cited and isinstance(card.get('description'),str) and card['description'].strip() else st+' (inventory source; meaning unverified)'
            source_choices.append({'dataset':dataset,'description':label,'semantic_authority':False})
            words=set(re.findall(r'[a-z][a-z0-9]*', description.casefold()))
            bases=[]
            for selected in source_descriptions or ():
                if pair in identity_matches.get(selected,set()):
                    bases.append('explicit_inventory_identity')
                else:
                    terms=clarification_descriptor_terms(selected,concept_id=discovery.get('concept_id'),
                        qualifier=discovery.get('source_qualifier'))
                    if cited and pair in concept_card_pairs and terms and set(terms)<=words:
                        bases.append('cited_source_description')
            if str(source_context).casefold() in {'linux', 'windows', 'macos'}:
                # Platform prose constrains event meaning. An absent or false
                # description cannot settle it; native semantics below must.
                row['source_context_match'] = {'bases': bases or ['platform_requires_native_verification'],
                    'semantic_authority': False}
            elif not source_descriptions or len(bases)!=len(source_descriptions):
                reason = 'outside_clarified_source_context'
            else:
                row['source_context_match']={'bases':list(dict.fromkeys(bases)), 'semantic_authority':False}
        if reason:
            excluded.append({'dataset': dataset, 'reason': reason, 'dataset_provenance': provenance})
        else:
            candidates.append(row)
    # Prefer independently documented source semantics as an informative probe;
    # this ordering still grants no execution authority.
    inventory = profile.get('sourcetype_field_inventory', {})
    scoped_inventory = profile.get('index_sourcetype_field_inventory', {})
    activity = profile.get('index_activity') or {}
    try:
        activity_age = (datetime.now(timezone.utc) - datetime.fromisoformat(activity.get('timestamp_utc', '').replace('Z', '+00:00'))).total_seconds()
    except (ValueError, TypeError):
        activity_age = None
    # Snapshot counts are ranking evidence only. Absence in a top-N list is
    # unknown, never zero. Stale snapshots cannot imply current activity.
    activity_window = discovery.get('earliest_time', '')
    activity_rows = (activity.get('windows') or {}).get(activity_window, [])
    for row in candidates:
        index, st = row['dataset']['index'], row['dataset']['sourcetype']
        scoped = (scoped_inventory.get(index) or {}).get(st)
        block = scoped if isinstance(scoped, dict) else inventory.get(st, {})
        if not isinstance(scoped, dict) and isinstance(block, dict) and block.get('indexes') not in (None, [], [index]):
            block = {}  # A merged cross-index schema is not this dataset's schema.
        fields = block.get('fields', []) if isinstance(block, dict) else block if isinstance(block, list) else []
        names = {str(r.get('field', '')).casefold() for r in fields if isinstance(r, dict)}
        mapped = bool((KNOWN_SOURCETYPE_SEMANTICS.get(st, {}) or {}).get('semantic_mappings', {}).get('authentication_outcome'))
        format_hints = [key for key, spec in KNOWN_EVENT_FORMAT_SEMANTICS.items()
            if {spec['context']['field'], spec['outcome']['field'],
                *spec.get('required_outer_fields', []), *spec.get('required_message_fields', [])} <= names]
        # Field names rank an informative probe; they never authorize a query
        # predicate. Prefer paired event/outcome structure over inventory order.
        outcome_hint = bool(names & {'outcome', 'result', 'res', 'decision', 'action', 'status', 'authentication_outcome'})
        context_hint = bool(names & {'type', 'event_type', 'eventtype', 'event_kind', 'category', 'event_category', 'activity', 'operation', 'event_name'})
        http = discovery.get('concept_id') == 'HTTP_ACTIVITY'
        if http:
            aliases = (KNOWN_SOURCETYPE_SEMANTICS.get(st) or {}).get('field_aliases') or {}
            mapped = any(aliases.get(key) for key in ('http_status', 'status_code', 'status'))
            format_hints = []
            outcome_hint = bool(names & {'http_status', 'status_code', 'status', 'sc_status', 'response_code'})
            context_hint = bool(names & {'http_method', 'method', 'uri', 'url', 'request', 'request_path'})
        card = any(e.get('kind') == 'SOURCE_CARD' for e in row.get('evidence', []))
        observed_activity = next((r.get('count') for r in activity_rows if isinstance(r, dict)
            and r.get('index') == index and type(r.get('count')) is int and r['count'] > 0), None)
        recent_activity = bool(observed_activity is not None and activity_age is not None and 0 <= activity_age <= 3600
            and not (activity.get('errors') or {}).get(activity_window) and activity.get('latest_time') == 'now')
        row['probe_rank'] = 100 * mapped + 40 * bool(format_hints) + 20 * (outcome_hint and context_hint) + 5 * card + outcome_hint + context_hint
        row['probe_reason'] = ('documented_http_status_mapping' if mapped and http else 'documented_outcome_mapping' if mapped else
                               'documented_format_fields_require_native_confirmation' if format_hints else
                               'paired_event_and_outcome_field_hints' if outcome_hint and context_hint else
                               'source_relevance_requires_live_semantics')
        row['probe_evidence'] = {'field_inventory_scope': 'exact_dataset' if isinstance(scoped, dict) else 'single_source_or_unscoped_hint',
            'format_candidates': format_hints, 'positive_activity_snapshot': recent_activity,
            'activity_snapshot_at': activity.get('timestamp_utc'), 'activity_window': activity_window,
            'activity_count': observed_activity, 'activity_absence_means': 'unknown',
            'semantic_authority': False}
        if discovery.get('concept_id') == 'GENERIC_EVENT_ACTIVITY':
            row['probe_rank'] = row.get('relevance_score', 0)
            row['probe_reason'] = 'request_and_source_card_relevance_only'
    candidates = order_candidates(candidates, profile, requirements)
    # A rotated family cannot occupy every discovery slot merely by sorting
    # first. This is probe diversity only, never a claim of equivalent schemas.
    families, representatives, siblings = set(), [], []
    for row in candidates:
        family = (row['dataset']['index'], re.sub(r'(?:[._-]\d+)+(?:\.gz)?$', '', row['dataset']['sourcetype']))
        (siblings if family in families else representatives).append(row)
        families.add(family)
    candidates = representatives + siblings
    deferred = deepcopy(discovery.get('ranked_deferred_candidates') or [])
    retained = candidates if candidate_limit is None else candidates[:candidate_limit]
    deferred += [{'dataset': row['dataset'], 'reason': 'ranked_inventory_limit',
                 'dataset_provenance': row['dataset_provenance']} for row in candidates[len(retained):]]
    discovery['ranked_deferred_candidates'] = deferred
    discovery.update(candidates=retained, excluded_candidates=excluded,
                     permitted_candidate_count=len(retained)+len(deferred), retained_candidate_count=len(retained),
                     candidates_truncated=bool(deferred), truncated_candidate_count=len(deferred),
                     permission_basis='connection_enforced_and_query_policy',
                     provenance_registry_status=registry.get('status'), scope_error=scope_error,
                     completeness_inferred=False)
    if scope_error:
        discovery['stop_reason'] = 'dataset_scope_configuration_invalid'
    elif source_context and not candidates:
        discovery['stop_reason'] = 'clarification_source_context_unresolved'
    if source_context:
        prior_choices=discovery.get('source_context_choices', [])
        discovery['source_context_choices']=source_choices[:8] or (prior_choices[:8] if isinstance(prior_choices,list) else [])
    return discovery


class DiscoveryAllowance:
    """Charge existing probes to the same budget later used for final search."""
    def __init__(self, state, discovery):
        self.state, self.discovery = state, deepcopy(discovery)
        self.budget = deepcopy(state.get('query_budget_output') or new_query_budget())
        self.events = []
        self.started = time.monotonic()
        self.stop_reason = ''
        self.total_seconds = _bounded_env_float('AGTSMITH_TOTAL_PROBE_BUDGET_SEC', TOTAL_PROBE_BUDGET_SECONDS, TOTAL_PROBE_BUDGET_SECONDS)
        self.per_call_seconds = _bounded_env_float('AGTSMITH_SEMANTIC_PROBE_TIMEOUT_SEC', PROBE_TIMEOUT_SECONDS, PROBE_TIMEOUT_SECONDS)
        contract = state.get('analyst_requirement_contract') or {}
        self.bounds = contract.get('time') or {}
        self.domains = {(r['dataset']['index'], r['dataset']['sourcetype']) for r in discovery.get('candidates', [])}

    def run(self, args, *, intent='', summary_hint='', **_kwargs):
        from minimal_question_to_answer import run_splunk_query_args
        from query_policy import validate_query_args
        from intent_scope import selection_atoms
        from question_intelligence import spl_time_values_equivalent
        from runtime_config import bound_investigation_timeout
        from result_collection_budget import trusted_metadata_collection_limit
        if self.stop_reason:
            raise PermissionError('discovery_stopped:' + self.stop_reason)
        remaining = self.total_seconds - float(self.budget.get('evidence_probe_seconds', 0)) - (time.monotonic() - self.started)
        if remaining <= 0 or self.per_call_seconds <= 0 or self.budget.get('remaining', 0) <= 1:
            self.stop_reason = 'discovery_budget_exhausted'
            raise PermissionError(self.stop_reason)
        for arg, bound in [('earliest_time', 'earliest'), ('latest_time', 'latest')]:
            if not spl_time_values_equivalent(str(args.get(arg, '')), str(self.bounds.get(bound, ''))):
                self.stop_reason = 'discovery_time_scope_mismatch'
                raise PermissionError(self.stop_reason)
        ok, reason = validate_query_args(args, question=self.state['question'],
            max_row_limit=trusted_metadata_collection_limit(self.state.get('result_collection_budget')))
        if not ok:
            self.stop_reason = 'discovery_policy_denied:' + reason
            raise PermissionError(self.stop_reason)
        query = str(args.get('query', ''))
        head = re.search(r'\|\s*head\s+(\d+)\b', query, re.I)
        if not head or not 1 <= int(head[1]) <= 200:
            self.stop_reason = 'discovery_sample_bound_required'
            raise PermissionError(self.stop_reason)
        # Only a narrowing predicate may precede the sampling bound. A late
        # head after aggregation/subsearch would not bound inspected events.
        from native_event_discovery import native_context_query
        documented_native_context = (intent == 'native_documented_context_sample' and any(
            query == native_context_query({'index': index, 'sourcetype': source}) + f' | head {int(head[1])} | table *'
            for index, source in self.domains))
        if (not documented_native_context and
                any(not stage.strip().casefold().startswith('where ') for stage in query[:head.start()].split('|')[1:])):
            self.stop_reason = 'discovery_sample_bound_required'
            raise PermissionError(self.stop_reason)
        branches = selection_atoms(query.split('|', 1)[0].removeprefix('search').strip(), branches=True)
        for branch in branches:
            fields = {f: v for f, op, v in branch if op == '=' and f in {'index', 'sourcetype'}}
            if (fields.get('index'), fields.get('sourcetype')) not in self.domains:
                self.stop_reason = 'discovery_dataset_scope_mismatch'
                raise PermissionError(self.stop_reason)
        timeout = bound_investigation_timeout(min(self.per_call_seconds, remaining))
        reserved, self.budget = reserve_query(self.budget, purpose=intent or 'field_discovery')
        if not reserved:
            self.stop_reason = 'discovery_budget_exhausted'
            raise PermissionError(self.stop_reason)
        event = {'purpose': intent, 'query_args': deepcopy(args), 'timeout_seconds': timeout,
                 'max_attempts': 1, 'status': 'started',
                 'time_bounds': {key: args[key] for key in ('earliest_time', 'latest_time')}}
        if len(branches) == 1:
            selection = {field: value for field, op, value in branches[0]
                if op == '=' and field in {'index', 'sourcetype'}}
            if set(selection) == {'index', 'sourcetype'}:
                event['dataset'] = selection
        self.events.append(event)
        started = time.monotonic()
        try:
            result = run_splunk_query_args(args, intent=intent, summary_hint=summary_hint,
                                         timeout_seconds=timeout, max_attempts=1)
            event['status'] = 'completed'
            structured = result.get('structured') if isinstance(result, dict) else None
            if isinstance(structured, dict):
                rows = structured.get('results')
                received = len(rows) if isinstance(rows, list) else None
                total = structured.get('total_rows')
                event.update(rows_returned=received,
                    total_rows=total if type(total) is int else None,
                    truncated=structured.get('truncated'),
                    results_complete=(received is not None and type(total) is int
                        and total == received and structured.get('truncated') is False))
            # A plausible aggregate row is not usable evidence when the
            # response was truncated or malformed. Enforce this once before
            # either field or semantic verifiers consume current observations.
            from spl_field_discovery import field_inventory_completeness_error
            error = field_inventory_completeness_error(result)
            if error:
                self.stop_reason = error
                raise ValueError(error)
            if any(not isinstance(row, dict) for row in structured['results']):
                self.stop_reason = 'discovery_response_malformed'
                raise ValueError(self.stop_reason)
            return result
        except Exception as exc:
            message = str(exc).casefold()
            self.stop_reason = self.stop_reason or ('discovery_access_denied' if isinstance(exc, PermissionError) or
                any(s in message for s in ['access denied', 'forbidden', 'unauthorized', 'http 403', 'http 401']) else
                'discovery_timeout' if isinstance(exc, TimeoutError) or 'timeout' in message else 'discovery_probe_unavailable')
            event.update(status='failed', reason=self.stop_reason)
            raise
        finally:
            event['duration_ms'] = int((time.monotonic() - started) * 1000)


def _resolve_one_discovery_source(state, bound, discovery, allowance, observation_tokens):
    """Resolve one source using a supplied evidence transport.

    The graph supplies an evidence replay transport here. Missing evidence
    becomes the next explicit graph action; this function never dispatches an
    additional hidden search.
    """
    if (state.get('analyst_requirement_contract') or {}).get('coverage_request', {}).get('concept_id') == 'HTTP_ACTIVITY':
        return _resolve_one_http_source(state, bound, discovery, allowance)
    if not (state.get('analyst_requirement_contract') or {}).get('coverage_request'):
        return _resolve_one_generic_source(state, bound, discovery, allowance)
    from spl_field_strategy import resolve_field_strategy, _default_live_verifier, _default_semantic_value_verifier, _safe_spl_literal, _registered_authentication_candidates, _registered_authentication_mapping
    from spl_field_discovery import field_inventory_completeness_error
    from authentication_sample_evidence import (interpret_authentication_sample,
        authentication_context_probe, documented_authentication_context_probe,
        authentication_binding_matches_selection, OUTCOME_LABELS, AUTHENTICATION_DEFINITION_FINGERPRINT)
    from semantic_coverage_concepts import clarified_authentication_outcome_selection
    from spl_field_strategy import remember_verified_authentication_source, reuse_verified_authentication_source, evaluate_authentication_outcome_evidence, capture_authentication_observation_token
    from environment_profile import load_environment_profile
    from result_collection_budget import trusted_metadata_collection_limit
    profile = load_environment_profile()
    field_results = {}
    field_errors = {}
    samples = {}
    def fields(index, st, earliest, latest, **kwargs):
        kwargs.setdefault('max_row_limit', row_limit)
        sample = allowance.run({
            'query': f'search index="{_safe_spl_literal(index)}" sourcetype="{_safe_spl_literal(st)}" | head {min(50, row_limit)} | table *',
            'earliest_time': earliest, 'latest_time': latest, 'row_limit': min(50, row_limit)},
            intent='authentication_semantic_sample', summary_hint='bounded native fields and co-occurring event labels')
        error = field_inventory_completeness_error(sample)
        if error:
            field_errors[(index, st)] = error
            raise ValueError(error)
        if any(not isinstance(row, dict) for row in sample['structured']['results']):
            field_errors[(index, st)] = 'authentication_sample_malformed'
            raise ValueError('authentication_sample_malformed')
        samples[(index, st)] = sample
        # Derive field existence from this same bounded live response. This
        # saves a redundant schema query, without claiming field absence.
        observed = sorted({key for row in sample['structured']['results'] for key in row})
        data = {'structured': {'results': [{'field': key} for key in observed],
                               'total_rows': len(observed), 'truncated': False}}
        error = field_inventory_completeness_error(data)
        if error:
            field_errors[(index, st)] = error
            raise ValueError(error)
        field_results[(index, st)] = data
        return data
    def values(request):
        # Registered sourcetype mappings are discovery hints. The same bounded
        # native sample must establish this deployment's event and value meaning;
        # matching the historical value domain alone is not semantic proof.
        return {'structured': {'results': []}}
    resolved, attempted = [], []
    strategy = {'roles': {}}
    contract = state.get('analyst_requirement_contract') or {}
    outcome = 'failure' if (contract.get('coverage_request') or {}).get('qualifier') == 'failed' else 'success'
    row_limit = min(200, trusted_metadata_collection_limit(state.get('result_collection_budget')))
    domains = bound.get('candidate_domains', [])
    for domain in domains:
        outcome_selection=clarified_authentication_outcome_selection(
            state['question'], state.get('clarification_context'), domain)
        if (domain['index'], domain['sourcetype']) not in observation_tokens:
            observation_tokens[(domain['index'], domain['sourcetype'])] = capture_authentication_observation_token(
                domain, profile=profile, definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT)
        local = {**bound, 'candidate_domains': [domain], 'indexes': [domain['index']],
                 'sourcetype': domain['sourcetype']}
        # Model-suggested datasets cannot expand a selected exact-domain probe.
        planner = deepcopy(state.get('planner_output') or {})
        planner.pop('analytical_plan', None)
        strategy = resolve_field_strategy(state['question'], planner,
            field_bind_output=local, field_discovery_output={},
            analyst_requirement_contract=contract, max_row_limit=row_limit,
            verifier=fields, semantic_value_verifier=values, cache_ttl_seconds=0)
        binding = strategy.get('roles', {}).get('authentication_outcome') or {}
        source = {'dataset': deepcopy(domain), 'binding': binding, 'context_predicates': []}
        definition_fingerprints = list(dict.fromkeys([
            AUTHENTICATION_DEFINITION_FINGERPRINT,
            *[mapping['mapping_fingerprint'] for candidate in _registered_authentication_candidates([domain])
              if (mapping := _registered_authentication_mapping(candidate, [domain])).get('mapping_fingerprint')]]))
        reason = ''
        if binding.get('binding_status') != 'verified':
            if (domain['index'], domain['sourcetype']) in field_results and not allowance.stop_reason:
                try:
                    data = samples.get((domain['index'], domain['sourcetype'])) or {}
                    if not data and field_results[(domain['index'], domain['sourcetype'])]['structured']['results'] == []:
                        # Empty fieldsummary does not establish an empty event
                        # window. Confirm with a bounded native-record sample.
                        data = allowance.run({
                            'query': f'search index="{_safe_spl_literal(domain["index"])}" sourcetype="{_safe_spl_literal(domain["sourcetype"])}" | head {min(50, row_limit)} | table *',
                            'earliest_time': allowance.bounds['earliest'], 'latest_time': allowance.bounds['latest'],
                            'row_limit': min(50, row_limit)}, intent='authentication_semantic_sample',
                            summary_hint='confirm whether the current event window is empty before reusing prior semantics')
                    source, reason = interpret_authentication_sample(data, dataset=domain,
                        earliest=allowance.bounds['earliest'], latest=allowance.bounds['latest'], required_outcome=outcome,
                        outcome_selection=outcome_selection,
                        revocation_token=observation_tokens.get((domain['index'], domain['sourcetype'])))
                    if not source and reason == 'authentication_sample_empty':
                        for definition_fingerprint in definition_fingerprints:
                            source = reuse_verified_authentication_source(domain,
                                earliest=allowance.bounds['earliest'], latest=allowance.bounds['latest'], profile=profile,
                                definition_fingerprint=definition_fingerprint, current_window_empty=True) or {}
                            if source:break
                        if source:
                            reason = ''
                            for verification in strategy.get('domain_verifications', []):
                                verification.update(source='live_index_sourcetype_probe', probe_error='',
                                    live_field_count=0, transport_complete=True, current_window_empty=True)
                            strategy['source_field_inventory']['transport_complete'] = True
                    documented_context = documented_authentication_context_probe(data)
                    if not source and reason == 'authentication_sample_required_outcome_unobserved' and documented_context:
                        # The native event family supplies a useful context
                        # question independently of outcome occurrence. A
                        # success-only target sample can verify both documented
                        # outcome predicates; this is never a failure hunt.
                        applicability_sample = data
                        data = allowance.run({
                            'query': f'search index="{_safe_spl_literal(domain["index"])}" sourcetype="{_safe_spl_literal(domain["sourcetype"])}" {documented_context["field"]}="{_safe_spl_literal(documented_context["value"])}" | head {min(50, row_limit)} | table *',
                            'earliest_time': allowance.bounds['earliest'], 'latest_time': allowance.bounds['latest'],
                            'row_limit': min(50, row_limit)}, intent='authentication_documented_context_sample',
                            summary_hint='verify the documented authentication record context and its extractions; no positive failure example is required')
                        source, reason = interpret_authentication_sample(data, dataset=domain,
                            earliest=allowance.bounds['earliest'], latest=allowance.bounds['latest'], required_outcome=outcome,
                            outcome_selection=outcome_selection, applicability_sample=applicability_sample,
                            revocation_token=observation_tokens.get((domain['index'], domain['sourcetype'])))
                    context = authentication_context_probe(data, outcome_selection=outcome_selection)
                    if not source and reason == 'authentication_sample_required_outcome_unobserved' and context:
                        hypotheses = ', '.join('"' + _safe_spl_literal(value) + '"' for value, meaning in OUTCOME_LABELS.items() if meaning == outcome)
                        data = allowance.run({
                            'query': f'search index="{_safe_spl_literal(domain["index"])}" sourcetype="{_safe_spl_literal(domain["sourcetype"])}" {context["field"]}="{_safe_spl_literal(context["value"])}" {context["outcome_field"]} IN ({hypotheses}) | head {min(50, row_limit)} | table *',
                            'earliest_time': allowance.bounds['earliest'], 'latest_time': allowance.bounds['latest'],
                            'row_limit': min(50, row_limit)}, intent='authentication_outcome_discovery_sample',
                            summary_hint='test explicit outcome-label hypotheses in the observed context; only returned witnesses may authorize final predicates')
                        source, reason = interpret_authentication_sample(data, dataset=domain,
                            earliest=allowance.bounds['earliest'], latest=allowance.bounds['latest'], required_outcome=outcome,
                            outcome_selection=outcome_selection,
                            revocation_token=observation_tokens.get((domain['index'], domain['sourcetype'])))
                    if reason == 'authentication_format_contradictory_extraction':
                        for definition_fingerprint in definition_fingerprints:
                            reuse_verified_authentication_source(domain,
                                earliest=allowance.bounds['earliest'], latest=allowance.bounds['latest'], profile=profile,
                                definition_fingerprint=definition_fingerprint, current_window_empty=False, contradiction=True,
                                revocation_token=observation_tokens.get((domain['index'], domain['sourcetype'])))
                except Exception:
                    source, reason = {}, allowance.stop_reason or 'authentication_sample_unavailable'
            else:
                source, reason = {}, allowance.stop_reason or field_errors.get((domain['index'], domain['sourcetype'])) or 'source_fields_unavailable'
        if source and not authentication_binding_matches_selection(source, outcome_selection, outcome):
            source, reason = {}, 'authentication_selected_outcome_mapping_mismatch'
        platform = str(discovery.get('source_context') or '').casefold()
        if source and platform in {'linux', 'windows', 'macos'}:
            from source_selection import verified_platform
            if verified_platform(source) != platform:
                source, reason = {}, 'explicit_platform_semantics_unverified'
        if source and source['binding'].get('predicate_projection', {}).get(outcome):
            if (source['binding'].get('evidence_level') == 'live_verified' and not outcome_selection
                    and source['binding'].get('semantic_support', {}).get('applicability_basis') != 'shared_native_schema'):
                remember_verified_authentication_source(source, profile=profile,
                    definition_fingerprint=(source['binding'].get('semantic_support', {}).get('definition_fingerprint')
                        or (source['binding'].get('mapping_fingerprint')
                            if source['binding'].get('binding_kind') in {'value_map','event_predicate'}
                            else AUTHENTICATION_DEFINITION_FINGERPRINT)))
            strategy['roles']['authentication_outcome'] = source['binding']
            strategy['trusted_fields'] = list(dict.fromkeys([
                *strategy.get('trusted_fields', []), *source['binding'].get('trusted_fields', []),
                *(p['field'] for p in source['context_predicates'])]))
            resolved.append((strategy, source))
        attempted.append({'dataset': deepcopy(domain), 'reason': reason or 'live_semantics_verified',
            'limitations': list((source.get('binding') or {}).get('semantic_support', {}).get('limitations', [])) if source else []})
        if allowance.stop_reason:
            break
    strategy = deepcopy(resolved[0][0]) if resolved else strategy
    if resolved:
        strategy['source_bindings'] = [source for _, source in resolved]
        inventories = [item['source_field_inventory'] for item, _ in resolved]
        strategy['source_field_inventory'] = {**inventories[0],
            'domains': [source['dataset'] for _, source in resolved],
            'observed_fields': sorted(set.intersection(*(set(i['observed_fields']) for i in inventories))),
            'transport_complete': all(i['transport_complete'] for i in inventories)}
        strategy['domain_verifications'] = [r for item, _ in resolved for r in item['domain_verifications']]
        strategy['indexes'] = list(dict.fromkeys(source['dataset']['index'] for _, source in resolved))
        if len(resolved) > 1:
            # There is no global alias for heterogeneous source meanings.
            strategy['roles']['authentication_outcome'] = {
                'semantic_role': 'authentication_outcome', 'binding_status': 'source_specific',
                'classification': 'source_specific', 'trusted_fields': [],
                'predicate_projection': {}, 'reason_codes': ['USE_EXACT_SOURCE_BINDINGS']}
    selected = {(source['dataset']['index'], source['dataset']['sourcetype']) for _, source in resolved}
    reasons = {(row['dataset']['index'], row['dataset']['sourcetype']): row['reason'] for row in attempted}
    discovery = deepcopy(discovery)
    discovery['unprobed_datasets'] = [*discovery.get('unprobed_datasets', []), *[
        {'dataset': row['dataset'], 'reason': reasons.get((row['dataset']['index'], row['dataset']['sourcetype']),
            'not_inspected_' + (allowance.stop_reason or 'pending_discovery_action'))}
        for row in discovery.get('candidates', []) if (row['dataset']['index'], row['dataset']['sourcetype']) not in selected]]
    strategy['semantic_discovery_decisions'] = attempted
    strategy['coverage_discovery'] = deepcopy(discovery)
    strategy['coverage_discovery'].update(probes=allowance.events, stop_reason=allowance.stop_reason or discovery.get('stop_reason', ''),
        duration_ms=int((time.monotonic()-allowance.started)*1000),
        limits={'shared_query_limit': allowance.budget.get('limit'), 'reserved_final_queries': 1,
                'runtime_seconds': allowance.total_seconds, 'per_call_seconds': allowance.per_call_seconds,
                'sample_events': 200, 'max_attempts': 1})
    allowance.budget['reserved_final_queries'] = 1
    allowance.budget['evidence_probe_seconds'] = float(allowance.budget.get('evidence_probe_seconds', 0)) + time.monotonic()-allowance.started
    return strategy, allowance.budget


def _resolve_one_generic_source(state, bound, discovery, allowance):
    from native_event_discovery import resolve_native_source
    from spl_field_discovery import field_inventory_completeness_error
    from spl_field_strategy import resolve_field_strategy, _default_semantic_value_verifier, _safe_spl_literal
    domain = bound['candidate_domains'][0]
    contract = state.get('analyst_requirement_contract') or {}
    try:
        from evidence_source_plan import resolve_source
        general = resolve_source(state, domain, allowance)
        if general is not None:
            return general, allowance.budget
        native = resolve_native_source(state, domain, allowance)
        if native is not None:
            return native, allowance.budget
        cap = 50
        sample = allowance.run({'query': f'search index="{_safe_spl_literal(domain["index"])}" sourcetype="{_safe_spl_literal(domain["sourcetype"])}" | head {cap} | table *',
            'earliest_time': allowance.bounds['earliest'], 'latest_time': allowance.bounds['latest'], 'row_limit': cap},
            intent='source_native_sample', summary_hint='inspect exact-source fields and native values for the original request')
        error = field_inventory_completeness_error(sample)
        if error:
            raise ValueError(error)
        rows = sample['structured']['results']
        if any(not isinstance(row, dict) for row in rows):
            raise ValueError('native_sample_malformed')
        fields = sorted({key for row in rows for key in row})
        field_receipt = {'structured': {'results': [{'field': key} for key in fields],
            'total_rows': len(fields), 'truncated': False}}
        planner = deepcopy(state.get('planner_output') or {})
        planner.pop('analytical_plan', None)
        strategy = resolve_field_strategy(state['question'], planner,
            field_bind_output={**bound, 'indexes': [domain['index']], 'sourcetype': domain['sourcetype']},
            field_discovery_output={}, analyst_requirement_contract=contract, max_row_limit=200,
            verifier=lambda *_args, **_kwargs: field_receipt,
            semantic_value_verifier=lambda request: _default_semantic_value_verifier(request, runner=allowance.run), cache_ttl_seconds=0)
        roles = list(strategy.get('roles', {}).values())
        explicit_scope = bool(contract.get('dataset_locks', {}).get('sourcetypes'))
        original_predicates = (contract.get('population_authority') or {}).get('predicates', [])
        literal_fields = {p['field'] for p in original_predicates if p.get('field') not in {'index', 'sourcetype'}}
        supported = bool(rows and (roles or literal_fields or explicit_scope)
            and all((r.get('binding_status') == 'verified' if r.get('semantic_role')
                else r.get('classification') in {'native', 'alias_coalesce'}) for r in roles)
            and literal_fields <= set(fields)
            and not any(p.get('kind') == 'event_activity' for p in contract.get('required_literals', [])))
        if supported:
            strategy['generic_source_bindings'] = [{'dataset': deepcopy(domain), 'kind': 'field_role_binding',
                'time': deepcopy(contract.get('time')), 'limitations': ['Source field evidence does not establish complete environment coverage.']}]
        reason = 'live_source_fields_verified' if supported else 'requested_event_semantics_unverified'
    except Exception as exc:
        strategy = {'roles': {}}
        reason = allowance.stop_reason or str(exc) or 'source_probe_unavailable'
    strategy['semantic_discovery_decisions'] = [{'dataset': deepcopy(domain), 'reason': reason, 'limitations': []}]
    return strategy, allowance.budget


def _resolve_one_http_source(state, bound, discovery, allowance):
    """Observe native HTTP context and the deployment's actual status extraction."""
    from native_http_evidence import interpret
    from spl_field_strategy import _safe_spl_literal
    domain = bound['candidate_domains'][0]
    sample = allowance.run({'query': f'search index="{_safe_spl_literal(domain["index"])}" sourcetype="{_safe_spl_literal(domain["sourcetype"])}" | head 50 | table *',
        'earliest_time': allowance.bounds['earliest'], 'latest_time': allowance.bounds['latest'], 'row_limit': 50},
        intent='http_native_semantic_sample', summary_hint='verify native HTTP response meaning and actual status extraction')
    data = sample.get('structured') or {}; rows = data.get('results') or []
    source = interpret(rows, domain, allowance.bounds['earliest'], allowance.bounds['latest']) if data.get('truncated') is False else None
    fields = sorted({key for row in rows if isinstance(row, dict) for key in row})
    strategy = {'roles': {'http_status': source['binding']} if source else {}, 'indexes': [domain['index']],
        'source_field_inventory': {'source': 'live_index_sourcetype_probe', 'domains': [domain],
            'earliest_time': allowance.bounds['earliest'], 'latest_time': allowance.bounds['latest'],
            'observed_fields': fields, 'transport_complete': data.get('truncated') is False},
        'domain_verifications': [{**domain, 'source': 'live_index_sourcetype_probe', 'live_field_count': len(fields)}],
        'semantic_discovery_decisions': [{'dataset': deepcopy(domain),
            'reason': 'native_http_response_verified' if source else 'http_status_context_unverified',
            'limitations': source['limitations'] if source else ['Source labels and numeric values alone do not establish HTTP response meaning.']}],
        'coverage_discovery': deepcopy(discovery)}
    if source: strategy['http_source_bindings'] = [source]
    return strategy, allowance.budget


class _DiscoveryEvidenceNeeded(BaseException):
    """Internal control flow, deliberately outside probe-error catch blocks."""
    def __init__(self, action):
        self.action = action


def _action_identity(args, intent):
    return hashlib.sha256(json.dumps([args, intent], sort_keys=True,
        separators=(',', ':'), allow_nan=False).encode()).hexdigest()


class _RecordedDiscoveryEvidence:
    """Replay actual evidence to deterministic binders, without tool dispatch."""
    def __init__(self, state, cursor):
        self.budget = deepcopy(cursor['budget'])
        self.events = []
        self.started = time.monotonic()
        self.stop_reason = cursor.get('source_stop_reason', '')
        self.total_seconds = cursor['limits']['runtime_seconds']
        self.per_call_seconds = cursor['limits']['per_call_seconds']
        self.bounds = (state.get('analyst_requirement_contract') or {}).get('time') or {}
        self.responses = cursor['responses']

    def run(self, args, *, intent='', summary_hint='', **_kwargs):
        key = _action_identity(args, intent)
        if key not in self.responses:
            raise _DiscoveryEvidenceNeeded({'id': key, 'query_args': deepcopy(args),
                'purpose': intent, 'question': summary_hint,
                'reason': 'The source has an unresolved evidence requirement.',
                'execution_status': 'suggested'})
        response = self.responses[key]
        if response.get('error'):
            self.stop_reason = response['error']
            if self.stop_reason == 'discovery_access_denied':
                raise PermissionError(self.stop_reason)
            raise RuntimeError(self.stop_reason)
        return deepcopy(response['data'])


def initialize_discovery(state, bound=None, discovery=None):
    """Create serializable, request-local discovery state without a search."""
    bound = deepcopy(bound if bound is not None else state.get('field_bind_output') or {})
    discovery = deepcopy(discovery if discovery is not None else bound.get('coverage_discovery') or {})
    allowance = DiscoveryAllowance(state, discovery)
    domains = deepcopy(bound.pop('candidate_domains', []) or [])
    bound.pop('coverage_discovery', None)
    return {'version': '2.0', 'bound': bound, 'discovery': discovery,
        'domains': domains, 'domain_index': 0,
        'responses': {}, 'observation_token': None, 'source_stop_reason': '',
        'parked_sources': {}, 'sampled_sources': [],
        'resolved_strategies': [], 'decisions': [], 'probes': [], 'pending_action': None,
        'budget': allowance.budget, 'last_strategy': {'roles': {}},
        'done': bool(discovery.get('scope_error')), 'stop_reason': discovery.get('stop_reason', ''),
        'iterations': 0, 'duration_ms': 0,
        'limits': {'shared_query_limit': allowance.budget.get('limit'),
            'reserved_final_queries': 1, 'runtime_seconds': allowance.total_seconds,
            'per_call_seconds': allowance.per_call_seconds, 'sample_events_per_probe': 200,
            'raw_sample_events_per_probe': 50,
            'max_attempts': 1}}


def _prepare_discovery_action(state, cursor):
    """Evaluate retained evidence and select the next unresolved question."""
    from environment_profile import load_environment_profile
    from authentication_sample_evidence import AUTHENTICATION_DEFINITION_FINGERPRINT
    from spl_field_strategy import capture_authentication_observation_token
    while not cursor['done']:
        if len(cursor.get('resolved_strategies', [])) >= 4:
            cursor.update(done=True, pending_action=None, completion_reason='bounded_source_execution_limit')
            break
        position = cursor['domain_index']
        if position >= len(cursor['domains']):
            cursor.update(done=True, pending_action=None,
                completion_reason='eligible_sources_evaluated')
            break
        domain = cursor['domains'][position]
        domain_key = _action_identity(domain, 'source')
        parked = cursor.get('parked_sources', {}).pop(domain_key, None)
        if parked:
            cursor['responses'] = parked['responses']
            cursor['observation_token'] = parked['observation_token']
            cursor['source_stop_reason'] = parked['source_stop_reason']
        if cursor['observation_token'] is None:
            cursor['observation_token'] = capture_authentication_observation_token(domain,
                profile=load_environment_profile(), definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT)
        transport = _RecordedDiscoveryEvidence(state, cursor)
        bound = {**cursor['bound'], 'candidate_domains': [domain]}
        try:
            strategy, _ = _resolve_one_discovery_source(state, bound, cursor['discovery'], transport,
                {(domain['index'], domain['sourcetype']): cursor['observation_token']})
        except _DiscoveryEvidenceNeeded as needed:
            # Give other candidates a first informative probe before spending
            # several searches on one unresolved schema. Evidence is parked in
            # this checkpoint and replayed into the verifier, never dispatched
            # again. This is a bounded work queue, not alphabetical iteration.
            assessments = {tuple(r['dataset'].values()): r.get('assessment', {})
                for r in cursor['discovery'].get('candidates', [])}
            def evidence_order(d):
                assessment = assessments.get(tuple(d.values()), {})
                return (assessment.get('priority', 0), len(assessment.get('coverage_contribution', [])))
            # A second targeted probe can finish a strongly supported schema.
            # Give equally supported complementary candidates their first probe,
            # but do not let a long tail of weaker hints starve that verification.
            unassessed = [d for d in cursor['domains'][position + 1:]
                if _action_identity(d, 'source') not in cursor.get('sampled_sources', [])
                and evidence_order(d) >= evidence_order(domain)]
            if cursor['responses'] and unassessed:
                cursor.setdefault('parked_sources', {})[domain_key] = {
                    'responses': cursor['responses'], 'observation_token': cursor['observation_token'],
                    'source_stop_reason': cursor['source_stop_reason']}
                cursor['domains'].pop(position)
                last = max(cursor['domains'].index(d) for d in unassessed)
                cursor['domains'].insert(last + 1, domain)
                cursor.update(responses={}, observation_token=None, source_stop_reason='')
                continue
            if (cursor['budget'].get('remaining', 0) <= 1
                    or cursor['budget'].get('evidence_probe_seconds', 0) >= cursor['limits']['runtime_seconds']):
                cursor['decisions'].append({'dataset': deepcopy(domain),
                    'reason': 'discovery_budget_exhausted',
                    'verification_performed': bool(cursor['responses']),
                    'limitations': [f"The next {needed.action['purpose']} probe was not executed; "
                                    f"{len(cursor['responses'])} completed response(s) were retained for this source."]})
                cursor.update(done=True, pending_action=None, stop_reason='discovery_budget_exhausted')
                cursor['stop_condition'] = ('answer_search_reserved' if cursor['budget'].get('remaining', 0) <= 1
                    else 'discovery_runtime_exhausted')
                break
            cursor['pending_action'] = {**needed.action, 'dataset': deepcopy(domain),
                'evidence_already_collected': len(cursor['responses'])}
            return
        cursor['decisions'].extend(strategy.get('semantic_discovery_decisions') or [])
        # The request cursor owns the inventory/decisions once. A per-source
        # result retains only its verifier evidence, not another full inventory.
        strategy.pop('coverage_discovery', None)
        strategy.pop('semantic_discovery_decisions', None)
        cursor['last_strategy'] = strategy
        if strategy.get('source_bindings') or strategy.get('http_source_bindings') or strategy.get('generic_source_bindings'):
            cursor['resolved_strategies'].append(strategy)
            if not (state.get('analyst_requirement_contract') or {}).get('measures'):
                cursor['budget']['reserved_final_queries'] = len(cursor['resolved_strategies'])
        cursor['domain_index'] += 1
        cursor['responses'] = {}
        cursor['observation_token'] = None
        cursor['pending_action'] = None
        # Source-local denial, empty evidence or transport failure must not
        # erase another source or stop assessment of complementary sources.
        # Budget/deadline/policy failures remain request-wide stopping reasons.
        if transport.stop_reason and transport.stop_reason in {
                'discovery_budget_exhausted', 'discovery_time_scope_mismatch',
                'discovery_dataset_scope_mismatch', 'discovery_sample_bound_required'}:
            cursor.update(done=True, stop_reason=transport.stop_reason)
        cursor['source_stop_reason'] = ''


def finalize_discovery(state, cursor):
    """Project accumulated source evidence into the existing validation contract."""
    resolved = cursor.get('resolved_strategies') or []
    strategy = deepcopy(resolved[0] if resolved else cursor.get('last_strategy') or {'roles': {}})
    source_key = ('generic_source_bindings' if any(item.get('generic_source_bindings') for item in resolved)
        else 'http_source_bindings' if any(item.get('http_source_bindings') for item in resolved) else 'source_bindings')
    sources = [source for item in resolved for source in item.get(source_key, [])]
    # A validated source-specific union needs one dispatch. Prefer independent
    # branches when capacity remains; do not discard complementary discovery
    # merely to insist on a particular execution shape.
    independent = len(sources) if not (state.get('analyst_requirement_contract') or {}).get('measures') else 1
    cursor['budget']['reserved_final_queries'] = max(1, independent) if cursor['budget'].get('remaining', 0) >= independent else 1
    if sources:
        strategy[source_key] = deepcopy(sources)
        inventories = [item['source_field_inventory'] for item in resolved]
        strategy['source_field_inventory'] = {**inventories[0],
            'domains': [source['dataset'] for source in sources],
            'observed_fields': sorted(set.intersection(*(set(i['observed_fields']) for i in inventories))),
            'transport_complete': all(i['transport_complete'] for i in inventories)}
        strategy['domain_verifications'] = [r for item in resolved for r in item['domain_verifications']]
        strategy['indexes'] = list(dict.fromkeys(source['dataset']['index'] for source in sources))
        if len(sources) > 1:
            strategy['roles']['authentication_outcome'] = {
                'semantic_role': 'authentication_outcome', 'binding_status': 'source_specific',
                'classification': 'source_specific', 'trusted_fields': [],
                'predicate_projection': {}, 'reason_codes': ['USE_EXACT_SOURCE_BINDINGS']}
    selected = {(source['dataset']['index'], source['dataset']['sourcetype']) for source in sources}
    reasons = {(row['dataset']['index'], row['dataset']['sourcetype']): row['reason']
        for row in cursor.get('decisions', [])}
    discovery = deepcopy(cursor['discovery'])
    discovery['unprobed_datasets'] = [*discovery.get('unprobed_datasets', []), *[
        {'dataset': row['dataset'], 'reason': reasons.get((row['dataset']['index'], row['dataset']['sourcetype']),
            'not_inspected_' + (cursor.get('stop_reason') or cursor.get('completion_reason') or 'pending_discovery_action'))}
        for row in discovery.get('candidates', [])
        if (row['dataset']['index'], row['dataset']['sourcetype']) not in selected]]
    stop_condition = cursor.get('stop_condition', '')
    if not stop_condition and cursor.get('stop_reason') == 'discovery_budget_exhausted':
        stop_condition = ('answer_search_reserved' if cursor['budget'].get('remaining', 0) <= 1
            else 'discovery_runtime_exhausted' if cursor['budget'].get('evidence_probe_seconds', 0) >= cursor['limits']['runtime_seconds'] else 'discovery_dispatch_allowance_exhausted')
    discovery.update(probes=deepcopy(cursor['probes']), stop_reason=cursor.get('stop_reason', ''),
        stop_condition=stop_condition, completion_reason=cursor.get('completion_reason', ''),
        duration_ms=cursor['duration_ms'], limits=deepcopy(cursor['limits']),
        decisions=deepcopy(cursor['decisions']), iterations=cursor['iterations'],
        current_action=deepcopy(cursor.get('pending_action')),
        completed=cursor['done'], implementation='conditional_graph_discovery_v2')
    discovery['execution_mode'] = ('independent_sources' if len(sources) > 1 and cursor['budget']['reserved_final_queries'] > 1
        else 'validated_source_union' if len(sources) > 1 else 'single_verified_source')
    discovery['limits']['reserved_final_queries'] = cursor['budget']['reserved_final_queries']
    from source_selection import decision_receipts
    discovery['source_decisions'] = decision_receipts(cursor, sources)
    strategy['semantic_discovery_decisions'] = deepcopy(cursor['decisions'])
    strategy['coverage_discovery'] = discovery
    return strategy


def discovery_step(state, cursor=None):
    """Execute at most one search; retain evidence and schedule a useful action.

    A graph checkpoint can retain this cursor between visits. Completed tool
    responses are replayed only into deterministic interpretation, never back
    into the search service. The shared query/time budget reserves a final query.
    """
    cursor = deepcopy(cursor if cursor is not None else state.get('discovery_state'))
    if not isinstance(cursor, dict):
        cursor = initialize_discovery(state)
    started = time.monotonic()
    previous_seconds = float(cursor['budget'].get('evidence_probe_seconds', 0))
    if not cursor['done'] and not cursor.get('pending_action'):
        _prepare_discovery_action(state, cursor)
    action = cursor.get('pending_action')
    if action and not cursor['done']:
        allowance = DiscoveryAllowance({**state, 'query_budget_output': cursor['budget']}, cursor['discovery'])
        try:
            data = allowance.run(action['query_args'], intent=action['purpose'], summary_hint=action['question'])
            cursor['responses'][action['id']] = {'data': data}
        except Exception as exc:
            from scripts.investigation_context import InvestigationCancelled
            from scripts.runtime_config import InvestigationTimeout
            if isinstance(exc, (InvestigationCancelled, InvestigationTimeout)):
                raise
            cursor['responses'][action['id']] = {'error': allowance.stop_reason or 'discovery_probe_unavailable'}
            cursor['source_stop_reason'] = allowance.stop_reason or 'discovery_probe_unavailable'
        cursor['probes'].extend(allowance.events)
        key = _action_identity(action['dataset'], 'source')
        if key not in cursor.setdefault('sampled_sources', []):
            cursor['sampled_sources'].append(key)
        cursor['budget'] = allowance.budget
        cursor['budget']['evidence_probe_seconds'] = previous_seconds + time.monotonic() - started
        cursor['budget']['reserved_final_queries'] = max(1, len(cursor.get('resolved_strategies', [])))
        cursor['iterations'] += 1
        cursor['pending_action'] = None
        _prepare_discovery_action(state, cursor)
    cursor['duration_ms'] += int((time.monotonic() - started) * 1000)
    cursor['budget']['evidence_probe_seconds'] = previous_seconds + time.monotonic() - started
    return cursor, finalize_discovery(state, cursor), deepcopy(cursor['budget'])


def resolve_discovery_strategy(state, bound, discovery):
    """Compatibility entry point; all callers use the same incremental loop."""
    cursor = initialize_discovery(state, bound, discovery)
    while not cursor['done']:
        cursor, strategy, budget = discovery_step(state, cursor)
    return finalize_discovery(state, cursor), deepcopy(cursor['budget'])


def discovery_clarification(state, proof, started):
    """Separate unresolved user scope from incomplete source investigation.

    Discovery failures are system outcomes, not questions asking an analyst to
    supply discoverable field logic. Existing callers keep this entry point;
    only genuine intent/source ambiguity creates a resumable clarification.
    """
    discovery = (state.get('field_strategy_output') or {}).get('coverage_discovery') or {}
    candidates = discovery.get('candidates') or []
    inspected = 'I inspected connection metadata for ' + str(len(candidates)) + ' candidate source(s) and ran ' + str(len(discovery.get('probes') or [])) + ' bounded probe(s). '
    decisions = (state.get('field_strategy_output') or {}).get('semantic_discovery_decisions') or []
    # Inventory membership is not proof of authentication relevance. Present
    # the actual inspected sources, not unprobed inventory as scope choices.
    names = list(dict.fromkeys(row['dataset']['index'] + '/' + row['dataset']['sourcetype']
        for row in discovery.get('probes', []) if isinstance(row.get('dataset'), dict)))
    semantic_reasons = {row.get('reason') for row in decisions if row.get('reason') and row.get('reason') not in {'live_semantics_verified', 'live_http_semantics_verified'}}
    reason = discovery.get('stop_reason') or (next(iter(semantic_reasons)) if len(semantic_reasons) == 1 else '') or proof.get('reason') or 'request_scoped_semantics_unverified'
    if reason == 'dataset_scope_configuration_invalid':
        prompt = inspected + 'The configured dataset provenance policy could not be verified. Ask the connection administrator to repair its manifest or connection binding. No final answer search ran.'
        disposition = {'disposition': 'hard_block', 'guardrail_disposition': 'authority_block',
                       'authority_blocks': [reason], 'hard_blocks': [reason], 'can_probe': False, 'final_query_allowed': False}
    elif 'access_denied' in reason or 'policy_denied' in reason:
        prompt = inspected + 'Access or search policy denied the selected source. Ask the connection administrator to check the permitted data access before retrying. No final answer search ran.'
        disposition = {'disposition': 'hard_block', 'guardrail_disposition': 'authority_block',
                       'authority_blocks': [reason], 'hard_blocks': [reason], 'can_probe': False, 'final_query_allowed': False}
    elif reason in {'authentication_sample_multiple_definitions', 'authentication_sample_multiple_contexts_or_outcomes',
                    'complete_coverage_required', 'clarification_source_context_unresolved'}:
        if reason in {'authentication_sample_multiple_definitions', 'authentication_sample_multiple_contexts_or_outcomes'}:
            question = ('The sampled records contain more than one authentication context or outcome definition. '
                        'Which authentication operation should this investigation cover?')
        elif reason == 'complete_coverage_required':
            question = 'Complete environment coverage is not established. Should I report activity only in the available verified logs, or do you require an administrator-reviewed complete-coverage investigation?'
        else:
            choices=list(dict.fromkeys(row['description'] for row in discovery.get('source_context_choices', [])
                if isinstance(row,dict) and isinstance(row.get('description'),str)))[:4]
            question = ('I could not match the clarified source description without dropping a restriction. '
                        'Which system or log source should I investigate? '
                        + ('Available source descriptions include: '+ '; '.join(choices)+'. ' if choices else 'You can name its provider or provide source-format documentation. ')
                        + 'No answer search ran for this step.')
        prompt = inspected + question + (' Sampled sources: ' + ', '.join(names) + '.' if names else '') + ' No final answer search ran; complete fleet coverage is not established.'
        disposition = {'disposition': 'clarification_required', 'guardrail_disposition': 'clarification_required',
                       'clarification_reasons': [reason], 'can_probe': False, 'final_query_allowed': False}
    else:
        if 'budget' in reason:
            condition = discovery.get('stop_condition')
            detail = (('Discovery used its available probe slots; one search remained reserved for an answer. '
                       if condition == 'answer_search_reserved' else
                       'Discovery reached its configured runtime allowance. ' if condition == 'discovery_runtime_exhausted' else
                       'Discovery reached its configured allowance; the precise stopping condition was not recorded. ')
                      + 'No supported source predicate was established, so the reserved answer search could not run. '
                      'Review the source diagnostics to identify unavailable or unresolved data. You can select a relevant system for a narrower investigation; no field names or SPL are required. ')
        elif 'timeout' in reason:
            detail = 'A bounded discovery search timed out. Retry the investigation after the search service is available. '
        elif reason == 'authentication_context_empty_mapping_unverified':
            detail = ('The source sample identified a native event family, but a narrower authentication-context probe returned no records. '
                      'The initial sample remains evidence; no applicable verified target mapping was available. '
                      'An empty context probe does not establish an empty source window or a zero-result answer. ')
        elif reason == 'authentication_sample_empty':
            detail = ('A bounded discovery sample returned no records in the requested window, and available evidence did not establish an applicable verified predicate. '
                      'An empty discovery sample does not establish a zero-result answer. ')
        elif reason in {'authentication_format_contradictory_extraction', 'authentication_format_structure_unverified'}:
            detail = ('The source format or extracted fields did not agree with the applicable event definition. '
                      'The affected source and verification reason are retained in discovery evidence for extraction or mapping repair. ')
        elif any(token in reason for token in ('unavailable', 'incomplete', 'malformed', 'truncated', 'results_missing', 'completeness_unverified')):
            detail = ('A discovery response was unavailable or could not be verified as complete. '
                      'Retry after the source connection or response problem is resolved; this response cannot establish event absence. ')
        elif not candidates:
            detail = ('No eligible source remains in the configured dataset scope. '
                      'Review the connection inventory and configured operational or laboratory scope. ')
        elif (discovery.get('concept_id') or (state.get('analyst_requirement_contract') or {}).get('coverage_request', {}).get('concept_id')) == 'HTTP_ACTIVITY':
            detail = ('Available source evidence did not establish the requested HTTP response semantics. '
                      'Numeric values and field names alone cannot establish that meaning. ')
        elif discovery.get('concept_id') == 'GENERIC_EVENT_ACTIVITY':
            detail = ('Available source evidence did not establish the requested activity and field meanings. '
                      'The requested entities and event kind remain unresolved; the investigation did not substitute an unfiltered source search. ')
        else:
            detail = ('Available source evidence did not establish the requested authentication predicate. '
                      'An unobserved outcome in a sample does not establish that it was absent from the requested window. ')
        prompt = (inspected + detail + (' Inspected sources: ' + ', '.join(names) + '.' if names else '')
                  + ' No final answer search ran. The requested time window is unchanged; complete fleet coverage is not established.')
        disposition = {'disposition': 'incomplete', 'guardrail_disposition': 'unproven_warning',
                       'unproven_warnings': [reason], 'can_probe': False, 'final_query_allowed': False}
    required = disposition['disposition'] == 'clarification_required'
    hard_block = disposition['disposition'] == 'hard_block'
    planner = deepcopy(state.get('planner_output') or {})
    planner['analytical_plan_execution'] = {'terminal_failure': True,
        'compiler_route_selected': 'clarification' if required else 'discovery_incomplete' if not hard_block else 'authority_block',
        'fallback_reason': reason}
    return {'planner_output': planner, 'supported': False, 'validation_ok': False,
        'writer_inference_dispatched': False,
        'writer_controller_disposition': 'deferred' if required else 'blocked',
        'validation_reason': ('discovery_access_denied' if hard_block else 'semantic_clarification_required'
                              if required else 'discovery_incomplete:' + reason),
        'guardrail_reason': prompt, 'semantic_disposition_output': disposition,
        'semantic_clarification': {'required': required, 'prompt': prompt,
                                   'question': prompt if required else '', 'reasons': [reason]},
        'writer_output': {}, 'writer_duration_ms': int((time.monotonic()-started)*1000)}
