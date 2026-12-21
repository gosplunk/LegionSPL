"""Bounded search-visible inventory using the effective requesting connection.

No administrative credential or REST permission is required. The cache stores
metadata only and is bound to transport, requesting identity, policy and time.
Unbound legacy profiles never supply names or custom schemas to a request.
"""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import time

from source_selection import digest

# These describe the outer search universe. Completeness within a particular
# window is determined separately from transport, truncation and field proof.
WINDOW_SCOPE_NOTES = (
    "Only sources observed in the bounded inventory window are listed; dormant or older sources may be absent.",
    "Inventory activity is not evidence of activity in the answer window.",
)
INTERNAL_SCOPE_NOTE = "Internal indexes were excluded by the existing query policy for this question; their sources were not assessed."



def context_identity():
    from spl_field_strategy import _verification_connection_identity
    from investigation_checkpoint import _REQUEST
    scope = _REQUEST.get() or {}
    from runtime_config import get_runtime_setting
    return digest({'connection': _verification_connection_identity(),
        'requester': scope.get('authorization_context', 'backend-unbound'),
        'policy': {k: get_runtime_setting(k, '') for k in
                   ('AGTSMITH_ALLOWED_INDEXES', 'AGTSMITH_DENIED_INDEXES')},
        'version': 'source-inventory/2'})


def _path(identity):
    from environment_profile import PROFILE_PATH_DEFAULT
    root = Path(os.getenv('AGTSMITH_SOURCE_INVENTORY_CACHE_DIR',
        str(Path(PROFILE_PATH_DEFAULT).parent / 'source_inventory')))
    return root / (identity + '.json')


def _cached(identity, now):
    try:
        payload = json.loads(_path(identity).read_text())
        if (payload['identity'] == identity and 0 <= now - payload['observed_at'] < 300
                and payload['sha256'] == digest(payload['profile'])):
            return payload['profile']
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def _save(identity, profile, now):
    # Atomic replacement; no shared mutable object or cross-user cache key.
    path = _path(identity)
    try:
        import tempfile
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temporary = tempfile.mkstemp(dir=path.parent, prefix='.inventory-')
        with os.fdopen(fd, 'w') as stream:
            json.dump({'identity': identity, 'observed_at': now, 'profile': profile,
                'sha256': digest(profile)}, stream, sort_keys=True)
        os.replace(temporary, path)
    except OSError:
        # Persistence is an optimization, never a prerequisite for discovery.
        try: os.unlink(temporary)
        except (OSError, UnboundLocalError): pass


def discover_inventory(state, *, runner=None, now=None, use_cache=True, planner_fields=False):
    from semantic_candidate_select import new_query_budget, reserve_query
    from runtime_config import bound_investigation_timeout
    from minimal_question_to_answer import run_splunk_query_args
    from environment_profile import KNOWN_SOURCETYPE_SEMANTICS
    now = time.time() if now is None else now
    from question_intelligence import extract_explicit_dataset_locks
    locks = extract_explicit_dataset_locks(state['question'])
    identity = digest([context_identity(), locks])
    budget = deepcopy(state.get('query_budget_output') or new_query_budget())
    cached = _cached(identity, now) if use_cache else None
    # Token identity is not a permission-version attestation: an administrator
    # can revoke access without rotating it. Refresh visible names on every
    # request; a warm cache cannot disclose names hidden by the current search.
    receipt = {'version': 'source-inventory/2', 'identity': identity,
        'interface': 'search_visible_tstats_metadata', 'saved_inventory_reused': False,
        'administrative_inventory_required': False, 'row_limit': 200,
        'pagination': 'single_bounded_metadata_card_batch',
        'source_limit': 4096, 'complete': False,
        'limitations': list(WINDOW_SCOPE_NOTES)}
    profile = {'indexes': [], 'sourcetype_semantics': {}, 'inventory_receipt': receipt}
    if budget.get('remaining', 0) <= 1:
        receipt.update(status='not_assessed', reason='answer_capacity_reserved')
        return {'source_environment': profile, 'query_budget_output': budget, 'source_inventory_receipt': receipt}
    # Metadata aggregation reads index structures, not raw events. The fixed
    # seven-day window and return bound are explicit. No acceleration-only path
    # or wildcard raw-event sampling is used.
    from query_policy import _question_allows_internal_indexes
    allows_internal = _question_allows_internal_indexes(state['question'])
    if locks['indexes']:
        scope = '(' + ' OR '.join('index=' + json.dumps(v) for v in locks['indexes']) + ')'
    else:
        # Splunk's '*' index wildcard excludes underscore-prefixed internal
        # indexes. Include their explicit wildcard only under existing policy.
        scope = '(index=* OR index=_*)' if allows_internal else 'index=* NOT index=_*'
        if not allows_internal:
            receipt['limitations'].append(INTERNAL_SCOPE_NOTE)
    if locks['sourcetypes']:
        scope += ' (' + ' OR '.join('sourcetype=' + json.dumps(v) for v in locks['sourcetypes']) + ')'
    clock = (state.get('analyst_requirement_contract') or {}).get('time') or {}
    if clock.get('supported') is False:
        receipt.update(status='not_assessed', reason=clock.get('reason') or 'unresolved_time_window')
        return {'source_environment': profile, 'query_budget_output': budget, 'source_inventory_receipt': receipt}
    # Inventory and field discovery must observe the same bounded event population.
    # The existing checkpoint transport pins relative bounds to the request anchor.
    earliest, latest = clock.get('earliest'), clock.get('latest')
    if earliest in {None, '', '-inf'} or not latest:
        from question_intelligence import DEFAULT_UNBOUNDED_EARLIEST, DEFAULT_UNBOUNDED_LATEST
        earliest, latest = DEFAULT_UNBOUNDED_EARLIEST, DEFAULT_UNBOUNDED_LATEST
    from investigation_checkpoint import current_run
    run = current_run()
    if run is not None and run.execution_time.get('mode') in {'saved_parent_anchor', 'saved_dispatch_bounds'}:
        # Saved continuations retain their existing time authority. Inventory
        # is narrower here; dormant sources are explicitly not a census.
        saved = run.execution_time['requested_bounds']
        earliest, latest = saved['earliest_time'], saved['latest_time']
    cards = (' | eval sources=mvindex(sources,0,7)'
        ' | eval card=json_object("index",index,"sourcetype",sourcetype,"sources",sources)'
        ' | stats values(card) as inventory_cards count as source_pair_count'
        ' | eval inventory_cards=mvindex(inventory_cards,0,4095)')
    args = {'query': '| tstats values(source) as sources count where ' + scope + ' by index sourcetype' + cards,
        'earliest_time': earliest, 'latest_time': latest, 'row_limit': 200}
    from query_policy import validate_query_args
    valid, reason = validate_query_args(args, question=state['question'], max_row_limit=200)
    if not valid:
        receipt.update(status='unavailable', reason='inventory_policy_denied:' + reason)
        return {'source_environment': profile, 'query_budget_output': budget, 'source_inventory_receipt': receipt}
    _, budget = reserve_query(budget, purpose='source_inventory')
    started = time.monotonic()
    try:
        call = runner or run_splunk_query_args
        try:
            response = call(args, intent='source_inventory',
                summary_hint='bounded authorized index/sourcetype metadata; not answer activity',
                timeout_seconds=bound_investigation_timeout(15), max_attempts=1)
        except Exception as exc:
            from scripts.investigation_context import InvestigationCancelled
            from scripts.runtime_config import InvestigationTimeout
            if isinstance(exc, (InvestigationCancelled, InvestigationTimeout)):
                raise
            if budget.get('remaining', 0) <= 2:
                raise
            # Searchability need not imply access to a metadata command. This
            # fallback retains at most 200 events before aggregation, over the
            # explicit bounded inventory window, using the same credential.
            receipt['metadata_failure'] = type(exc).__name__
            receipt['interface'] = 'bounded_authorized_event_inventory'
            receipt['limitations'].append('Metadata was unavailable. Inventory is an incomplete observation of at most 200 events, not a census of searchable sources.')
            args = {**args, 'query': 'search ' + scope + ' | head 200'
                ' | stats values(source) as sources by index sourcetype' + cards}
            valid, reason = validate_query_args(args, question=state['question'], max_row_limit=200)
            if not valid: raise PermissionError('fallback_inventory_policy_denied')
            _, budget = reserve_query(budget, purpose='source_inventory_fallback')
            response = call(args, intent='source_inventory_fallback',
                summary_hint='bounded visibility fallback; missing sources remain unassessed',
                timeout_seconds=bound_investigation_timeout(15), max_attempts=1)
        data = response.get('structured') or {}
        rows = data.get('results')
        if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
            raise ValueError('inventory_response_malformed')
        response_rows = deepcopy(rows)
        source_truncation = False
        if len(rows) == 1 and 'inventory_cards' in rows[0]:
            raw_cards = rows[0]['inventory_cards']
            raw_cards = [raw_cards] if isinstance(raw_cards, str) else raw_cards
            if not isinstance(raw_cards, list): raise ValueError('inventory_cards_malformed')
            source_truncation = int(rows[0].get('source_pair_count', len(raw_cards))) > len(raw_cards) or len(raw_cards) > 4096
            expanded = []
            for card in raw_cards[:4096]:
                if not isinstance(card, str) or len(card) > 16384: raise ValueError('inventory_card_bound_exceeded')
                item = json.loads(card)
                expanded.append({'index': item['index'], 'source_cards': json.dumps({k:v for k,v in item.items() if k != 'index'})})
            rows = expanded
        pairs, observed_paths = set(), {}
        for row in rows[:4096]:
            cards = row.get('source_cards')
            if cards is not None:
                cards = [cards] if isinstance(cards, str) else cards
                if not isinstance(cards, list) or any(not isinstance(c, str) or len(c) > 16384 for c in cards):
                    raise ValueError('inventory_cards_malformed')
                cards = [json.loads(c) for c in cards[:1024]]
                sources = [card['sourcetype'] for card in cards]
                for card in cards:
                    paths = card.get('sources', [])
                    paths = [paths] if isinstance(paths, str) else paths
                    if not isinstance(paths, list): raise ValueError('inventory_paths_malformed')
                    observed_paths[row['index'], card['sourcetype']] = [v for v in paths[:8] if isinstance(v, str) and len(v) <= 1024]
            else:
                sources = row.get('sourcetypes', row.get('sourcetype', []))
            sources = [sources] if isinstance(sources, str) else sources
            if not isinstance(sources, list):
                raise ValueError('inventory_sources_malformed')
            source_truncation |= int(row.get('sourcetype_count', len(sources))) > len(sources)
            for source in sources[:1024]:
                pair = row.get('index'), source
                if not all(isinstance(v, str) and 0 < len(v) <= 256 and not any(c in v for c in '*?\n\r') for v in pair):
                    continue
                if len(pairs) >= 4096:
                    source_truncation = True
                    break
                pairs.add(pair)
        profile['indexes'] = [{'index': index, 'sourcetypes': sorted(st for idx, st in pairs if idx == index)}
            for index in sorted({idx for idx, _ in pairs})]
        profile['sourcetype_to_indexes'] = {st: sorted(idx for idx, source in pairs if source == st)
            for st in {source for _, source in pairs}}
        # Bundled vendor descriptions remain hints. Never import a custom
        # deployment's mapping solely because its sourcetype name matches.
        profile['sourcetype_semantics'] = {st: {key: deepcopy(value) for key, value in
            (KNOWN_SOURCETYPE_SEMANTICS.get(st.casefold()) or {}).items() if key in {'description', 'use_cases', 'sources'}}
            for _, st in pairs}
        # Observed input/channel labels can disambiguate a generic sourcetype
        # shared by unrelated streams. Existing catalog descriptions remain
        # relevance hints only; native records must still prove every predicate.
        from windows_event_code_catalog import load_catalog
        catalog = load_catalog()
        profile['index_sourcetype_semantics'] = {}
        for (index, st), paths in observed_paths.items():
            card = deepcopy(profile['sourcetype_semantics'].get(st) or {})
            card.update(observed_source_labels=paths,
                basis='observed_source_labels_require_native_confirmation')
            profile['index_sourcetype_semantics'].setdefault(index, {})[st] = card
            entries = [entry for entry in catalog.get('entries', []) if entry.get('channel')
                and any(path.casefold().endswith(':' + entry['channel'].casefold()) for path in paths)]
            if entries:
                card.update({
                    'description': '; '.join(dict.fromkeys(entry.get('name', '') for entry in entries)),
                    'use_cases': list(dict.fromkeys(entry.get('intent', '') for entry in entries)),
                    'sources': ['catalog:' + str(catalog.get('provenance', {}).get('selected_sha256', 'unavailable'))],
                    'basis': 'observed_source_labels_require_native_confirmation', 'observed_source_labels': paths})
        profile['timestamp_utc'] = datetime.fromtimestamp(now, timezone.utc).isoformat()
        receipt.update(status='observed', observed_at=profile['timestamp_utc'],
            observed_sources=len(pairs), window={'earliest': args['earliest_time'], 'latest': args['latest_time']},
            truncated=source_truncation or len(response_rows) >= 200 or data.get('truncated') is not False,
            query_args=args, response_sha256=digest(response_rows))
        receipt['prior_inventory_changed'] = (cached is not None and cached.get('indexes') != profile['indexes'])
        receipt['authorization_refreshed'] = True
        if receipt['truncated']:
            receipt['limitations'].append('Inventory exceeded the metadata cap or transport completeness was not established; omitted sources were not assessed.')
        if use_cache:
            _save(identity, profile, now)
        if planner_fields:
            from domain_catalog_probe import inspect_current_source_fields
            from planner_domain_fields import domain_field_grounding_enabled
            if domain_field_grounding_enabled():
                budget = inspect_current_source_fields(state, profile, budget, runner=call)
    except Exception as exc:
        from scripts.investigation_context import InvestigationCancelled
        from scripts.runtime_config import InvestigationTimeout
        if isinstance(exc, (InvestigationCancelled, InvestigationTimeout)):
            raise
        receipt.update(status='unavailable', reason=type(exc).__name__,
            limitations=[*receipt['limitations'], 'Search-visible metadata was unavailable; no absence or zero-activity conclusion is supported.'])
    receipt['duration_ms'] = int((time.monotonic() - started) * 1000)
    budget['evidence_probe_seconds'] = float(budget.get('evidence_probe_seconds', 0)) + time.monotonic() - started
    return {'source_environment': profile, 'query_budget_output': budget, 'source_inventory_receipt': receipt}


def inventory_scoped_node(name, function):
    """Install the checkpoint-owned inventory for each node/thread invocation."""
    from functools import wraps
    @wraps(function)
    def call(state, *args, **kwargs):
        from scripts.investigation_context import SOURCE_ENVIRONMENT
        updates = {}
        required = state.get('source_inventory_required') is True
        if required and name == 'planner' and 'source_environment' not in state:
            updates = discover_inventory(state, planner_fields=True)
            state = {**state, **updates}
        profile = state.get('source_environment')
        if required and profile is None:
            profile = {'indexes': [], 'sourcetype_semantics': {}}
        token = SOURCE_ENVIRONMENT.set(profile)
        try:
            if updates and (state.get('analyst_requirement_contract') or {}).get('coverage_request'):
                from coverage_runtime import resolve_coverage
                from analyst_requirements import parse_analyst_requirement_contract
                updates['coverage_authority'] = resolve_coverage(
                    parse_analyst_requirement_contract(state['analyst_requirement_contract']), phase='planning')['proof']
                state = {**state, **updates}
            return {**updates, **function(state, *args, **kwargs)}
        finally:
            SOURCE_ENVIRONMENT.reset(token)
    return call
