"""Bounded full-population type witnesses for default-auto numeric/lexical keys.

The probe is diagnostic, not an analytical answer. It runs only when numeric
or lexical ordering is the sole missing request proof; it never changes the candidate.
"""
from __future__ import annotations
from copy import deepcopy
import hashlib
import json
import re
import time


def probe_spec(contract, args):
    from analyst_requirements import _query_sort_specs
    from query_templates import _split_pipeline
    from conditional_negation_proof import _active_binding
    binding = _active_binding()
    if not binding:
        return None
    from datetime import datetime
    # Relative endpoints would resolve to different populations for this probe
    # and the final search. Require one concrete caller-authorized interval.
    def absolute(value):
        text = str(value or '')
        if re.fullmatch(r'-?[0-9]+(?:\.[0-9]+)?', text):
            return True
        try:
            return datetime.fromisoformat(text.replace('Z', '+00:00')).tzinfo is not None
        except ValueError:
            return False
    if not all(absolute(args.get(key)) for key in ('earliest_time', 'latest_time')):
        return None
    required = {item.value: ('num' if item.kind == 'required_numeric_sort' else 'str')
                for item in contract.required_literals
                if item.kind in {'required_numeric_sort', 'required_lexical_sort'}}
    auto_fields = set(field for field, _, mode in _query_sort_specs(args.get('query', '')) if field in required and mode == 'auto')
    if not auto_fields or len(auto_fields) > 2:
        return None
    stages = _split_pipeline(args.get('query', ''))
    positions = [i for i, stage in enumerate(stages) if re.match(r'(?i:stats|chart|timechart|tstats)\b', stage)]
    if len(positions) != 1 or not re.match(r'(?i:stats)\s', stages[positions[0]]):
        return None
    index = positions[0]
    groups = re.search(r'(?i:\sby\s)(.*)$', stages[index])
    if not groups or not re.fullmatch(r'[A-Za-z_][\w.:]*(?:\s*,?\s+[A-Za-z_][\w.:]*)*', groups.group(1).strip()):
        return None
    group_fields = re.findall(r'[A-Za-z_][\w.:]*', groups.group(1))
    # count and dc produce numeric scalar output, independently of source
    # value types. Retain exact aliases and reject overwritten output keys.
    from analyst_requirements import _query_aggregate_output_bindings
    bindings = _query_aggregate_output_bindings(args.get('query', ''))
    aggregate_fields = sorted({alias for function, _, alias in bindings
                              if function in {'count', 'dc'} and alias in auto_fields and required[alias] == 'num'
                              and sum(other_alias == alias for _, _, other_alias in bindings) == 1})
    fields = sorted(auto_fields - set(aggregate_fields))
    modes = {field: required[field] for field in fields}
    if not set(fields) <= set(group_fields) or set(aggregate_fields) & set(group_fields) or len(group_fields) > 4 or len(set(group_fields)) != len(group_fields):
        return None
    # Only a proven requested aggregate derivation or an identity rename may
    # supplement ordinary output materialization. Grouping keys stay unchanged.
    from analyst_derivations import proves_derivation
    from intent_proof_transforms import identity_rename, rename_outputs
    from intent_scope import UnprovenScope
    from analyst_requirements import _literal_query_output_fields
    for position in range(index+1, len(stages)):
        stage = stages[position]
        if re.match(r'(?i:sort|head|fields|table)\b', stage):
            continue
        rename = re.fullmatch(r'(?is:rename)\s+(.+)', stage)
        if rename and identity_rename(rename.group(1)):
            continue
        if rename:
            # A closed, injective schema rename may move an unrelated helper.
            # Never rename/overwrite the grouping or ordering operands whose
            # original domain this census will prove. Reuse the native schema
            # transition instead of stripping or rewriting candidate SPL.
            visible = _literal_query_output_fields(' | '.join(stages[:position]))
            protected = set(group_fields) | auto_fields
            if not protected <= visible:
                return None
            try:
                _, renamed = rename_outputs(rename.group(1), visible, protected)
            except UnprovenScope:
                return None
            if renamed != protected:
                return None
            continue
        proven = [item for item in contract.derivations if item.kind == 'aggregate_sum_divide'
                  and item.output not in group_fields and proves_derivation(stage, item,
                      time_bounds=contract.time, preceding_stages=stages[:position])]
        if len(proven) != 1:
            return None
    prefix = ' | '.join(stages[:index])
    if not prefix:
        return None
    from question_intelligence import spl_time_values_equivalent
    def identity_time(key, authoritative):
        value = args.get(key)
        # The native envelope may render an identical absolute instant as ISO
        # instead of epoch. Bind to the authority only after proving equivalence.
        return authoritative if spl_time_values_equivalent(str(value), str(authoritative)) else value
    from spl_query_normalize import normalize_search_prefix
    identity = {'question_sha256': contract.population_authority.question_sha256,
                'candidate_query': normalize_search_prefix(str(args.get('query', ''))),
                'row_limit': args.get('row_limit'), 'runtime_binding': binding,
                'prefix': re.sub(r'^(?i:search)\s+', '', prefix), 'fields': fields, 'comparisons': modes,
                'group_fields': group_fields, 'aggregate_fields': aggregate_fields,
                'earliest_time': identity_time('earliest_time', contract.time.earliest),
                'latest_time': identity_time('latest_time', contract.time.latest)}
    fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    # A stats BY key comes from records with all grouping values present.
    # Count that complete contributing domain. This grants sort evidence only;
    # requested presence equivalence still needs its separate native proof.
    from stats_group_presence_proof import structural_spec as group_presence_spec
    grouping = group_presence_spec(contract, args)
    # Keep the original source census for queries whose selections already
    # entail every grouping value's presence. Otherwise census contributors.
    from selection_ast import parse_selection, SelectionSyntaxError
    branches = [[]]
    try:
        for stage in stages[:index]:
            match = re.fullmatch(r'(?is:search)\s+(.+)', stage)
            if not match:
                branches = []; break
            parsed = parse_selection(match.group(1)).branches()
            if len(branches) * len(parsed) > 32:
                return None
            branches = [a+b for a in branches for b in parsed]
        all_present = bool(branches) and all(all(any(f == field and op in {'=', '!=', '<', '<=', '>', '>='}
            for f, op, _ in branch) for field in group_fields) for branch in branches)
    except SelectionSyntaxError:
        all_present = False
    contributor = ' AND '.join(f"isnotnull('{field}')" for field in group_fields) if grouping or not all_present else ''
    measures = [f'count(eval({contributor})) as _ns_events' if contributor else 'count as _ns_events']
    def condition(expression):
        return f'({contributor}) AND ({expression})' if contributor else expression
    for i, field in enumerate(fields):
        operand = "'" + field + "'"
        measures += [f'count(eval({condition(f"isnotnull({operand})")})) as _ns_present_{i}',
                     f'count(eval({condition(f"mvcount({operand})>1")})) as _ns_multi_{i}']
        if modes[field] == 'num':
            measures.append(f'count(eval({condition(f"isnum({operand})")})) as _ns_numeric_{i}')
        else:
            # Splunk auto sorting is lexical for nonnumeric non-IP strings.
            # Conservative ASCII letter/underscore/path prefixes exclude
            # numeric-looking data. Slash-leading strings and drive-letter paths
            # cannot be IP addresses even with an internal colon; other
            # colon-bearing strings remain unproved (including IPv6).
            safe = f'match({operand}, "^[A-Za-z_/]") AND NOT isnum({operand})'
            non_ip = f'(NOT match({operand}, ":") OR match({operand}, "^/") OR match({operand}, "^[A-Za-z]:[/\\\\\\\\]"))'
            measures.append(f'count(eval({condition(f"{safe} AND {non_ip}")})) as _ns_lexical_{i}')
    return {'fingerprint': fingerprint, 'fields': fields, 'modes': modes, 'identity': identity, 'aggregate_fields': aggregate_fields,
            'args': {'query': prefix + ' | stats ' + ' '.join(measures),
                     'earliest_time': args.get('earliest_time'), 'latest_time': args.get('latest_time'), 'row_limit': 1}}


def _proven_fields(contract, args, strategy, mode):
    spec = probe_spec(contract, args)
    witness = (strategy or {}).get('numeric_sort_witness', {})
    if not spec or not isinstance(witness, dict):
        return set()
    if (witness.get('source') != 'native_complete_population_probe' or witness.get('fingerprint') != spec['fingerprint']
            or witness.get('identity') != spec['identity'] or witness.get('complete') is not True):
        return set()
    counts = witness.get('counts', {})
    def count(value):
        if type(value) is int and value >= 0:
            return value
        if isinstance(value, str) and re.fullmatch(r'0|[1-9]\d*', value):
            return int(value)
        raise ValueError('malformed_population_count')
    try:
        events = count(counts['_ns_events'])
        if events <= 0:
            return set()
        valid = {field for i, field in enumerate(spec['fields'])
                 if spec['modes'][field] == mode
                 and count(counts[f'_ns_present_{i}']) == events == count(counts[f'_ns_numeric_{i}' if mode == 'num' else f'_ns_lexical_{i}'])
                 and count(counts[f'_ns_multi_{i}']) == 0}
        if mode == 'num':
            valid.update(spec['aggregate_fields'])
    except (KeyError, ValueError, TypeError):
        return set()
    return valid


def proven_numeric_fields(contract, args, strategy):
    return _proven_fields(contract, args, strategy, 'num')


def proven_lexical_fields(contract, args, strategy):
    return _proven_fields(contract, args, strategy, 'str')


def _missing_proof_failures(spec):
    return {f'REQUIRED_NUMERIC_SORT_MISSING:{field}' if spec['modes'][field] == 'num'
            else f'INTENT_SCOPE_UNPROVEN:lexical_sort:{field}' for field in spec['fields']} | {
                f'REQUIRED_NUMERIC_SORT_MISSING:{field}' for field in spec['aggregate_fields']}


def pending_numeric_sort_probe(contract, args, report):
    """Recognize a diagnostic opportunity, never grant execution authority."""
    from analyst_requirements import parse_analyst_requirement_contract
    parsed = parse_analyst_requirement_contract(contract)
    spec = probe_spec(parsed, args) if parsed is not None else None
    if not spec:
        return False
    expected = _missing_proof_failures(spec)
    return set(report.get('failures', [])) == expected


def verify_numeric_sort(state, runner):
    """Return native state updates; at most one bounded query per candidate."""
    from analyst_requirements import build_analyst_requirement_contract, parse_analyst_requirement_contract
    from intent_scope import evaluate_candidate_intent
    from query_policy import validate_query_args
    from spl_query_normalize import normalize_search_prefix
    from semantic_candidate_select import new_query_budget, reserve_query, _bounded_env_float
    from spl_candidate_validation import result_evidence_completeness
    if state.get('supported') is False:
        return {}
    question = str(state.get('question', ''))
    contract = parse_analyst_requirement_contract(state.get('analyst_requirement_contract'))
    if contract is None or contract.to_dict() != build_analyst_requirement_contract(question).to_dict():
        return {}
    candidate = state.get('final_plan', {}) or {}
    args = deepcopy(candidate.get('tool_args', {}) or {})
    input_query = args.get('query')
    if isinstance(input_query, str):
        # Match the native envelope consumer without changing time, scope, cap,
        # or the original candidate. SPL permits an implicit leading search.
        args['query'] = normalize_search_prefix(input_query)
    if (candidate.get('selected_tool') != 'splunk_run_query' or type(args.get('row_limit')) is not int
            or not validate_query_args(args, question=question)[0]):
        return {}
    strategy = state.get('field_strategy_output', {}) or {}
    spec = probe_spec(contract, args)
    if not spec:
        return {}
    from environment_profile import validate_query_against_environment
    if not validate_query_against_environment(args)[0]:
        return {}
    report = evaluate_candidate_intent(contract, args, analytical_plan=candidate.get('analytical_plan'), field_strategy=strategy)
    failures = report.get('failures', [])
    expected = _missing_proof_failures(spec)
    if not failures or set(failures) != expected:
        return {}
    if not validate_query_args(spec['args'], question=question)[0] or not validate_query_against_environment(spec['args'])[0]:
        return {}
    from result_collection_budget import require_collection_within_budget
    try:
        require_collection_within_budget(args, state.get('result_collection_budget'))
        require_collection_within_budget(spec['args'], state.get('result_collection_budget'))
    except PermissionError:
        return {}
    budget = deepcopy(state.get('query_budget_output') or new_query_budget())
    if any(event.get('purpose') == 'sort_type_population_probe' and event.get('candidate_id') == spec['fingerprint'] for event in budget.get('events', [])):
        return {}
    remaining = _bounded_env_float('AGTSMITH_TOTAL_PROBE_BUDGET_SEC', 45.0, 45.0) - float(budget.get('evidence_probe_seconds', 0))
    timeout = min(_bounded_env_float('AGTSMITH_SEMANTIC_PROBE_TIMEOUT_SEC', 15.0, 15.0), remaining)
    from scripts.investigation_context import DEADLINE, check_investigation_cancelled
    if DEADLINE.get() is not None:
        timeout = min(timeout, DEADLINE.get() - time.monotonic())
    if timeout <= 0:
        return {}
    check_investigation_cancelled()
    reserved, budget = reserve_query(budget, purpose='sort_type_population_probe', candidate_id=spec['fingerprint'])
    if not reserved:
        return {'query_budget_output': budget}
    started = time.monotonic()
    witness = {'source': 'native_complete_population_probe', 'fingerprint': spec['fingerprint'],
               'identity': spec['identity'], 'candidate_query': args.get('query', ''),
               'candidate_input_query': input_query,
               'candidate_query_normalizations': deepcopy(candidate.get('query_normalizations', [])),
               'probe_args': spec['args'], 'complete': False}
    try:
        data = runner(spec['args'], timeout)
        complete = result_evidence_completeness(data) == 'complete'
        rows = (data.get('structured') or {}).get('results', [])
        if complete and len(rows) == 1 and isinstance(rows[0], dict):
            witness.update(complete=True, counts=dict(rows[0]))
        else:
            witness['error'] = 'sort_type_population_evidence_incomplete'
    except Exception as exc:
        from scripts.investigation_context import InvestigationCancelled
        if isinstance(exc, InvestigationCancelled):
            raise
        witness['error'] = type(exc).__name__
        from scripts.mcp_result_status import bounded_backend_metadata
        witness['backend_failure'] = bounded_backend_metadata(getattr(exc, 'terminal_metadata', None))
    elapsed = time.monotonic() - started
    witness['duration_ms'] = int(elapsed * 1000)
    budget['evidence_probe_seconds'] = float(budget.get('evidence_probe_seconds', 0)) + elapsed
    strategy = deepcopy(strategy)
    strategy['numeric_sort_witness'] = witness
    return {'field_strategy_output': strategy, 'query_budget_output': budget}
