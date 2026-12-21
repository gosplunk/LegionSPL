"""Complete, request-bound scalar JSON integer evidence for self-casts.

Only a proof view omits a demonstrated identity operation. The original SPL
and tool arguments remain executable authority; samples and evaluator records
cannot supply this witness. Noncanonical, multivalue or incomplete data remains
unknown. This deliberately does not establish general tonumber equivalence.
"""
from copy import deepcopy
import hashlib
import json
import re
import time


def probe_spec(contract, args):
    from conditional_negation_proof import _active_binding, _absolute_epoch
    from question_intelligence import spl_time_values_equivalent
    from query_templates import _split_pipeline
    from spl_query_normalize import normalize_search_prefix
    from analyst_derivations import proves_derivation
    binding = _active_binding()
    start, end = (_absolute_epoch(args.get(k)) for k in ('earliest_time', 'latest_time'))
    if not contract or not binding or start is None or end is None or start >= end:
        return None
    query = normalize_search_prefix(str(args.get('query', '')))
    stages = _split_pipeline(query)
    aggregates = [i for i, s in enumerate(stages) if re.match(r'(?i:stats|chart|timechart|tstats)\b', s)]
    if len(aggregates) != 1 or not re.match(r'(?i:stats)\s', stages[aggregates[0]]):
        return None
    casts = []
    for i, stage in enumerate(stages[:aggregates[0]]):
        match = re.fullmatch(r'(?i:eval)\s+([A-Za-z_][\w.:]*)\s*=\s*(?i:tonumber)\(\s*([A-Za-z_][\w.:]*)\s*\)', stage)
        if match and match.group(1) == match.group(2):
            casts.append((i, match.group(1)))
    if not 1 <= len(casts) <= 2 or len({field for _, field in casts}) != len(casts):
        return None
    if [i for i, _ in casts] != list(range(casts[0][0], casts[0][0]+len(casts))):
        return None
    fields = [field for _, field in casts]
    established = set()
    prefix_stages = stages[:casts[0][0]]
    for i, stage in enumerate(prefix_stages):
        if re.match(r'(?i:search)\s', stage):
            # No selection after JSON extraction: census cannot hide failures.
            if established:
                return None
            continue
        matched = [d for d in contract.derivations if d.kind == 'json_path'
                   and proves_derivation(stage, d, time_bounds=contract.time, preceding_stages=stages[:i])]
        if len(matched) != 1 or matched[0].output in established:
            return None
        established.add(matched[0].output)
    if not set(fields) <= established or not prefix_stages:
        return None
    projection = ' | '.join(s for i, s in enumerate(stages) if i not in {i for i, _ in casts})
    def instant(k, requested):
        actual = args.get(k)
        return requested if spl_time_values_equivalent(str(actual), str(requested)) else actual
    identity = {'runtime_binding': binding, 'question_sha256': contract.population_authority.question_sha256,
                'candidate_query': query, 'cast_positions': casts, 'fields': fields,
                'row_limit': args.get('row_limit'), 'earliest_time': instant('earliest_time', contract.time.earliest),
                'latest_time': instant('latest_time', contract.time.latest), 'domain': 'canonical_nonnegative_scalar_integer_le_2pow53_minus1'}
    # JSON round trip ensures identities have identical container types after storage.
    identity = json.loads(json.dumps(identity))
    measures = ['count as _lc_events']
    for i, field in enumerate(fields):
        operand = "'"+field+"'"
        measures += [f'count(eval(isnotnull({operand}))) as _lc_present_{i}',
                     f'count(eval(mvcount({operand})>1)) as _lc_multi_{i}',
                     f'count(eval(match({operand}, "^(0|[1-9][0-9]*)$"))) as _lc_canonical_{i}',
                     f'count(eval(isnotnull({operand}) AND (isnull(tonumber({operand})) OR tonumber({operand})>9007199254740991 OR tonumber({operand})<0))) as _lc_bad_{i}']
    return {'identity': identity, 'fingerprint': hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
            'projection': projection, 'fields': fields,
            'args': dict(query=' | '.join(prefix_stages)+' | stats '+' '.join(measures),
                         earliest_time=args.get('earliest_time'), latest_time=args.get('latest_time'), row_limit=1)}


def proven_query(contract, args, strategy):
    spec = probe_spec(contract, args)
    witness = (strategy or {}).get('lossless_numeric_cast_witness', {})
    if not spec or not isinstance(witness, dict) or witness.get('source') != 'native_complete_population_probe':
        return None
    if witness.get('complete') is not True or witness.get('identity') != spec['identity'] or witness.get('fingerprint') != spec['fingerprint']:
        return None
    def count(value):
        if type(value) is int and value >= 0:
            return value
        if isinstance(value, str) and re.fullmatch(r'0|[1-9]\d{0,19}', value):
            return int(value)
        raise ValueError('malformed_population_count')
    try:
        counts = witness['counts']
        events = count(counts['_lc_events'])
        if events <= 0:
            return None
        for i in range(len(spec['fields'])):
            present = count(counts[f'_lc_present_{i}'])
            if not 0 < present <= events or count(counts[f'_lc_canonical_{i}']) != present:
                return None
            if count(counts[f'_lc_multi_{i}']) or count(counts[f'_lc_bad_{i}']):
                return None
    except (KeyError, TypeError, ValueError):
        return None
    return spec['projection']


def eligible(contract, args, strategy=None, analytical_plan=None):
    """A hypothetical identity view proves probe eligibility, never admission."""
    from intent_scope import evaluate_candidate_intent
    from numeric_sort_proof import probe_spec as sort_spec, _missing_proof_failures
    spec = probe_spec(contract, args)
    if spec is None:
        return None
    hypothetical = dict(args, query=spec['projection'])
    report = evaluate_candidate_intent(contract, hypothetical, field_strategy=strategy, analytical_plan=analytical_plan)
    sorting = sort_spec(contract, args)
    allowed = _missing_proof_failures(sorting) if sorting else set()
    return spec if set(report.get('failures', [])) <= allowed else None


def pending_cast_probe(contract, args, strategy=None, analytical_plan=None):
    from analyst_requirements import parse_analyst_requirement_contract
    parsed = parse_analyst_requirement_contract(contract)
    return bool(eligible(parsed, args, strategy, analytical_plan)) if parsed else False


def verify_lossless_numeric_cast(state, runner):
    from analyst_requirements import build_analyst_requirement_contract, parse_analyst_requirement_contract
    from environment_profile import validate_query_against_environment
    from query_policy import validate_query_args
    from result_collection_budget import require_collection_within_budget
    from semantic_candidate_select import new_query_budget, reserve_query, _bounded_env_float
    from spl_candidate_validation import result_evidence_completeness
    from scripts.investigation_context import DEADLINE, check_investigation_cancelled, InvestigationCancelled
    if state.get('supported') is False:
        return {}
    contract = parse_analyst_requirement_contract(state.get('analyst_requirement_contract'))
    question = str(state.get('question', ''))
    if not contract or contract.to_dict() != build_analyst_requirement_contract(question).to_dict():
        return {}
    candidate = state.get('final_plan') or {}
    args = deepcopy(candidate.get('tool_args') or {})
    from spl_query_normalize import normalize_search_prefix
    args['query'] = normalize_search_prefix(str(args.get('query', '')))
    if candidate.get('selected_tool') != 'splunk_run_query' or type(args.get('row_limit')) is not int:
        return {}
    strategy = state.get('field_strategy_output') or {}
    spec = eligible(contract, args, strategy, candidate.get('analytical_plan'))
    if spec is None or proven_query(contract, args, strategy) is not None:
        return {}
    for selected in (args, spec['args']):
        if not validate_query_args(selected, question=question)[0] or not validate_query_against_environment(selected)[0]:
            return {}
        try:
            require_collection_within_budget(selected, state.get('result_collection_budget'))
        except PermissionError:
            return {}
    budget = deepcopy(state.get('query_budget_output') or new_query_budget())
    if any(e.get('purpose') == 'lossless_numeric_cast_probe' and e.get('candidate_id') == spec['fingerprint'] for e in budget.get('events', [])):
        return {}
    remaining = _bounded_env_float('AGTSMITH_TOTAL_PROBE_BUDGET_SEC', 45., 45.) - float(budget.get('evidence_probe_seconds', 0))
    timeout = min(remaining, _bounded_env_float('AGTSMITH_SEMANTIC_PROBE_TIMEOUT_SEC', 15., 15.))
    if DEADLINE.get() is not None:
        timeout = min(timeout, DEADLINE.get()-time.monotonic())
    if timeout <= 0:
        return {}
    check_investigation_cancelled()
    reserved, budget = reserve_query(budget, purpose='lossless_numeric_cast_probe', candidate_id=spec['fingerprint'])
    if not reserved:
        return {'query_budget_output': budget}
    witness = {'source': 'native_complete_population_probe', 'identity': spec['identity'],
               'fingerprint': spec['fingerprint'], 'probe_args': spec['args'], 'complete': False}
    started = time.monotonic()
    try:
        data = runner(spec['args'], timeout)
        rows = (data.get('structured') or {}).get('results', [])
        if result_evidence_completeness(data) == 'complete' and len(rows) == 1 and isinstance(rows[0], dict):
            witness.update(complete=True, counts=dict(rows[0]))
        else:
            witness['error'] = 'lossless_cast_population_evidence_incomplete'
    except InvestigationCancelled:
        raise
    except Exception as exc:
        witness['error'] = type(exc).__name__
        from scripts.mcp_result_status import bounded_backend_metadata
        witness['backend_failure'] = bounded_backend_metadata(getattr(exc, 'terminal_metadata', None))
    elapsed = time.monotonic()-started
    witness['duration_ms'] = int(elapsed*1000)
    budget['evidence_probe_seconds'] = float(budget.get('evidence_probe_seconds', 0))+elapsed
    return {'field_strategy_output': {**deepcopy(strategy), 'lossless_numeric_cast_witness': witness}, 'query_budget_output': budget}
