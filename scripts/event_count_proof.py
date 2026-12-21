"""Request-bound complete scalar evidence for count(field) as event counting.

A proof projection is never dispatched. Every event must contribute exactly one
nonempty scalar value in the full authorized pre-aggregation population.
"""
from copy import deepcopy
import hashlib, json, re, time

def probe_spec(contract, args):
    from conditional_negation_proof import _active_binding, _absolute_epoch
    from query_templates import _split_pipeline
    from spl_query_normalize import normalize_search_prefix
    from question_intelligence import spl_time_values_equivalent
    binding = _active_binding()
    start, end = (_absolute_epoch(args.get(k)) for k in ('earliest_time','latest_time'))
    if not contract or not binding or start is None or end is None or start >= end:
        return None
    if not any(m.function == 'count' and not m.field for m in contract.measures):
        return None
    query = normalize_search_prefix(str(args.get('query','')))
    stages = _split_pipeline(query)
    positions = [i for i,s in enumerate(stages) if re.match(r'(?i:stats|chart|timechart|tstats)\b',s)]
    if len(positions) != 1 or not positions[0] or not re.match(r'(?i:stats)\s', stages[positions[0]]):
        return None
    at = positions[0]
    # One closed aggregate form; quoted strings/conditions and mixed aggregates
    # cannot create a phantom count obligation or a rewritten proof projection.
    if len(contract.measures) != 1 or not re.fullmatch(
        r'(?i:stats)\s+(?i:count)\(\s*[A-Za-z_][\w.:]*\s*\)\s+(?i:as)\s+[A-Za-z_][\w.:]*(?:\s+(?i:by)\s+[A-Za-z_][\w.:]*(?:\s*,?\s+[A-Za-z_][\w.:]*)*)?', stages[at]):
        return None
    pattern = re.compile(r"(?i:\bcount)\(\s*([A-Za-z_][\w.:]*)\s*\)")
    fields = sorted({m.group(1) for m in pattern.finditer(stages[at])})
    if not 1 <= len(fields) <= 2:
        return None
    projected = list(stages)
    projected[at] = pattern.sub('count', projected[at])
    projection = ' | '.join(projected)
    def instant(k):
        requested = getattr(contract.time, 'earliest' if k == 'earliest_time' else 'latest')
        return requested if spl_time_values_equivalent(str(args.get(k)), str(requested)) else args.get(k)
    identity = {'runtime_binding':binding,'question_sha256':contract.population_authority.question_sha256,
                'candidate_query':query,'prefix':' | '.join(stages[:at]),'aggregate_position':at,'fields':fields,
                'row_limit':args.get('row_limit'),'earliest_time':instant('earliest_time'),'latest_time':instant('latest_time')}
    measures = ['count as _ec_events']
    for i,f in enumerate(fields):
        operand = "'"+f+"'"
        measures += [f'count({f}) as _ec_values_{i}',f'count(eval(isnotnull({operand}))) as _ec_present_{i}',
                     f'count(eval(mvcount({operand})>1)) as _ec_multi_{i}',f'count(eval({operand}="")) as _ec_empty_{i}']
    return {'identity':identity,'fingerprint':hashlib.sha256(json.dumps(identity,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'projection':projection,'fields':fields,'args':dict(query=identity['prefix']+' | stats '+' '.join(measures),
             earliest_time=args.get('earliest_time'),latest_time=args.get('latest_time'),row_limit=1)}

def proven_query(contract,args,strategy):
    spec = probe_spec(contract,args)
    witness = (strategy or {}).get('event_count_witness',{})
    if not spec or not isinstance(witness,dict) or witness.get('source') != 'native_complete_population_probe' or witness.get('complete') is not True or witness.get('identity') != spec['identity'] or witness.get('fingerprint') != spec['fingerprint']:
        return None
    from stats_group_presence_proof import _count
    try:
        counts = witness['counts'];events = _count(counts['_ec_events'])
        if events <= 0 or any(_count(counts[f'_ec_values_{i}']) != events or _count(counts[f'_ec_present_{i}']) != events or _count(counts[f'_ec_multi_{i}']) or _count(counts[f'_ec_empty_{i}']) for i in range(len(spec['fields']))):
            return None
    except (KeyError,TypeError,ValueError):
        return None
    return spec['projection']

def eligible(contract,args,strategy=None,analytical_plan=None):
    from intent_scope import evaluate_candidate_intent
    from numeric_sort_proof import probe_spec as sort_spec, _missing_proof_failures
    spec = probe_spec(contract,args)
    if spec is None:
        return None
    report = evaluate_candidate_intent(contract,dict(args,query=spec['projection']),field_strategy=strategy,analytical_plan=analytical_plan)
    sorting = sort_spec(contract,args)
    allowed = _missing_proof_failures(sorting) if sorting else set()
    return spec if set(report.get('failures',[])) <= allowed else None

def verify_event_count(state, runner):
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
    if any(e.get('purpose') == 'event_count_population_probe' and e.get('candidate_id') == spec['fingerprint'] for e in budget.get('events', [])):
        return {}
    remaining = _bounded_env_float('AGTSMITH_TOTAL_PROBE_BUDGET_SEC', 45., 45.) - float(budget.get('evidence_probe_seconds', 0))
    timeout = min(remaining, _bounded_env_float('AGTSMITH_SEMANTIC_PROBE_TIMEOUT_SEC', 15., 15.))
    if DEADLINE.get() is not None:
        timeout = min(timeout, DEADLINE.get()-time.monotonic())
    if timeout <= 0:
        return {}
    check_investigation_cancelled()
    reserved, budget = reserve_query(budget, purpose='event_count_population_probe', candidate_id=spec['fingerprint'])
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
    return {'field_strategy_output': {**deepcopy(strategy), 'event_count_witness': witness}, 'query_budget_output': budget}
