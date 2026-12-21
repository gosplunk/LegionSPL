"""Execute validated record populations as independently receipted sources.

The parent query must first pass the normal immutable-intent execution gate.
Branches only intersect its base population with one verified dataset; all
source-specific filters and transformations remain intact. Aggregate/correlation
plans are not distributable by this record-only transformation.
"""
from copy import deepcopy
import json
import time

from source_selection import digest


def plan_branches(args, strategy, *, max_queries=4):
    from spl_field_strategy import _split_pipeline as split_pipeline
    sources = (strategy.get('source_bindings') or strategy.get('http_source_bindings')
        or strategy.get('generic_source_bindings') or [])
    if not 1 < len(sources) <= min(4, max_queries):
        return []
    # Parse pipes with the repository lexer, preserving quoted literal pipes.
    stages = split_pipeline(args.get('query', ''))
    if not stages or not stages[0].strip().lower().startswith('search '):
        return []
    import re
    for stage in stages[1:]:
        if stage.strip().split(' ', 1)[0].casefold() not in {'head', 'table', 'fields', 'spath', 'where'}:
            if not re.fullmatch(r'eval legion_ev_[a-f0-9]{12}=json_extract_exact\(_raw,"[A-Za-z0-9_.]+"\)', stage.strip()):
                return []
    base = stages[0].strip()[7:]
    result = []
    for source in sources:
        d = source['dataset']
        scope = 'index=' + json.dumps(d['index']) + ' sourcetype=' + json.dumps(d['sourcetype'])
        query = 'search (' + scope + ') AND (' + base + ')'
        if len(stages) > 1:
            query += ' | ' + ' | '.join(stages[1:])
        result.append({'dataset': deepcopy(d), 'query_args': {**args, 'query': query}})
    return result


def execute(args, branches, runner, *, timeout_seconds):
    from scripts.investigation_context import InvestigationCancelled
    from scripts.runtime_config import InvestigationTimeout, bound_investigation_timeout
    from spl_candidate_validation import result_evidence_completeness
    started, rows, receipts, source_rows = time.monotonic(), [], [], []
    for branch in branches:
        call_started = time.monotonic()
        receipt = {**deepcopy(branch), 'status': 'failed'}
        try:
            remaining = timeout_seconds - (time.monotonic() - started)
            if remaining <= 0:
                receipt.update(status='not_executed', reason='answer_deadline_exhausted')
                receipts.append(receipt)
                continue
            data = runner(branch['query_args'], intent='source_answer_search',
                summary_hint='validated source branch; preserve attribution and independent execution status',
                timeout_seconds=bound_investigation_timeout(remaining), max_attempts=1)
            status = result_evidence_completeness(data)
            if status not in {'complete', 'incomplete'}:
                raise ValueError('source_answer_response_invalid')
            found = (data.get('structured') or {})['results']
            # Every record keeps original source identity. A contradictory
            # transport cannot attribute records to this authorized branch.
            if any(any(row.get(k, v) != v for k, v in branch['dataset'].items()) for row in found):
                raise ValueError('source_answer_identity_mismatch')
            found = [{**row, **branch['dataset']} for row in found]
            rows.extend(found)
            source_rows.append(found)
            receipt.update(status=status, rows_returned=len(found),
                response_sha256=digest(found), truncated=status == 'incomplete')
        except (InvestigationCancelled, InvestigationTimeout):
            raise
        except Exception as exc:
            receipt.update(reason=('source_access_denied' if isinstance(exc, PermissionError) else
                'source_timeout' if isinstance(exc, TimeoutError) else 'source_search_failed'),
                error_type=type(exc).__name__)
        receipt['duration_ms'] = int((time.monotonic() - call_started) * 1000)
        receipts.append(receipt)
    successful = [r for r in receipts if r['status'] in {'complete', 'incomplete'}]
    # A bounded record list is not a count of all activity. No deduplication:
    # overlapping observations remain separate attributed records.
    capped = len(rows) > args['row_limit']
    if capped:
        # A prolific first source must not consume the entire bounded preview
        # while complementary sources have returned evidence. These plans have
        # no global sort; preserve each source's local order and interleave.
        from itertools import islice, zip_longest
        rows = list(islice((row for group in zip_longest(*source_rows)
            for row in group if row is not None), args['row_limit']))
    for receipt in successful:
        receipt['rows_retained'] = sum(all(row.get(k) == value
            for k, value in receipt['dataset'].items()) for row in rows)
    partial = any(r['status'] != 'complete' for r in receipts)
    execution = {'version': 'source-execution/1', 'parent_query_sha256': digest(args),
        'completed': True, 'branches': receipts, 'successful_sources': len(successful),
        'partial_sources': partial, 'result_limit_reached': capped,
        'unit': 'event_records', 'deduplication': 'none',
        'presentation_order': 'source_interleaved' if capped else 'source_branches',
        'limitations': ['Results retain source attribution; overlapping observations are not unique activities.',
            *(['The bounded preview interleaves source branches; no global chronological order is claimed.'] if capped else [])]}
    return {'structured': {'results': rows, 'total_rows': len(rows), 'truncated': False,
        'is_partial': partial, 'source_execution': execution},
        'source': 'independently_executed_source_branches',
        'execution_ms': int((time.monotonic() - started) * 1000)}


def retained_branch_result(data, args):
    """A terminal branch plan is retained even if one source failed; never rerun."""
    structured = data.get('structured') or {}
    receipt = structured.get('source_execution') or {}
    rows = structured.get('results')
    branches = receipt.get('branches')
    return (data.get('source') == 'independently_executed_source_branches'
        and receipt.get('version') == 'source-execution/1' and receipt.get('completed') is True
        and receipt.get('parent_query_sha256') == digest(args)
        and isinstance(branches, list) and 1 < len(branches) <= 4
        and all(r.get('status') in {'complete', 'incomplete', 'failed', 'not_executed'} for r in branches)
        and any(r.get('status') in {'complete', 'incomplete'} for r in branches)
        and isinstance(rows, list) and structured.get('total_rows') == len(rows)
        and structured.get('truncated') is False)
