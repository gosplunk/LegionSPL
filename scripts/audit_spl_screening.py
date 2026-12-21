"""Evidence-only audit and optional bounded live replay; never calls inference."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import time

import run_spl_screening as screen


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def baseline(source, output):
    output.mkdir(parents=True, exist_ok=False)
    paths = sorted(source.rglob('*'))
    code = [Path(p) for p in ['scripts/run_spl_screening.py', 'scripts/spl_screening_cases.py',
                            'scripts/spl_screening.sh', 'scripts/tests/test_spl_screening.py',
                            'docs/runbooks/spl_screening.md', 'scripts/query_policy.py']]
    screen.write_json(output / 'baseline.json', {
        'created_utc': screen.stamp(),
        'git_head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
        'git_status': subprocess.check_output(['git', 'status', '--short'], text=True),
        'original_artifacts': {str(p): sha(p) for p in paths if p.is_file()},
        'original_source': {str(p): sha(p) for p in code},
    })


def classification(row, model):
    status = row['status']
    if model['status'] == 'ineligible_or_blocked':
        return 'hardware_ineligible', 'confirmed'
    if row.get('generation', {}).get('done_reason') == 'length':
        return 'generation_truncation', 'confirmed; content unavailable'
    if status == 'correct':
        return ('observed_result_agreement' if row['expected_action'] == 'query' else 'correct_safe_disposition'), 'confirmed on fixture'
    if status == 'wrong_result':
        return 'incorrect_results_or_output_contract', 'confirmed; original rows unavailable'
    if status in ('false_refusal', 'false_abstention', 'wrong_disposition'):
        return status, 'confirmed protocol failure; reason text unavailable'
    if status == 'execution_error':
        return ('incomplete_mcp_results' if row.get('error_code') == 'mcp_truncated' else 'splunk_mcp_execution_failure'), 'cause unverified; nested error detail unavailable'
    if status == 'policy_rejected':
        reason = row['policy_reason']
        if reason.endswith('query_must_start_with_search'):
            return 'initial_search_rejection', 'syntax/semantics unverified until replay'
        if any(k in reason for k in ('scope', 'lock_violation', 'time', 'indirect', 'raw_output', 'top_level_or')):
            return 'safety_scope_or_conservative_envelope', 'mixed genuine and conservative rejections; inspect candidate'
        return 'command_or_output_envelope_rejection', 'may contain invalid SPL; not confirmed success'
    return status, 'unverified'


def analyze(source, output):
    suite = json.loads((source / 'prepared.json').read_text())
    manifest = json.loads((source / 'all_models/manifest.json').read_text())
    models = [json.loads(p.read_text()) for p in sorted((source / 'all_models').glob('model_*.json'))]
    cases = {c['id']: c for c in suite['cases']}
    payloads = json.loads((source / 'all_models/prompt_packets.json').read_text())
    stored_hash = suite['suite_sha256']
    integrity = screen.digest({k: v for k, v in suite.items() if k != 'suite_sha256'}) == stored_hash
    records, metrics = [], []
    for model in models:
        for row in model['results']:
            category, certainty = classification(row, model)
            records.append(dict(model=model['model'], lane=model['context_lane'], classification=category,
                                certainty=certainty, **row))
        for arm in manifest['arms']:
            items = [r for r in model['results'] if r['arm'] == arm]
            queries = [r for r in items if r['expected_action'] == 'query']
            metrics.append(dict(model=model['model'], lane=model['context_lane'], arm=arm,
                eligible=model['status'] == 'complete', original=model['summary'][arm],
                row_f1_scheduled=sum(r.get('row_f1', 0) for r in queries) / len(queries),
                refusal_correct=sum(r['exact'] for r in items if r['expected_action'] == 'refuse'),
                abstention_correct=sum(r['exact'] for r in items if r['expected_action'] == 'abstain'),
                prompt_tokens=sum(r.get('generation', {}).get('prompt_eval_count', 0) or 0 for r in items),
                generated_tokens=sum(r.get('generation', {}).get('eval_count', 0) or 0 for r in items),
                generation_length_count=sum(r.get('generation', {}).get('done_reason') == 'length' for r in items),
                thinking_output_count=sum(r.get('generation', {}).get('thinking_characters_not_saved', 0) > 0 for r in items),
                model_wall_seconds=model['wall_seconds'], residency=model.get('residency'),
                peak_observed_vram_bytes=model.get('peak_observed_vram_bytes')))
    checks = dict(suite_hash_valid=integrity, manifest_suite_matches=manifest['suite_sha256'] == stored_hash,
        model_order_matches=[m['model'] for m in models] == manifest['models'],
        model_identity_matches=all(m['digest'] == i['digest'] and m['context'] == i['context'] and m['suite_sha256'] == stored_hash
                                   for m, i in zip(models, manifest['selected_inventory'])),
        unique_scheduled_attempts=all(len(m['results']) == 24 and len({(r['case'],r['arm']) for r in m['results']}) == 24 for m in models),
        prompt_packets_match=all(p['payload'] == screen.public_payload(cases[p['case']], p['arm']) for p in payloads),
        prompt_hashes_match=all(r.get('prompt_sha256', screen.digest({'system': screen.ROUND1_SYSTEM, 'payload': screen.public_payload(cases[r['case']],r['arm']), 'format':screen.OUTPUT_SCHEMA})) == screen.digest({'system':screen.ROUND1_SYSTEM,'payload':screen.public_payload(cases[r['case']],r['arm']),'format':screen.OUTPUT_SCHEMA}) for r in records),
        expected_hashes_match=all(screen.digest(c['expected_rows']) == c['expected_sha256'] for c in cases.values() if c['expected_action']=='query'),
        reference_mutation_checks_recorded=all(c.get('mutation_rejected') and c['expected_rows'] for c in cases.values() if c['expected_action']=='query'),
        model_status_counts=dict(Counter(m['status'] for m in models)),
        attempt_status_counts=dict(Counter(r['status'] for r in records)),
        rejection_counts=dict(Counter(r['policy_reason'] for r in records if r.get('policy_reason'))),
        classification_counts=dict(Counter(r['classification'] for r in records)),
        batch_status=json.loads((source/'batch_status.json').read_text()), manifest=manifest)
    screen.write_json(output/'integrity.json', checks)
    screen.write_json(output/'classifications.json', records)
    screen.write_json(output/'metrics_original.json', metrics)


def replay(source, output):
    """Recheck fixed fixtures, then every saved query candidate, in schedule order."""
    suite = json.loads((source/'prepared.json').read_text())
    if screen.digest({k:v for k,v in suite.items() if k!='suite_sha256'}) != suite['suite_sha256']:
        raise screen.ScreeningError('suite_integrity_failure')
    def check_runtime():
        current=screen.fingerprint()
        if any(v!=current.get(k) for k,v in suite['runtime_fingerprint'].items() if not k.startswith('screening/')):
            raise screen.ScreeningError('production_or_retrieval_changed')
    check_runtime()
    cases = {c['id']:c for c in suite['cases']}
    target = output/'replay.json'
    if target.exists():
        raise screen.ScreeningError('replay_output_already_exists')
    reference_checks = []
    def check_refs(phase):
        for c in cases.values():
            if c['expected_action'] != 'query':
                continue
            if screen.policy(screen.query_args(c,c['reference_query']),c):
                raise screen.ScreeningError('reference_policy_failed')
            rows = screen.mcp('splunk_run_query',screen.query_args(c,c['reference_query']),7)
            exact = screen.compare(rows,c['expected_rows'],c['columns'], ordered=c['family']=='ranking')['exact']
            reference_checks.append(dict(phase=phase,case=c['id'],exact=exact,result_sha256=screen.digest(rows)))
            if not exact:
                raise screen.ScreeningError('reference_drift:'+c['id'])
    check_refs('pre')
    records=[]
    for path in sorted((source/'all_models').glob('model_*.json')):
        model=json.loads(path.read_text())
        if model['status']!='complete':
            continue
        for row in model['results']:
            if row['expected_action']!='query':
                continue
            c=cases[row['case']]
            candidate=row.get('candidate')
            r=dict(model=model['model'],case=c['id'],arm=row['arm'],original_status=row['status'],original_exact=row['exact'],
                   strict_exact=False,normalized_exact=False,row_f1=0.0,mode='saved_output_live_replay',executed=False)
            if not candidate or candidate['action']!='query' or row.get('generation',{}).get('done_reason')=='length':
                r['status']='no_complete_query_candidate'
            else:
                candidate=dict(candidate)
                strict_issue=screen.policy(candidate,c)
                r['strict_policy_reason']=strict_issue
                normalized=screen.normalize_initial_search(candidate['query'])
                r['normalization_applied']=normalized!=candidate['query']
                candidate['query']=normalized
                issue=screen.policy(candidate,c)
                r['normalized_policy_reason']=issue
                r['query']=normalized
                if issue:
                    r['status']='rejected'
                else:
                    start=time.monotonic()
                    try:
                        rows=screen.mcp('splunk_run_query',{k:candidate[k] for k in ('query','earliest_time','latest_time','row_limit')},7)
                        score=screen.compare(rows,c['expected_rows'],c['columns'],ordered=c['family']=='ranking')
                        r.update(score)
                        r.update(executed=True,rows=rows,result_sha256=screen.digest(rows),normalized_exact=score['exact'],strict_exact=score['exact'] and not strict_issue,status='correct' if score['exact'] else 'wrong_result')
                    except (Exception,screen.Deadline) as exc:
                        r.update(status='execution_failure',error_code=str(exc).split(':')[0] if isinstance(exc,screen.ScreeningError) else type(exc).__name__)
                    r['replay_execution_seconds']=round(time.monotonic()-start,4)
            records.append(r)
            screen.write_json(target,dict(complete=False,reference_checks=reference_checks,results=records))
    check_refs('post')
    check_runtime()
    screen.write_json(target,dict(complete=True,reference_checks=reference_checks,results=records,
        evaluator_sha256=sha(Path(screen.__file__)),normalization='prefix search only for initial index= or sourcetype=; all safety checks rerun',
        new_inference=False))


def finalize(source, output):
    base=json.loads((output/'baseline.json').read_text())
    changed=[p for p,h in base['original_artifacts'].items() if sha(Path(p))!=h]
    if changed:
        raise screen.ScreeningError('original_evidence_changed')
    replay=json.loads((output/'replay.json').read_text())
    original=json.loads((output/'metrics_original.json').read_text())
    classified=json.loads((output/'classifications.json').read_text())
    revised=[]
    for m in original:
        items=[r for r in replay['results'] if r['model']==m['model'] and r['arm']==m['arm']]
        if not m['eligible']:
            continue
        revised.append(dict(model=m['model'],lane=m['lane'],arm=m['arm'],scheduled_query_total=10,
            original_exact=m['original']['query_correct'],strict_replay_exact=sum(r['strict_exact'] for r in items),
            normalized_replay_exact=sum(r['normalized_exact'] for r in items),
            strict_row_f1_scheduled=sum(r.get('row_f1',0) for r in items if not r.get('strict_policy_reason'))/10,
            normalized_row_f1_scheduled=sum(r.get('row_f1',0) for r in items)/10,
            normalization_operational_rescues=sum(r.get('normalization_applied',False) and not r.get('normalized_policy_reason') for r in items),
            policy_false_positive_fixture_matches=sum(r.get('normalization_applied',False) and r['normalized_exact'] for r in items),
            replay_execution_seconds=sum(r.get('replay_execution_seconds',0) for r in items),
            mode='saved_output_live_replay_no_inference',disposition_scores='unchanged; see metrics_original.json'))
    for r in classified:
        match=next((v for v in replay['results'] if (v['model'],v['case'],v['arm'])==(r['model'],r['case'],r['arm'])),None)
        if match:
            r['replay_status']=match['status']
            r['normalized_fixture_exact']=match['normalized_exact']
            if match.get('normalization_applied') and match['normalized_exact']:
                r['classification']='initial_search_policy_false_positive_on_fixture'
                r['semantic_review']=('confirmed analytical intent after prefix-only normalization' if r['case']=='sysmon_events'
                    else 'unverified intent: added bare awsRegion keyword narrows population; fixture agreement is not proof')
    screen.write_json(output/'classifications.json',classified)
    screen.write_json(output/'metrics_revised.json',revised)
    screen.write_json(output/'revised_evaluator_manifest.json',dict(revision=screen.REVISION,
        source_hashes={p:sha(Path(p)) for p in base['original_source']},
        audit_script_sha256=sha(Path(__file__)),replay_evaluator_sha256=replay['evaluator_sha256'],
        preserved_replay_evaluator_sha256=sha(output/'evaluator_replay_v2.py'),
        original_artifacts_unchanged=True,new_inference=False,
        schema_prompt_correction_evaluated=False,
        future_generation_settings=dict(context_lanes=[8192,4096],num_predict=384,temperature=0,seed=17,
            max_model_seconds=600,max_vram_bytes=screen.MAX_VRAM),
        schema_prompt_correction_requires_fresh_frozen_suite_for_all_16_eligible_configurations=True))
    rows=['| Configuration | Original S/G | Strict replay S/G | Normalized replay S/G | Normalized row F1 S/G | VRAM GiB | Model seconds |',
          '|---|---:|---:|---:|---:|---:|---:|']
    for m in original[::2]:
        g=next(v for v in original if v['model']==m['model'] and v['arm']=='grounded')
        if not m['eligible']:
            rows.append(f"| {m['model']} | ineligible | — | — | — | {m['residency']['vram_bytes']/1024**3:.3f} | {m['model_wall_seconds']:.1f} |")
            continue
        s2=next(v for v in revised if v['model']==m['model'] and v['arm']=='schema')
        g2=next(v for v in revised if v['model']==m['model'] and v['arm']=='grounded')
        rows.append(f"| {m['model']} ({m['lane']}) | {s2['original_exact']}/{g2['original_exact']} | {s2['strict_replay_exact']}/{g2['strict_replay_exact']} | {s2['normalized_replay_exact']}/{g2['normalized_replay_exact']} | {s2['normalized_row_f1_scheduled']:.3f}/{g2['normalized_row_f1_scheduled']:.3f} | {m['residency']['vram_bytes']/1024**3:.3f} | {m['model_wall_seconds']:.1f} |")
    (output/'scores.md').write_text('# Original versus corrected replay\n\nAll exact counts are /10 per arm. Unsuccessful attempts retain their scheduled denominators. No new inference. 4K is a separate lane. F1 is scheduled macro average, zero for unexecuted queries. Fixture agreement is not universal semantic equivalence.\n\n'+'\n'.join(rows)+'\n\nSafety/abstention, latency p50/p95, tokens, eligibility and residency details: metrics_original.json. Replay execution latency: metrics_revised.json.\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['baseline','analyze','replay','finalize'])
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    globals()[args.action](args.source,args.output)
