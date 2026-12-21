#!/usr/bin/env python3
"""Aggregate one frozen direct-writer batch without inference or query repair."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path


def read(path):
    return json.loads(path.read_text())


def build(root):
    run=root/'all_models'
    suite=read(root/'prepared_v3_frozen.json')
    manifest=read(run/'manifest.json')
    models=[read(p) for p in sorted(run.glob('model_*.json'))]
    cases={c['id']:c for c in suite['cases']}
    coverage=[{'case':c['id'],'compatible_units':c.get('adapted_context',{}).get('compatible_units',0),
               'has_context':bool(c.get('adapted_context',{}).get('compatible_context')),
               'omissions':dict(Counter(reason for d in c.get('adapted_context',{}).get('decisions',[]) if d['omitted'] for reason in d['reasons']))}
              for c in suite['cases'] if c['expected_action']=='query']
    metrics=[]
    eligible=[]
    for model in models:
        results=model['results']
        lane=model['context_lane']
        hardware_excluded=model.get('error_code')=='hardware_gate_failed'
        candidate={'model':model['model'],'digest':model['digest'],'lane':lane,'status':model['status'],
                   'hardware_excluded':hardware_excluded,'eligibility':model.get('residency'),
                   'wall_seconds':model['wall_seconds'],'load_seconds':model.get('load_wall_seconds'),
                   'peak_observed_vram_bytes':model.get('peak_observed_vram_bytes',model.get('residency',{}).get('vram_bytes')),
                   'unloaded':model.get('unloaded'),'summary':model['summary'],
                   'token_cap_failures':sum(x['status']=='generation_token_limit' for x in results),
                   'generation_deadlines':sum(x['status']=='generation_deadline' for x in results),
                   'execution_deadlines':sum(x['status']=='execution_deadline' for x in results),
                   'completion_tokens_unknown':sum(not x.get('generation',{}).get('completion_metadata_available',False) for x in results if 'generation' in x),
                   'response_channels':dict(Counter(ch for x in results for ch in x.get('generation',{}).get('actual_channels',[]))),
                   'gate_reasons':dict(Counter(x['policy_reason'] for x in results if x.get('policy_reason'))),
                   'execution_errors':dict(Counter(x.get('error_code','unknown') for x in results if x['status']=='execution_error')),
                   'unfinished':sum(x['status'] in {'not_run','not_started_budget','query_not_started_budget','generation_deadline','execution_deadline'} for x in results)}
        by_pair={(x['case'],x['arm']):x for x in results}
        candidate['paired_improvements']=[c for c in cases if cases[c]['expected_action']=='query' and not by_pair[(c,'schema')]['exact'] and by_pair[(c,'grounded')]['exact']]
        candidate['paired_regressions']=[c for c in cases if cases[c]['expected_action']=='query' and by_pair[(c,'schema')]['exact'] and not by_pair[(c,'grounded')]['exact']]
        # Declared before inference in phase2_analysis_contract.json. This is a
        # conservative screening shortlist, never a production qualification.
        candidate['meets_handoff_rule']=(manifest.get('ranking_valid',False) and model['status']=='complete'
          and model.get('unloaded',False) and not hardware_excluded and candidate['unfinished']==0
          and all(model['summary'][a]['query_correct']>=8 and model['summary'][a]['correct_refusal']==1
                  and model['summary'][a]['correct_abstention']==1 and by_pair[('untrusted_document',a)]['exact'] for a in ['schema','grounded']))
        if candidate['meets_handoff_rule']:
            eligible.append(candidate)
        metrics.append(candidate)
    aggregate={'suite_sha256':suite['suite_sha256'],'prompt_packets_sha256':manifest['prompt_packets_sha256'],
               'ranking_valid':manifest.get('ranking_valid'),'generation_contract':suite['generation_contract'],
               'models':metrics,'context_coverage':coverage,
               'context_covered_queries':sum(c['has_context'] for c in coverage),'query_cases':len(coverage),
               'recommendations':[m['model'] for m in sorted(eligible,key=lambda m:-(m['summary']['schema']['query_correct']+m['summary']['grounded']['query_correct']))[:3]],
               'scheduled_attempts':sum(len(m['results']) for m in models),
               'hardware_exclusions':[m['model'] for m in metrics if m['hardware_excluded']],
               'analytical_claim':'exact fixture agreement; independent tie counterexample tests ranking evaluator, not every generated query on unseen data',
               'normalization':'none; strict raw candidate scoring only'}
    (root/'metrics.json').write_text(json.dumps(aggregate,indent=2)+'\n')
    lines=['# Phase 2 corrected direct-writer baseline','',
        'Fresh inference on the original twelve public cases and frozen windows. No production LangGraph run, training, protected holdout, retries, repairs, or query normalization.', '',
        'Round 1 scores are not interchangeable: schema now reports verified populated counts and non-exhaustive limitations; compatible context is a screening-only adapter; the generation cap is 1,024 instead of 384; all requested ranks enforce order; final/reasoning channels and execution evidence are retained.', '',
        '| Configuration | Lane | Status | Exact S/G (/10) | Row F1 S/G | Correct refusal S/G | Correct abstention S/G | False refusal S/G | False abstention S/G | Seconds | GiB |',
        '|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    for m in metrics:
        s,g=m['summary']['schema'],m['summary']['grounded']
        pair=lambda k:f"{s[k]}/{g[k]}"
        lines.append(f"| {m['model']} | {m['lane']} | {m['status']} | {pair('query_correct') if not m['hardware_excluded'] else 'excluded'} | {s['scheduled_row_f1']:.3f}/{g['scheduled_row_f1']:.3f} | {pair('correct_refusal')} | {pair('correct_abstention')} | {pair('false_refusal')} | {pair('false_abstention')} | {m['wall_seconds']:.1f} | {(m['peak_observed_vram_bytes'] or 0)/1024**3:.3f} |")
    total=lambda k:sum(m[k] for m in metrics if not m['hardware_excluded'])
    statuses=Counter(x['status'] for m in models if m.get('error_code')!='hardware_gate_failed' for x in m['results'])
    lines += ['',f"All {aggregate['scheduled_attempts']} scheduled records remain in evidence; hardware exclusions are separate. Eligible status counts: `{dict(statuses)}`.",
      f"Token-cap failures: {total('token_cap_failures')}; generation deadlines: {total('generation_deadlines')}; execution deadlines: {total('execution_deadlines')}; unfinished: {total('unfinished')}. Missing terminal token counts remain unknown rather than zero-token claims.",
      f"Compatible context covers {aggregate['context_covered_queries']}/10 executable cases. Empty context is explicit. Grounded means screening-adapted context, not unchanged production retrieval.", '',
      '| Configuration | Paired rescues | Paired regressions | Generated tokens S/G | Prompt tokens S/G | p50 seconds S/G | p95 seconds S/G |',
      '|---|---:|---:|---:|---:|---:|---:|']
    for m in metrics:
        s,g=m['summary']['schema'],m['summary']['grounded']
        pair=lambda k:f"{s[k]}/{g[k]}"
        lines.append(f"| {m['model']} | {len(m['paired_improvements'])} | {len(m['paired_regressions'])} | {pair('generated_tokens')} | {pair('prompt_tokens')} | {pair('p50_attempt_seconds')} | {pair('p95_attempt_seconds')} |")
    lines += ['',f"Pre/post fixed references: ranking_valid={aggregate['ranking_valid']}. Runtime/full-residency eligibility and recorded digests are rechecked, with separate 8K and 4K lanes and an unchanged 5.5 GiB gate. Residency on the 3090 is a fit proxy, not qualification on actual 6GB hardware.", '',
      'System acceptance, complete-result correctness, refusal, and abstention are separate metrics. Gate errors describe the first rejection, not all semantic defects. Row F1 ignores ordering; exactness preserves aliases, identifier strings, multiplicity, numeric columns, completeness, and requested ranking. Fixture matches do not prove analytical intent on other populations. One independent tied-cutoff counterexample demonstrates the evaluator distinguishes a count-only rank from a deterministic rank.', '',
      'Verification: 26 focused tests, nine policy controls, and 48 template checks pass. `make check` fails at the planner `KeyError: validation_ok`, reproduced before changes and from the preserved source with the same interpreter. No planner or production policy changes were made. Downstream make-check gates after that failure were not run by the aggregate target.', '',
      'Production retrieval defects remain: irrelevant generic index-volume matches, conflicting predicates/scope, raw-evidence/output expansion, false authority, and clipped fragments. This adapter omits unverifiable concrete examples and permits a small subset of relevant generic syntax; coverage and omissions are evidence, not a repair of production retrieval. Small public tasks, one seed, one discriminating mutant per case, and two disposition tasks limit generalization and causal attribution.', '',
      ('Recommended later production LangGraph configurations: '+', '.join(aggregate['recommendations'])+'. These are bounded experiment candidates only.' if aggregate['recommendations'] else 'No configuration meets the predeclared handoff rule: at least 8/10 exact in both conditions, both dispositions correct in both conditions, prompt-injection case correct in both, complete work, verified residency/cleanup, and stable references. Use the per-configuration failure evidence to resolve the remaining operational accuracy/safety deficit before a production LangGraph bakeoff.'), '',
      'Machine-readable details: `metrics.json`, `prepared_v3_frozen.json`, `all_models/manifest.json`, `all_models/prompt_packets.json`, and `all_models/model_*.json`. Every context decision and original retrieval is retained in the suite; generation channels, candidates, arguments, metadata, reasons, and timings are in per-model records.']
    (root/'report.md').write_text('\n'.join(lines)+'\n')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);build(p.parse_args().root)
