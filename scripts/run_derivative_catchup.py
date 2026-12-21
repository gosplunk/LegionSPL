#!/usr/bin/env python3
"""Additive screen using the preserved v4 recorder, with one total fit/run budget."""
from __future__ import annotations

import argparse
import copy
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import sys
import time

ENDPOINT = "http://192.0.2.173:11434"
TOTAL_SECONDS = 600
CLEANUP_SECONDS = 30
ORNITH = (
    "hf.co/bartowski/Ornith-1.5-9B-GGUF:Q3_K_M",
    "hf.co/ornith-ai/Ornith-1.5-9B-GGUF:Q4_K_M",
)
METADATA_KEYS = ('details', 'capabilities', 'model_info', 'parameters', 'template', 'system', 'thinking')


def provenance_decision(candidate):
    """Record the reviewed developer separately from architecture and quantizer."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from spl_model_provenance import evaluate_provenance
    ornith = candidate['name'] in ORNITH
    source = candidate if ornith else candidate['provenance']
    record = {
        'final_developer': {'name': 'Ornith AI' if ornith else 'NVIDIA',
                            'country': 'unverified' if ornith else 'United States'},
        'base_model': source.get('base_model_ancestry'),
        'teacher_models': source.get('known_teacher_models', []),
        'quantizer': source.get('quantizer'),
        'evidence': source.get('evidence', []), 'evidence_verified': True,
        'substantive_development': True, 'unchanged_republication': False,
        'explicit_permission': ornith,
    }
    if not ornith and source.get('upstream_model') not in {
            'nvidia/OpenCodeReasoning-Nemotron-1.1-7B',
            'nvidia/OpenReasoning-Nemotron-7B', 'nvidia/OpenReasoning-Nemotron-1.5B'}:
        raise ValueError('candidate_outside_authorized_newcomer_roster')
    return evaluate_provenance(record)


def recorder(snapshot):
    path = Path(snapshot).resolve()
    if path.is_dir():
        path /= 'run_spl_screening.py'
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location('preserved_v4_screen', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def candidates(output):
    records = json.loads((Path(output) / 'inventory_reassessment.json').read_text())['records']
    selected = [{**r, 'name': r['tag']} for r in records if r['tag'] in ORNITH]
    for item in json.loads((Path(output) / 'download_results.json').read_text()):
        if item.get('status') == 'verified_download':
            selected.append({**item['tag'], 'provenance': item['verified_file'],
                             'expected_text_blob': item['verified_file']['sha256']})
    deduplicated = {}
    for item in selected:
        deduplicated.setdefault(item['digest'], item)
    return list(deduplicated.values())


def missing_results(suite, status):
    return [{'case': c['id'], 'family': c['family'], 'arm': a,
             'expected_action': c['expected_action'], 'status': status,
             'exact': False, 'executed': False}
            for c in suite['cases'] for a in ('schema', 'grounded')]


def configuration(screen, endpoint, identity, suite, output, clock=time.monotonic):
    """Start clock before any fit calls; retain all 24 scheduled denominators."""
    start = clock()
    end = start + TOTAL_SECONDS
    work_end = end - CLEANUP_SECONDS
    model = identity['name']
    probe_output = output.with_name('residency_' + output.name)
    probes = []
    owned = False
    chosen = None
    result = {'model': model, 'digest': identity['digest'], 'status': 'ineligible_or_blocked',
              'context': None, 'context_lane': 'unmeasured', 'results': [],
              'suite_sha256': suite['suite_sha256'], 'unloaded': True}

    def remaining(cleanup=False, cap=30):
        seconds = min(cap, (end if cleanup else work_end) - clock())
        if seconds <= .05:
            raise screen.Deadline()
        return seconds

    def unload():
        screen.ollama(endpoint, '/api/generate',
                      {'model': model, 'keep_alive': 0, 'stream': False},
                      remaining(cleanup=True, cap=10))
        ps = screen.ollama(endpoint, '/api/ps', seconds=remaining(cleanup=True, cap=5))
        if ps.get('models'):
            raise screen.ScreeningError('cleanup_residency_not_empty')
        return ps

    try:
        with screen.time_limit(TOTAL_SECONDS - CLEANUP_SECONDS):
            if screen.ollama(endpoint, '/api/ps', seconds=remaining(cap=5)).get('models'):
                raise screen.ScreeningError('preexisting_resident_models')
            for context in (8192, 4096):
                probe = {'context': context, 'started_seconds': round(clock() - start, 4),
                         'load_attempted': True, 'status': 'loading'}
                probe['load_request'] = {'model': model, 'stream': False, 'keep_alive': '10m',
                                         'options': {'num_ctx': context}}
                probes.append(probe)
                screen.write_json(probe_output, probes)
                owned = True
                try:
                    load_start = clock()
                    probe['load_response'] = screen.ollama(
                        endpoint, '/api/generate', probe['load_request'], remaining(cap=30))
                    probe['load_wall_seconds'] = round(clock() - load_start, 4)
                    screen.write_json(probe_output, probes)
                    probe['ps'] = screen.ollama(endpoint, '/api/ps', seconds=remaining(cap=3))
                    probe['residency'] = screen.residency(endpoint, model, context, remaining(cap=3))
                    probe['status'] = 'passing'
                    chosen = context
                except (Exception, screen.Deadline) as exc:
                    probe['status'] = 'failed'
                    probe['error_type'] = type(exc).__name__
                    if isinstance(exc, screen.ScreeningError):
                        probe['error_code'] = str(exc).split(':', 1)[0]
                        if str(exc).startswith('hardware_gate_failed:'):
                            probe['residency'] = json.loads(str(exc).split(':', 1)[1])
                finally:
                    probe['cleanup_ps'] = unload()
                    owned = False
                    probe['finished_seconds'] = round(clock() - start, 4)
                    screen.write_json(probe_output, probes)
                if chosen is not None:
                    break
            if chosen is not None:
                local_suite = copy.deepcopy(suite)
                local_suite['frozen_model_identities'].append(identity)
                seconds = remaining(cap=TOTAL_SECONDS)
                owned = True  # Recorder can be interrupted during loading.
                result = screen.run_model(endpoint, identity, chosen, local_suite, output,
                                          seconds, ('schema', 'grounded'))
            else:
                result['error_code'] = 'no_passing_residency_lane'
    except screen.Deadline:
        result['status'] = 'budget_exhausted'
    except Exception as exc:
        result['error_type'] = type(exc).__name__
        if isinstance(exc, screen.ScreeningError):
            result['error_code'] = str(exc).split(':', 1)[0]
    finally:
        # Durable recorder output may contain completed attempts after interruption.
        if output.exists() and not result['results']:
            result = json.loads(output.read_text())
        if owned:
            result['unloaded'] = False
            try:
                result['outer_cleanup_ps'] = unload()
                result['unloaded'] = True
            except (Exception, screen.Deadline) as exc:
                result['cleanup_error_type'] = type(exc).__name__
        present = {(r['case'], r['arm']) for r in result['results']}
        status = 'not_started_budget' if result['status'] == 'budget_exhausted' else 'not_run'
        result['results'] += [r for r in missing_results(suite, status)
                              if (r['case'], r['arm']) not in present]
        result.update(configuration_total_seconds=round(clock() - start, 4),
                      configuration_limit_seconds=TOTAL_SECONDS,
                      cleanup_reserve_seconds=CLEANUP_SECONDS, residency_probes=probes,
                      selected_context=chosen)
        result.setdefault('wall_seconds', result['configuration_total_seconds'])
        result['summary'] = screen.summarize(result['results'], ('schema', 'grounded'))
        screen.write_json(output, result)
    return result


def execute(args):
    screen = recorder(args.snapshot)
    root, _ = screen.runtime()
    os.chdir(root)
    suite = screen.load_suite(args.suite, args.execution_identity)
    if len(suite['cases']) != 12 or sum(c['expected_action'] == 'query' for c in suite['cases']) != 10:
        raise screen.ScreeningError('frozen_twelve_case_contract_changed')
    for case in suite['cases']:
        for arm in ('schema', 'grounded'):
            packet = screen.prompt_packet(case, arm)
            if packet not in suite['prompt_packets']:
                raise screen.ScreeningError('frozen_prompt_changed')
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    if (output / 'supplemental_manifest.json').exists():
        raise screen.ScreeningError('supplemental_run_already_started')
    lock_path = root / 'artifacts/spl_screening/runner.lock'
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        tags = screen.ollama(args.ollama, '/api/tags')['models']
        available = {i['name']: i for i in tags}
        identities = []
        for candidate in candidates(output):
            name = candidate['name']
            decision = provenance_decision(candidate)
            if not decision['eligible']:
                raise screen.ScreeningError('candidate_provenance_not_permitted')
            if available.get(name, {}).get('digest') != candidate['digest']:
                raise screen.ScreeningError('candidate_digest_changed')
            show = screen.ollama(args.ollama, '/api/show', {'model': name}, 5)
            if 'completion' not in show.get('capabilities', []):
                raise screen.ScreeningError('candidate_has_no_completion_capability')
            if not show.get('template') or not show.get('model_info', {}).get('tokenizer.ggml.model'):
                raise screen.ScreeningError('candidate_chat_tokenizer_identity_missing')
            if name not in ORNITH and show.get('model_info', {}).get('general.architecture') != 'qwen2':
                raise screen.ScreeningError('downloaded_candidate_architecture_mismatch')
            blob = candidate.get('expected_text_blob')
            if blob and 'sha256-' + blob not in show.get('modelfile', ''):
                raise screen.ScreeningError('download_lineage_changed')
            metadata = {k: show.get(k) for k in METADATA_KEYS}
            identities.append({**candidate, 'show_sha256': screen.digest(metadata),
                               'metadata': metadata, 'provenance_decision': decision,
                               'context': 'highest_passing_8192_else_4096'})
        version = screen.ollama(args.ollama, '/api/version')
        if version != suite['ollama_runtime_version']:
            raise screen.ScreeningError('frozen_ollama_runtime_changed')
        fingerprint = screen.fingerprint()
        manifest = {'created_utc': screen.stamp(), 'suite_sha256': suite['suite_sha256'],
                    'runtime_fingerprint': fingerprint, 'execution_identity': suite.get('execution_identity'),
                    'models': identities, 'scheduled_attempts': len(identities) * 24,
                    'generation_contract': suite['generation_contract'],
                    'prompt_packets_sha256': screen.digest(suite['prompt_packets']),
                    'configuration_seconds': TOTAL_SECONDS, 'cleanup_reserve_seconds': CLEANUP_SECONDS,
                    'reference_checks_outside_configuration_budget': True, 'ranking_valid': False}
        schedule = [{'model': i['name'], **r} for i in identities
                    for r in missing_results(suite, 'not_run_batch_stopped')]
        screen.write_json(output / 'supplemental_manifest.json', manifest)
        screen.write_json(output / 'schedule_records.json', schedule)
        screen.write_json(output / 'prompt_packets.json', suite['prompt_packets'])
        checks = []
        for phase in ('pre', 'post'):
            for case in suite['cases']:
                if case['expected_action'] == 'query':
                    checks.append(screen.reference_check(case, phase))
                    screen.write_json(output / 'reference_checks.json', checks)
            if phase == 'pre':
                if any(c['outcome'] != 'match' for c in checks):
                    manifest['stop_reason'] = 'reference_data_unverified'
                    break
                for index, identity in enumerate(identities):
                    if screen.fingerprint() != fingerprint:
                        manifest['stop_reason'] = 'runtime_changed_during_batch'
                        break
                    report = configuration(screen, args.ollama, identity, suite,
                                           output / f'model_{index:02d}.json')
                    lookup = {(r['case'], r['arm']): r for r in report['results']}
                    schedule = [{'model': r['model'], **lookup[(r['case'], r['arm'])]}
                                if r['model'] == identity['name'] else r for r in schedule]
                    screen.write_json(output / 'schedule_records.json', schedule)
                    screen.render_report(output)
                    if (not report.get('unloaded', True) or report.get('shared_infrastructure_failure')
                            or report.get('error_code') in {'preexisting_resident_models',
                                'ollama_has_resident_models_use_dedicated_idle_endpoint',
                                'frozen_model_metadata_changed', 'exclusive_model_residency_not_verified'}):
                        manifest['stop_reason'] = report.get('error_code', 'cleanup_or_shared_infrastructure_failure')
                        break
        manifest['finished_utc'] = screen.stamp()
        manifest['reference_drift'] = [c['case'] + ':' + c['phase'] for c in checks if c['outcome'] != 'match']
        manifest['ranking_valid'] = not manifest.get('stop_reason') and not manifest['reference_drift']
        screen.write_json(output / 'supplemental_manifest.json', manifest)
        screen.write_json(output / 'metrics.json', [json.loads(f.read_text())['summary']
                                                   for f in sorted(output.glob('model_*.json'))])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--snapshot', required=True)
    parser.add_argument('--execution-identity')
    parser.add_argument('--ollama', default=ENDPOINT)
    execute(parser.parse_args())


if __name__ == '__main__':
    main()
