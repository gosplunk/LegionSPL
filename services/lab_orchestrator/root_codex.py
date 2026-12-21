"""The sole new-execution route: root-owned Legion launcher, never operator Codex.

Historical adapters are read/publication-only. An unavailable root boundary is
an explicit blocker, never a reason to invoke another account's CLI.
"""
import json
from . import transport

LAUNCHER = '/usr/local/sbin/legionspl-codex-worker'
VERSION = 'legionspl-root-codex-v1'
HISTORICAL_ACTIONS = {'observe', 'file', 'ack', 'reconcile', 'prelaunch_failure', 'recoverable_results'}


def request(operation, **body):
    raw = transport.execute('legion', ['sudo', '-n', '-k', '--', LAUNCHER, operation],
                            input_data=json.dumps(body, ensure_ascii=False).encode(), timeout=32)
    try:
        result = json.loads(raw)
    except ValueError:
        raise transport.AccessBlocked('contract_mismatch', 'ROOT_CODEX_JSON_CONTRACT') from None
    if result.get('ok') is False:
        raise ValueError(result.get('error', 'The dedicated Legion root Codex launcher rejected this operation'))
    return result


def installed():
    value = request('health')
    if value.get('launcher_version') != VERSION or value.get('auth_owner') != 'root':
        raise ValueError('Install the pinned Legion root Codex launcher; no other account is permitted')
    return {'installed': True, 'launcher': LAUNCHER, 'health': value}


def call(mode, historical, action, **args):
    if action == 'health':
        return request('health')
    if action == 'observe':
        old = historical('observe')
        # Keep the prior controller snapshot on transport failure; do not erase
        # active root jobs by replacing it with historical-only observations.
        new = request('observe', mode=mode)
        ids = {r['run_id'] for r in old['runs']}
        if any(r['run_id'] in ids for r in new['runs']):
            raise ValueError('Duplicate historical/root review identity requires reconciliation')
        return {'runs': [*old['runs'], *new['runs']],
                'observation_errors': [*old.get('observation_errors', []), *new.get('observation_errors', [])]}
    if action in HISTORICAL_ACTIONS:
        found = request('status', mode=mode, run_id=args['run_id'])
        if found.get('not_found'):
            return historical(action, **args)
    # prepare/start/cancel/session recovery never invoke a historical executor.
    return request(action, mode=mode, **args)
