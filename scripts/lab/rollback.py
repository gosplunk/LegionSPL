#!/usr/bin/env python3
"""Check retained central-lab rollback; --apply requires an idle deployment and admin session file."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import docker_deploy as deploy

CURRENT = '795d2a013f42fe11a8c0dda4e7213a76b7661198'
TARGET = 'f8552b8df2fcaaf3995772cd0c5476f817b50c50'
TARGET_IMAGE = 'sha256:c0c0dd77d5c7b83052c6b6b5045c8c5b035ef26d1c4fa4521913f04e6731bc77'
PRIVATE = Path('/home/operator/.local/state/legion-orchestrator/qa-private')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--apply', action='store_true')
    p.add_argument('--admin-cookie-file', type=Path)
    args = p.parse_args()
    image = deploy.verify_image(deploy.SourceIdentity(TARGET, TARGET))
    if image != TARGET_IMAGE:
        raise RuntimeError('Retained rollback image differs')
    checks = json.loads((PRIVATE / 'backup-hashes.json').read_text())
    if not all(hashlib.sha256((PRIVATE / name).read_bytes()).hexdigest() == pin for name, pin in checks.items()):
        raise RuntimeError('Protected rollback backup differs')
    subprocess.run(['git', 'cat-file', '-e', TARGET + '^{commit}'], cwd=ROOT, check=True)
    report = {'mode': 'read-only rollback readiness', 'source': TARGET, 'image': image,
              'protected_backups_verified': True, 'state_policy': 'preserve current volumes; no database restore',
              'physical_rollback_executed': False, 'apply_requires': 'idle deployment, normal admin session file, unchanged current image, deployment lock'}
    if not args.apply:
        print(json.dumps(report, indent=2)); return
    if not args.admin_cookie_file or args.admin_cookie_file.is_symlink() or (args.admin_cookie_file.stat().st_mode & 0o777) != 0o600:
        raise RuntimeError('Protected normal administrator session file required')
    with open('/tmp/legion-ui-deploy.lock', 'r') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = deploy._inspect('container', 'agtsmith-ui-deploy')
        if current['Config']['Labels'].get(deploy.REVISION_LABEL) != CURRENT:
            raise RuntimeError('Deployment ownership changed; reconcile before rollback')
        query = "SELECT count(*) FROM investigation_request_checkpoints WHERE status='running' AND updated_at>extract(epoch from now())-3600;SELECT count(*) FROM case_operations WHERE status IN ('queued','running');"
        if subprocess.check_output(['docker','exec','agtsmith-case-db','psql','-U','agtsmith','-d','agtsmith','-Atc',query],text=True).split() != ['0','0']:
            raise RuntimeError('Active Investigation work; defer rollback')
        cookie = args.admin_cookie_file.read_text().strip()
        for path in ['/api/lab/status', '/api/ops/inference-nodes']:
            req = urllib.request.Request('http://127.0.0.1:8787' + path, headers={'Cookie': cookie})
            with urllib.request.urlopen(req, timeout=5) as response: data = json.load(response)
            if path.endswith('status'):
                if any(j['state'] in {'queued','running','paused','needs_reconciliation'} for j in data['jobs']):
                    raise RuntimeError('Unresolved operational work; defer rollback')
            elif data.get('tasks', {}).get('active', []):
                raise RuntimeError('Active inference; defer rollback')
        # Preserve service credentials in memory; never write or print them.
        env = deploy.SourceIdentity(TARGET, TARGET).environment()
        oldenv = dict(v.split('=', 1) for v in current['Config']['Env'])
        for key in ['MODEL_LAB_URL','MODEL_LAB_TOKEN','AGTSMITH_CASE_DB_HOST','AGTSMITH_CASE_DB_PORT','AGTSMITH_CASE_DB_NAME','AGTSMITH_CASE_DB_USER','AGTSMITH_CASE_DB_PASSWORD']:
            if key in oldenv: env[key] = oldenv[key]
        subprocess.run(['docker','stop','--time','15','agtsmith-lab-worker'], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(deploy.compose_command('up','-d','--no-build','--no-deps','agtsmith-ui-deploy'),cwd=ROOT,env=env,check=True)
        deploy.verify_running(deploy.SourceIdentity(TARGET, TARGET), image)
        report.update(mode='scoped UI rollback', physical_rollback_executed=True)
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
