#!/usr/bin/env python3
"""Local-only temporary acceptance identity provisioning via the deployed account service.

No HTTP endpoint or alternate password format. Secrets travel over stdin only.
Restart the existing container after a mutation to reload its auth configuration.
"""
from __future__ import annotations
import argparse
import inspect
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess


def manage_account(service, action, username, password, role="analyst"):
    import hashlib
    import json
    import re
    if not re.fullmatch(r'legion-dev-acceptance-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{6}', username):
        raise ValueError('Only uniquely named acceptance identities are supported')
    if len(password) < 32:
        raise ValueError('Acceptance password must contain at least 32 characters')
    if role not in {"analyst", "ops", "admin"}:
        raise ValueError("Unsupported acceptance role")
    users = service._load_auth_users()
    if not users or not any(u.get('role') == 'admin' for u in users.values()):
        raise ValueError('An initialized account store with an administrator is required')
    others = {k: v for k, v in users.items() if k != username}
    fingerprint = hashlib.sha256(json.dumps(others, sort_keys=True).encode()).hexdigest()
    if action == 'create':
        if username in users:
            raise ValueError('Account already exists; no existing account was changed')
        users[username] = {'password': service._hash_password(password), 'role': role}
    elif action == 'remove':
        item = users.get(username)
        if not item or item.get('role') != role or not service._password_matches(item.get('password', ''), password):
            raise ValueError('Temporary identity ownership verification failed')
        users.pop(username)
    else:
        raise ValueError('Unsupported account operation')
    service._persist_auth_users(users)
    actual = service._load_auth_users()
    actual_others = {k: v for k, v in actual.items() if k != username}
    if hashlib.sha256(json.dumps(actual_others, sort_keys=True).encode()).hexdigest() != fingerprint:
        raise RuntimeError('Unrelated account preservation verification failed')
    if (username in actual) != (action == 'create'):
        raise RuntimeError('Account persistence verification failed')
    return {'action': action, 'username': username, 'role': role, 'other_accounts_unchanged': True,
            'reload_required': True, 'password_format': 'existing account service'}


def read_secret(path):
    if path.is_symlink():
        raise ValueError('Secret file must not be a symlink')
    st = path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600:
        raise ValueError('Secret file must be owned by the caller with mode 0600')
    return json.loads(path.read_text())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('create', 'remove'))
    p.add_argument('--username', required=True)
    p.add_argument('--role', choices=('analyst', 'ops', 'admin'), default='analyst',
                   help='Minimum role required by the acceptance journey; default analyst')
    p.add_argument('--secret-file', type=Path, required=True)
    p.add_argument('--container', default='agtsmith-ui-deploy')
    args = p.parse_args()
    path = args.secret_file.absolute()
    repo = Path(__file__).resolve().parents[1]
    if path.is_relative_to(repo) or path.parent.is_symlink():
        p.error('Secret location must be outside the repository')
    if not path.parent.is_dir() or stat.S_IMODE(path.parent.stat().st_mode) != 0o700:
        p.error('Secret parent must be an existing restricted 0700 directory')
    if args.action == 'create':
        if not re.fullmatch(r'legion-dev-acceptance-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{6}', args.username):
            p.error('Invalid temporary acceptance identity name')
        payload = {'username': args.username, 'password': secrets.token_urlsafe(48), 'role': args.role}
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(payload, f)
    payload = read_secret(path)
    if payload.get('username') != args.username:
        p.error('Secret identity does not match')
    worker = inspect.getsource(manage_account) + '''\nimport sys,json
sys.path[:0] = ['/app', '/app/scripts']
import web_ui_server as service
payload=json.load(sys.stdin)
try:
    result=manage_account(service,payload['action'],payload['username'],payload['password'],payload.get('role','analyst'))
except Exception as exc:
    print(json.dumps({'error_type':type(exc).__name__,'operation_failed':True}))
    raise SystemExit(2)
print(json.dumps(result))
'''
    result = subprocess.run(['docker', 'exec', '-i', args.container, 'python', '-c', worker],
        input=json.dumps({'action': args.action, **payload}), text=True, capture_output=True)
    if result.returncode:
        print(json.dumps({'operation_failed': True, 'secret_retained_for_recovery': True}))
        return result.returncode
    print(result.stdout.strip())
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
