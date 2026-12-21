#!/usr/bin/env python3
"""Root-only, fixed-host installation. Not exposed in sudoers or the web API."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time

SOURCE = Path('/home/operator/LegionSPL-training-studio')
DEST = Path('/usr/local/libexec/legionspl-codex-worker')
STATE = Path('/var/lib/legionspl-codex-worker')
LAUNCHER = Path('/usr/local/sbin/legionspl-codex-worker')
SUDOERS = Path('/etc/sudoers.d/legionspl-codex-worker')
OPERATIONS = ('health', 'check-sandbox', 'observe', 'prepare', 'start', 'status', 'cancel', 'resume',
              'file', 'ack', 'reconcile', 'prelaunch_failure', 'recoverable_results')


def main():
    if os.geteuid() != 0 or socket.gethostname() != 'legion-host':
        raise SystemExit('Install only as root on legion-host')
    os.umask(0o077)
    with Path('/run/legionspl-codex-install.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # Do not touch either Sovereign launcher or its sudoers configuration.
        protected = [Path('/usr/local/sbin/sovereign-p9-worker'), Path('/etc/sudoers.d/sovereign-p9-worker')]
        before = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in protected}
        account_file = Path('/home/operator/.local/state/legion-orchestrator/ssh/account_247')
        account = account_file.read_text().strip() if account_file.exists() else 'operator'
        if account != 'operator':
            raise SystemExit('Host-side service account changed; reconcile its dedicated sudo rule first')
        files = {p.name: p.read_bytes() for p in (SOURCE / 'private_workers/legion_codex_v1').glob('*.py')}
        for name in ('agent.py', 'protocol.py', 'campaign_agent.py', 'campaign_protocol.py'):
            files[name] = (SOURCE / 'private_workers/codex_review_v1' / name).read_bytes()
        for src, name in [('review_agent.py', 'school_agent.py'), ('review_protocol.py', 'review_protocol.py'),
                          ('review_evidence.py', 'review_evidence.py'), ('review_outcome.py', 'review_outcome.py'),
                          ('legacy_citation_audits.json', 'legacy_citation_audits.json')]:
            files[name] = (SOURCE / 'private_workers/school_v1' / src).read_bytes()
        bound = [SOURCE, SOURCE / '.git', Path('/home/operator/LegionSPL-training-private'),
                 Path('/home/operator/LegionSPL-training-private/.git'),
                 Path('/home/operator/LegionSPL-training-private/.git/worktrees'),
                 Path('/home/operator/LegionSPL-training-private/.git/worktrees/LegionSPL-training-studio')]
        if any(p.is_symlink() or p.stat().st_uid != 0 or p.stat().st_mode & 0o022 for p in bound):
            raise SystemExit('Fixed checkout/worktree metadata must remain root-owned and not writable by operator')
        files['host.json'] = json.dumps({str(p): [p.stat().st_dev, p.stat().st_ino] for p in bound}, sort_keys=True).encode()
        manifest = {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}
        identity = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
        package = DEST / ('v1-' + identity[:16])
        DEST.mkdir(parents=True, exist_ok=True, mode=0o755)
        DEST.chmod(0o755)
        package.mkdir(mode=0o755, exist_ok=True)
        for name, raw in {**files, 'package.json': json.dumps(manifest, sort_keys=True, indent=2).encode()}.items():
            p = package / name
            if p.exists() and p.read_bytes() != raw:
                raise SystemExit('Immutable package differs')
            p.write_bytes(raw)
            os.chown(p, 0, 0)
            p.chmod(0o644)
        STATE.mkdir(mode=0o700, exist_ok=True)
        os.chown(STATE, 0, 0)
        STATE.chmod(0o700)
        for name in ('tmp', 'school-jobs', 'campaign-jobs', 'runs', 'rollback'):
            (STATE / name).mkdir(mode=0o700, exist_ok=True)
        rollback = STATE / 'rollback' / str(time.time_ns())
        rollback.mkdir(mode=0o700)
        for path, label in ((LAUNCHER, 'launcher'), (SUDOERS, 'sudoers')):
            if path.exists():
                shutil.copy2(path, rollback / label)
            else:(rollback / (label + '.absent')).touch()
        wrapper = '#!/bin/sh\n# Root-owned fixed Legion boundary. No caller-supplied code or flags.\nexec /usr/bin/python3 -I ' + str(package / 'worker.py') + ' "$@"\n'
        staged = STATE / 'launcher-install'
        staged.write_text(wrapper)
        staged.chmod(0o755)
        checksum = hashlib.sha256(wrapper.encode()).hexdigest()
        rules = '# Dedicated LegionSPL only. No raw Codex/shell access; Sovereign Ark rules unchanged.\n'
        rules += 'operator legion-host = (root) NOPASSWD: NOSETENV: ' + ', \\\n    '.join('sha256:' + checksum + ' ' + str(LAUNCHER) + ' ' + op for op in OPERATIONS) + '\n'
        proposed = STATE / 'sudoers-install'
        proposed.write_text(rules)
        proposed.chmod(0o440)
        subprocess.run(['/usr/sbin/visudo', '-cf', str(proposed)], check=True, capture_output=True)
        # Files are on different mount points; install staged copies in each final
        # root-owned directory, then atomically replace each file.
        for src, dest, mode in ((staged, LAUNCHER, 0o755), (proposed, SUDOERS, 0o440)):
            temp = dest.with_name(dest.name + '.install')
            shutil.copyfile(src, temp)
            os.chown(temp, 0, 0)
            temp.chmod(mode)
            temp.replace(dest)
        subprocess.run(['/usr/sbin/visudo', '-c'], check=True, capture_output=True)
        assert before == {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in protected}
        (STATE / 'health.json').unlink(missing_ok=True)
        receipt = {'installed_at': time.time(), 'launcher': str(LAUNCHER), 'launcher_sha256': checksum,
                   'package': str(package), 'package_sha256': identity, 'sudoers': str(SUDOERS),
                   'sudoers_sha256': hashlib.sha256(SUDOERS.read_bytes()).hexdigest(), 'account': account,
                   'rollback': str(rollback), 'protected_hashes': before, 'provider_jobs': 0}
        (STATE / 'installation.json').write_text(json.dumps(receipt, indent=2))
        print(json.dumps(receipt, indent=2))


if __name__ == '__main__':
    main()
