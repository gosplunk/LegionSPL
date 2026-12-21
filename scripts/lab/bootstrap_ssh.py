#!/usr/bin/env python3
"""Run in Joe's terminal: hidden password entry; existing host trust required."""
import argparse, getpass, os, pathlib, shlex, subprocess
import paramiko

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--host', choices=['192.0.2.135', '192.0.2.246', '192.0.2.122'], required=True)
p.add_argument('--user', choices=['operator', 'root', 'devbot'], required=True)
a = p.parse_args()
root = pathlib.Path('/home/operator/.local/state/legion-orchestrator/ssh')
root.mkdir(mode=0o700, parents=True, exist_ok=True)
key = root / ('id_ed25519_' + a.host.rsplit('.', 1)[1])
if not key.exists():
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'legion-orchestrator-' + a.host, '-f', str(key)], check=True)
client = paramiko.SSHClient()
client.load_host_keys('/home/operator/.ssh/known_hosts')
client.set_missing_host_key_policy(paramiko.RejectPolicy())
password = getpass.getpass(a.user + '@' + a.host + ' password (hidden): ')
try:
    client.connect(a.host, username=a.user, password=password, look_for_keys=False, allow_agent=False, timeout=8, auth_timeout=12)
finally:
    password = None
line = 'no-agent-forwarding,no-port-forwarding,no-X11-forwarding ' + key.with_suffix('.pub').read_text().strip()
cmd = 'umask 077; mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys; grep -qxF -- ' + shlex.quote(line) + ' ~/.ssh/authorized_keys || printf "%s\\n" ' + shlex.quote(line) + ' >> ~/.ssh/authorized_keys'
_, stdout, stderr = client.exec_command(cmd, timeout=12)
if stdout.channel.recv_exit_status() != 0:
    raise SystemExit('Public key installation failed; inspect account filesystem permissions locally.')
_, stdout, _ = client.exec_command('hostname; id -un', timeout=8)
print(stdout.read().decode().strip())
client.close()
(root / ('account_' + a.host.rsplit('.', 1)[1])).write_text(a.user + '\n')
os.chmod(root / ('account_' + a.host.rsplit('.', 1)[1]), 0o600)
subprocess.run(['ssh-keygen', '-lf', str(key.with_suffix('.pub'))], check=True)
subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ForwardAgent=no', '-o', 'IdentitiesOnly=yes', '-o', 'UserKnownHostsFile=/home/operator/.ssh/known_hosts', '-i', str(key), a.user + '@' + a.host, 'hostname; id -un'], check=True)
print('READY: dedicated key installed and noninteractive identity verified.')
