"""SSH transport from the container, using controller-only keys and pinned trust."""
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess

SSH_ROOT = Path('/home/operator/.local/state/legion-orchestrator/ssh')
TARGETS = {
    'legion': ('247', 'operator'), 'curriculum': ('49', 'operator'),
    'rpi3': ('135', 'root'), 'rpi2': ('246', 'root'), 'splunk': ('122', 'root'),
    'granite-amd': ('141', 'operator'),
}


class AccessBlocked(Exception):
    def __init__(self, state, code):
        self.state, self.code = state, code
        super().__init__(code)


def ssh_arguments(target):
    if target not in TARGETS:
        raise ValueError('No registered SSH route')
    suffix, user = TARGETS[target]
    account = SSH_ROOT / ('account_' + suffix)
    try:
        if account.exists():
            user = account.read_text().strip()
        key = SSH_ROOT / ('id_ed25519_' + suffix)
        present = key.is_file()
    except PermissionError:
        raise AccessBlocked('authentication_blocked', 'SSH_KEY_STORAGE_UNREADABLE') from None
    if user not in {'operator', 'root', 'devbot'}:
        raise ValueError('Unregistered account')
    if not present:
        raise AccessBlocked('authentication_blocked', 'SSH_KEY_NOT_BOOTSTRAPPED')
    return ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'ForwardAgent=no',
            '-o', 'ConnectionAttempts=1', '-o', 'ConnectTimeout=5',
            '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2',
            '-o', 'UserKnownHostsFile=' + str(SSH_ROOT / 'known_hosts'),
            '-i', str(key), user + '@192.0.2.' + suffix]


def execute(target, argv, *, input_data=None, timeout=45, max_bytes=2 * 1024 * 1024):
    # argv comes only from compiled adapters. No request/scenario/model command field.
    args = ssh_arguments(target) + [shlex.join(argv)]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as process:
        try:
            out, err = process.communicate(input_data, timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            raise AccessBlocked('offline', 'REMOTE_TIMEOUT') from None
    if len(out) > max_bytes or len(err) > 65536:
        raise AccessBlocked('contract_mismatch', 'REMOTE_OUTPUT_BOUND')
    if process.returncode:
        if b'HOST IDENTIFICATION HAS CHANGED' in err or b'Host key verification failed' in err:
            raise AccessBlocked('authentication_blocked', 'SSH_HOST_IDENTITY_REJECTED')
        if b'Permission denied' in err:
            raise AccessBlocked('authentication_blocked', 'SSH_ACCOUNT_DENIED')
        if process.returncode == 255:
            raise AccessBlocked('offline', 'SSH_UNREACHABLE')
        raise AccessBlocked('contract_mismatch', 'REMOTE_OPERATION_FAILED')
    return out


def python(target, code, *, payload=None, timeout=45):
    # Keep large compiled adapters out of the SSH command request. The selected
    # adapter is trusted controller source; no UI/model/scenario code is accepted.
    loader = ('import sys,json,io; p=json.load(sys.stdin); '
              'sys.stdin=io.StringIO(json.dumps(p["payload"])); '
              'exec(compile(p["code"],"<legion-controller-adapter>","exec"),'
              '{"__name__":"__main__"})')
    raw = execute(target, ['timeout', str(max(1, timeout - 3)), 'python3', '-c', loader],
                  input_data=json.dumps({'code':code,'payload':payload}).encode(),
                  timeout=timeout)
    try:
        return json.loads(raw)
    except ValueError:
        raise AccessBlocked('contract_mismatch', 'REMOTE_JSON_CONTRACT') from None


IDENTITY = r'''
import json,os,socket,platform,shutil,subprocess
from pathlib import Path
paths={'legion-host':'/home/operator/LegionSPL-lab-orchestrator','piai1':'/home/operator/src/LegionSPL-curriculum-forwarding','rpi3':'/root/synthetic_splunk_lab_v1','rpi2':'/mnt/spljudge','splunkSPLUNK':'/home/devbot/legion-companion-build-20261026','nixgamer':'/home/operator/legionspl-amd-worker'}
name=socket.gethostname();path=paths.get(name,'/')
def run(args):
 try:return subprocess.run(args,capture_output=True,text=True,timeout=5).stdout.strip()[:1000]
 except Exception:return 'UNVERIFIED'
disk=shutil.disk_usage(path if Path(path).exists() else '/')
print(json.dumps({'hostname':name,'account':run(['id','-un']),'os':platform.platform(),'architecture':platform.machine(),'cpu_count':os.cpu_count(),'load':list(os.getloadavg()),'memory':{l.split(':')[0]:l.split(':')[1].strip() for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith(('MemTotal:','MemAvailable:'))},'disk_free':disk.free,'disk_total':disk.total,'source_path':path,'source_revision':run(['git','-C',path,'rev-parse','HEAD']),'source_branch':run(['git','-C',path,'branch','--show-current']),'source_dirty':bool(run(['git','-C',path,'status','--porcelain']))}))
'''
