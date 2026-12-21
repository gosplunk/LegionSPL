"""Read-only native-worker evidence and GPU inventory. Run in its existing venv."""
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import subprocess
import time

ROOT = Path('/home/operator/legionspl-amd-worker')
REVISION = 'e459acceac81e5fe67c07d9cfc72329a332e7eb1'


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def gpu_clients():
    clients = []
    for proc in Path('/proc').glob('[0-9]*'):
        try:
            devices = set()
            for fd in (proc / 'fd').iterdir():
                try:
                    target = os.readlink(fd)
                except OSError:
                    continue
                if target == '/dev/kfd' or target.startswith('/dev/dri/render'):
                    devices.add(target)
            if devices:
                clients.append({'pid': int(proc.name), 'process': (proc / 'comm').read_text().strip(),
                                'devices': sorted(devices)})
        except (OSError, PermissionError):
            continue
    return clients


def run():
    identity = json.loads((ROOT / 'evidence/MODEL_SOURCE_IDENTITY.json').read_text())
    assert identity['model'] == 'ibm-granite/granite-4.2-3b' and identity['revision'] == REVISION
    snapshot = ROOT / 'base/models--ibm-granite--granite-4.2-3b/snapshots' / REVISION
    files = []
    for entry in identity['files']:
        path = snapshot / entry['filename']
        observed = sha(path)
        assert observed == entry['sha256'] and path.stat().st_size == entry['size'], 'Pinned source differs'
        files.append({'name': entry['filename'], 'size': path.stat().st_size, 'sha256': observed})
    protected = {}
    for name in ('evidence/WORKER_RESULT.json', 'evidence/WORKER_RESULT.md', 'evidence/FUNCTIONAL_SMOKE.json',
                 'evidence/CAPACITY_SMOKE.json', 'evidence/frozen_nf4_backbone.json', 'evidence/FINAL_INTEGRITY.json',
                 'code/qualified_training.py', 'code/capacity_smoke.py', 'code/run_smoke.py', 'code/runtime_v2.py',
                 'smoke/RECIPE.json', 'curriculum_profiles/granite42-short512-v1.0.1/loader.py',
                 'curriculum_profiles/granite42-short512-v1.0.1/profile.json',
                 'curriculum_profiles/granite42-short512-v1.0.1/receipts/lab_7bfac4ac92a751e6eca0bf6356ee3755.json'):
        protected[name] = sha(ROOT / name)
    for name in ('evidence/parent1121/adapter_model.safetensors', 'parent/adapter_model.safetensors'):
        path = ROOT / name
        if path.is_file():
            protected[name] = sha(path)
    site = Path(importlib.metadata.distribution('bitsandbytes').locate_file(''))
    sources = {name: sha(site / name) for name in (
        'bitsandbytes/functional.py', 'bitsandbytes/nn/modules.py', 'bitsandbytes/utils.py',
        'bitsandbytes/backends/cuda/ops.py', 'bitsandbytes/backends/default/ops.py',
        'bitsandbytes/backends/triton/ops.py', 'peft/utils/other.py',
        'transformers/quantizers/quantizer_bnb_4bit.py')}
    gpu = subprocess.run(['/opt/rocm/bin/rocm-smi', '--showproductname', '--showuniqueid', '--showpids',
                          '--showpidgpus', '--showuse', '--showmeminfo', 'vram', '--json'],
                         capture_output=True, text=True, timeout=15)
    samples = []
    for _ in range(5):
        for node in Path('/sys/class/drm').glob('card*/device'):
            if (node / 'mem_info_vram_total').exists():
                samples.append({'at': time.time(), 'device': str(node.resolve()),
                                **{key: (node / key).read_text().strip() for key in
                                   ('vendor', 'device', 'mem_info_vram_total', 'mem_info_vram_used', 'gpu_busy_percent')}})
        time.sleep(.5)
    return {'at': time.time(), 'hostname': os.uname().nodename, 'model_files': files,
            'protected_hashes': protected, 'package_sources': sources,
            'package_versions': {name: importlib.metadata.version(name) for name in
                                 ('torch', 'bitsandbytes', 'transformers', 'peft', 'accelerate',
                                  'safetensors', 'huggingface_hub', 'tokenizers')},
            'rocm_smi': {'code': gpu.returncode, 'stdout': gpu.stdout, 'stderr': gpu.stderr},
            'gpu_device_clients': gpu_clients(), 'gpu_samples': samples}


if __name__ == '__main__':
    print(json.dumps(run(), allow_nan=False))
