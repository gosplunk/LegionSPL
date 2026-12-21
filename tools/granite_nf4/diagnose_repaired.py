"""Load-only NF4 identity diagnostic. Never run the single-use training smoke.

Uses the original model construction and exact tensor hash contract. Captures
differences without accepting them. No parent adapter, forward, backward,
optimizer, dequantized model, generation or training is permitted.
"""
import argparse
from collections import Counter
import fcntl
import gc
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import random
import sys
import threading
import time
import traceback

try:
    from .preflight import ROOT, REVISION, gpu_clients, sha
except ImportError:
    from preflight import ROOT, REVISION, gpu_clients, sha

EXPECTED = '0d9fe46f512e72ec92af1afc4d61574db5d69308dff12b088618bfdf86da6a67'
MARGIN = 512 * 1024**2


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def identity(value):
    x = value.detach().cpu().contiguous()
    h = hashlib.sha256()
    h.update(str(x.dtype).encode())
    h.update(str(tuple(x.shape)).encode())
    h.update(x.reshape(-1).view(__import__('torch').uint8).numpy().tobytes())
    return {'sha256': h.hexdigest(), 'dtype': str(x.dtype), 'shape': list(x.shape), 'numel': x.numel()}


def group(name):
    for suffix in ('quant_state.bitsandbytes__nf4', 'nested_quant_map', 'nested_absmax', 'quant_map', 'absmax'):
        if name.endswith('.' + suffix):
            return suffix
    return 'parameter'


def compare(expected, actual):
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    changed = [name for name in sorted(set(expected) & set(actual)) if expected[name] != actual[name]['sha256']]
    return {'strict_identity': 'PASS' if not missing and not extra and not changed else 'FAIL',
            'expected_count': len(expected), 'observed_count': len(actual), 'missing': missing, 'extra': extra,
            'changed': changed, 'changed_by_group': dict(Counter(group(name) for name in changed)),
            'matched_count': len(set(expected) & set(actual)) - len(changed)}


def native(node):
    return {name: int((node / name).read_text()) for name in
            ('mem_info_vram_total', 'mem_info_vram_used', 'mem_info_gtt_used', 'gpu_busy_percent')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--load', type=int, choices=(1, 2), required=True)
    args = parser.parse_args()
    out = Path(__file__).resolve().parent
    assert out == ROOT / 'runtime_diagnostics/nf4-identity-v1', 'Versioned diagnostic directory required'
    assert not sys.flags.optimize, 'Identity/STOP assertions must remain enabled'
    assert not any(k in os.environ for k in ('HSA_OVERRIDE_GFX_VERSION', 'PYTORCH_CUDA_ALLOC_CONF', 'PYTORCH_ALLOC_CONF'))
    baseline = json.loads((out / 'baseline.json').read_text())
    for name, pin in baseline['protected_hashes'].items():
        assert sha(ROOT / name) == pin, 'Original evidence/data acceptance changed'
    assert sha(ROOT / 'evidence/frozen_nf4_backbone.json') == EXPECTED
    expected_document = json.loads((ROOT / 'evidence/frozen_nf4_backbone.json').read_text())
    assert expected_document['revision'] == REVISION
    expected = expected_document['tensors']
    recipe = json.loads((ROOT / 'smoke/RECIPE.json').read_text())
    assert recipe['quantization'] == 'NF4 double quant' and recipe['compute'] == 'BF16'
    assert recipe['revision'] == REVISION
    lock = (ROOT / 'smoke/worker.lock').open('r')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    assert not any('/dev/kfd' in c['devices'] for c in gpu_clients()), 'GPU compute client present'
    nodes = [p for p in Path('/sys/class/drm').glob('card*/device') if (p / 'mem_info_vram_total').exists()]
    assert len(nodes) == 1
    node = nodes[0]
    assert (node / 'vendor').read_text().strip() == '0x1002' and (node / 'device').read_text().strip() == '0x7480'
    idle = []
    for _ in range(5):
        idle.append(native(node)); time.sleep(.3)
    assert all(x['gpu_busy_percent'] == 0 for x in idle[-3:]), 'GPU is not idle'
    assert idle[-1]['mem_info_vram_total'] - idle[-1]['mem_info_vram_used'] >= 7 * 1024**3
    # Exclusive reservations cap attempts at two, including crashes/ambiguity.
    marker = out / ('load-' + str(args.load) + '.started.json')
    with marker.open('x') as f:
        json.dump({'at': time.time(), 'load': args.load, 'pid': os.getpid()}, f)
    result = {'schema_version': 'LEGION_NF4_IDENTITY_DIAGNOSTIC_V1', 'load': args.load,
              'started_at': time.time(), 'original_manifest_sha256': EXPECTED,
              'model': 'ibm-granite/granite-4.2-3b', 'revision': REVISION, 'model_load_attempts': 0,
              'inference_calls': 0, 'forward_calls': 0, 'backward_calls': 0, 'optimizer_steps': 0,
              'parent_adapter_loaded': False, 'training_started': False, 'training_capacity': 'NOT_RUN',
              'stop_retired': False, 'idle_native_samples': idle,
              'scope': 'Diagnostic reconstruction and unchanged strict state identity; never training eligibility'}
    samples = []; phase = 'IMPORT'; done = threading.Event(); model = None

    def monitor():
        while not done.wait(.1):
            samples.append({'at': time.time(), 'phase': phase, **native(node)})

    thread = threading.Thread(target=monitor, daemon=True); thread.start()
    try:
        import numpy as np
        import torch
        import bitsandbytes as bnb
        from transformers import AutoModelForCausalLM, AutoConfig, BitsAndBytesConfig
        from peft import prepare_model_for_kbit_training
        assert torch.version.hip and torch.version.cuda is None
        assert torch.cuda.device_count() == 1 and '7600S' in torch.cuda.get_device_name(0)
        result['gpu'] = str(torch.cuda.get_device_properties(0))
        result['hip'] = torch.version.hip
        result['runtime_versions'] = {name: importlib.metadata.version(name) for name in baseline['package_versions']}
        assert result['runtime_versions'] == baseline['package_versions'], 'Existing runtime changed'
        torch.cuda.set_per_process_memory_fraction(.85, 0)
        result['diagnostic_allocator_fraction_cap'] = .85
        torch.cuda.reset_peak_memory_stats()
        random.seed(17); np.random.seed(17); torch.manual_seed(17); torch.cuda.manual_seed_all(17)

        def no_forward(*unused, **kw):
            result['forward_calls'] += 1
            raise RuntimeError('Model forward is outside diagnostic authorization')

        def no_backward(*unused, **kw):
            result['backward_calls'] += 1
            raise RuntimeError('Backward is outside diagnostic authorization')

        def no_optimizer(*unused, **kw):
            raise RuntimeError('Optimizer construction is outside diagnostic authorization')

        guard = torch.nn.modules.module.register_module_forward_pre_hook(no_forward)
        torch.Tensor.backward = no_backward
        torch.autograd.backward = no_backward
        torch.optim.AdamW.__init__ = no_optimizer
        kw = dict(revision=REVISION, local_files_only=True, trust_remote_code=False, cache_dir=str(ROOT / 'base'))
        cfg = AutoConfig.from_pretrained(result['model'], **kw)
        assert cfg._commit_hash == REVISION
        cfg.use_cache = False
        quant = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type='nf4',
                                   bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=torch.bfloat16)
        result['quantization_config'] = quant.to_dict()
        from reconstruction import ReferenceOffsetReconstruction
        reconstruction = ReferenceOffsetReconstruction(out / 'frozen_offsets_v1.json', ROOT / 'evidence/frozen_nf4_backbone.json')
        reconstruction.install()
        phase = 'LOAD'; result['model_load_attempts'] += 1
        try:
            model = AutoModelForCausalLM.from_pretrained(result['model'], config=cfg, quantization_config=quant,
                        torch_dtype=torch.bfloat16, device_map={'': 0}, attn_implementation='sdpa',
                        low_cpu_mem_usage=True, **kw)
        finally:
            reconstruction.uninstall()
        result['reconstruction'] = reconstruction.report()
        phase = 'BEFORE_PREPARE_HASH'
        result['before_prepare'] = {k: identity(v) for k, v in model.state_dict().items()}
        result['before_prepare_comparison'] = compare(expected, result['before_prepare'])
        phase = 'PREPARE'
        model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True,
                                               gradient_checkpointing_kwargs={'use_reentrant': False})
        phase = 'AFTER_PREPARE_HASH'
        states = model.state_dict()
        result['after_prepare'] = {k: identity(v) for k, v in states.items()}
        result['comparison'] = compare(expected, result['after_prepare'])
        result['quantization_metadata'] = {}
        for name, module in model.named_modules():
            if isinstance(module, bnb.nn.Linear4bit):
                state = module.weight.quant_state
                packed_key = name + '.weight.quant_state.bitsandbytes__nf4'
                encoded = states[packed_key].detach().cpu().numpy().tobytes()
                result['quantization_metadata'][name] = {'blocksize': state.blocksize,
                    'nested_blocksize': state.state2.blocksize, 'source_dtype': str(state.dtype),
                    'storage_dtype': str(module.weight.dtype), 'packed_json': encoded.decode('utf-8')}
        result['trainable_parameter_count'] = sum(p.numel() for p in model.parameters() if p.requires_grad)
        assert result['trainable_parameter_count'] == 0
        result['all_parameters_on_gpu'] = all(p.device.type == 'cuda' for p in model.parameters())
        libraries = sorted({line.split()[-1] for line in Path('/proc/self/maps').read_text().splitlines()
                            if 'libbitsandbytes' in line and line.split()[-1].startswith('/')})
        result['quantizer_libraries'] = {path: sha(path) for path in libraries}
        result['status'] = ('STRICT_IDENTITY_MATCH_LOAD_ONLY' if result['comparison']['strict_identity'] == 'PASS'
                            else 'STRICT_IDENTITY_MISMATCH_REPRODUCED')
        # This report never turns a failed tensor comparison into a PASS.
        del states
        guard.remove()
    except Exception as exc:
        result.update(status='DIAGNOSTIC_FAILED', error_type=type(exc).__name__, error=str(exc),
                      traceback=traceback.format_exc())
    finally:
        phase = 'UNLOAD'
        if 'torch' in sys.modules and sys.modules['torch'].cuda.is_initialized():
            torch = sys.modules['torch']
            result['peak_allocated_bytes'] = torch.cuda.max_memory_allocated()
            result['peak_reserved_bytes'] = torch.cuda.max_memory_reserved()
            model = None; module = None; state = None; states = None
            gc.collect(); torch.cuda.empty_cache(); torch.cuda.synchronize()
            result['after_unload_allocated_bytes'] = torch.cuda.memory_allocated()
        done.set(); thread.join(2)
        samples.append({'at': time.time(), 'phase': 'FINAL', **native(node)})
        result['minimum_native_vram_free_bytes'] = min(x['mem_info_vram_total'] - x['mem_info_vram_used'] for x in samples)
        result['margin_512MiB_retained'] = result['minimum_native_vram_free_bytes'] >= MARGIN
        result['final_native'] = native(node)
        result['finished_at'] = time.time()
        result['wall_seconds'] = result['finished_at'] - result['started_at']
        for name, pin in baseline['protected_hashes'].items():
            assert sha(ROOT / name) == pin, 'Original failure/data evidence changed'
        result['original_failure_recipe_stop_and_data_receipt_unchanged'] = True
        path = out / ('load-' + str(args.load) + '.json')
        with path.open('x') as f:json.dump(result, f, sort_keys=True, indent=2, allow_nan=False); f.write('\n')
        with (out / ('load-' + str(args.load) + '-memory.json')).open('x') as f:json.dump(samples, f, allow_nan=False)
        print(json.dumps({k: result[k] for k in ('status', 'load', 'wall_seconds', 'model_load_attempts',
                         'peak_allocated_bytes', 'peak_reserved_bytes', 'minimum_native_vram_free_bytes') if k in result},
                         allow_nan=False), flush=True)


if __name__ == '__main__':
    main()
