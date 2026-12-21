"""CPU-only comparison of legacy scale quantization arithmetic; no model load."""
import hashlib
import json
from pathlib import Path
import struct
import time

from preflight import ROOT, REVISION


def tensor_hash(array, dtype):
    h = hashlib.sha256(); h.update(dtype.encode()); h.update(str(array.shape).encode()); h.update(array.tobytes())
    return h.hexdigest()


def legacy_codes(values, code):
    import numpy as np
    pivot = np.full(values.size, 127, dtype=np.int16)
    upper_pivot = np.full(values.size, 255, dtype=np.int16)
    lower_pivot = np.zeros(values.size, dtype=np.int16)
    lower = np.full(values.size, -1, dtype=np.float32)
    upper = np.ones(values.size, dtype=np.float32)
    val = code[pivot]
    for step in (64, 32, 16, 8, 4, 2, 1):
        mask = values > val
        lower_pivot[mask] = pivot[mask]; lower[mask] = val[mask]
        upper_pivot[~mask] = pivot[~mask]; upper[~mask] = val[~mask]
        pivot = np.where(mask, pivot + step, pivot - step)
        val = code[pivot]
    upper[upper_pivot == 255] = code[255]
    lower[lower_pivot == 0] = code[0]
    hi = np.where(values > (upper + val) * np.float32(.5), upper_pivot, pivot)
    lo = np.where(values < (lower + val) * np.float32(.5), lower_pivot, pivot)
    return np.where(values > val, hi, lo).astype(np.uint8)


def main():
    import numpy as np
    import torch
    from safetensors import safe_open
    from bitsandbytes.functional import create_dynamic_map
    assert not torch.cuda.is_initialized()
    torch.set_num_threads(4)
    root = Path(__file__).resolve().parent
    repaired = json.loads((root / 'load-2.json').read_text())
    reference = json.loads((ROOT / 'evidence/frozen_nf4_backbone.json').read_text())
    offsets = json.loads((root / 'frozen_offsets_v1.json').read_text())['parameters']
    names = [key.removesuffix('.absmax') for key in repaired['comparison']['changed']]
    # Extract only the three residual reference scale arrays.
    recovered = {}
    snapshot = ROOT / 'base/models--ibm-granite--granite-4.2-3b/snapshots' / REVISION
    index = {}
    for path in snapshot.glob('model-*.safetensors'):
        with path.open('rb') as file:
            header = json.loads(file.read(struct.unpack('<Q', file.read(8))[0]))
        for key in header:
            if key != '__metadata__':
                assert key not in index; index[key] = path
    code = create_dynamic_map().numpy()
    assert tensor_hash(code, 'torch.float32') == reference['tensors'][names[0] + '.nested_quant_map']
    records = []; started = time.time()
    for name in names:
        with safe_open(index[name], framework='pt', device='cpu') as file:
            tensor = file.get_tensor(name)
            maxima = tensor.float().reshape(-1, 64).abs().amax(dim=1).numpy()
        centered = maxima - np.float32(offsets[name]['metadata']['nested_offset'])
        assert centered.size % 256 == 0
        nested = np.abs(centered).reshape(-1, 256).max(axis=1)
        assert tensor_hash(nested, 'torch.float32') == reference['tensors'][name + '.nested_absmax']
        scale = np.repeat(nested, 256)
        reciprocal = np.float32(1) / scale
        variants = {'divide': centered / scale, 'reciprocal_multiply': centered * reciprocal,
                    'reciprocal_up': centered * np.nextafter(reciprocal, np.float32(np.inf)),
                    'reciprocal_down': centered * np.nextafter(reciprocal, np.float32(-np.inf))}
        result = {'name': name, 'nested_scale_reference_exact': True,
                  'reference_hash': reference['tensors'][name + '.absmax'],
                  'rocm_hash': repaired['after_prepare'][name + '.absmax']['sha256'], 'variants': {}}
        for label, normalized in variants.items():
            q = legacy_codes(normalized, code)
            h = tensor_hash(q, 'torch.uint8')
            result['variants'][label] = {'sha256': h, 'matches_reference': h == result['reference_hash'],
                                        'matches_rocm': h == result['rocm_hash']}
        chosen = legacy_codes(variants['reciprocal_up'], code)
        assert tensor_hash(chosen, 'torch.uint8') == result['reference_hash']
        recovered[name] = chosen
        records.append(result)
        print(json.dumps(result), flush=True)
    assert len(recovered) == 3
    target = root / 'frozen_scale_codes_v2.npz'
    assert not target.exists()
    np.savez_compressed(target, **recovered)
    assert not torch.cuda.is_initialized()
    report = {'records': records, 'gpu_initialized': False, 'model_load_attempts': 0,
              'wall_seconds': time.time() - started, 'scope': 'CPU reconstruction of double-quantization code choices only'}
    with (root / 'cpu-scale-extraction.json').open('x') as file:json.dump(report, file, indent=2);file.write('\n')


if __name__ == '__main__':
    main()
