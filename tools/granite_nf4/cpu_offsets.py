"""CPU-only source-weight reduction analysis. No model or GPU construction."""
import hashlib
import json
from pathlib import Path
import struct
import time

from preflight import ROOT, REVISION, sha


def main():
    import torch
    from safetensors import safe_open
    assert not torch.cuda.is_initialized()
    torch.set_num_threads(4)
    root = Path(__file__).resolve().parent
    targets = json.loads((root / 'reference-offsets.json').read_text())['reference_offsets']
    snapshot = ROOT / 'base/models--ibm-granite--granite-4.2-3b/snapshots' / REVISION
    declared_index = json.loads((snapshot / 'model.safetensors.index.json').read_text())['weight_map']
    index = {}
    for shard in sorted(set(declared_index.values())):
        with (snapshot / shard).open('rb') as stream:
            size = struct.unpack('<Q', stream.read(8))[0]
            header = json.loads(stream.read(size))
        for name in header:
            if name != '__metadata__':
                assert name not in index, 'Duplicate source tensor across shards'
                index[name] = shard
    assert set(index) == set(declared_index), 'Actual source population differs'
    records = []; start = time.time()
    for item in targets:
        name = item['name'] + '.weight'
        with safe_open(snapshot / index[name], framework='pt', device='cpu') as file:
            tensor = file.get_tensor(name)
            assert tensor.dtype == torch.bfloat16 and tensor.numel() % 64 == 0
            maxima = tensor.float().reshape(-1, 64).abs().amax(dim=1)
            f64 = maxima.double().mean().float().item()
            f32 = maxima.mean().item()
            records.append({**item, 'shape': list(tensor.shape), 'blocks': maxima.numel(),
                            'source_dtype': str(tensor.dtype), 'cpu_f32_mean': f32,
                            'correctly_rounded_f64_mean': f64,
                            'f64_matches_reference': f64 == item['reference_offset'],
                            'cpu_f32_matches_reference': f32 == item['reference_offset']})
        del tensor, maxima
    assert not torch.cuda.is_initialized()
    report = {'schema_version': 'LEGION_NF4_CPU_OFFSET_ANALYSIS_V1', 'records': records,
              'count': len(records), 'f64_matches_reference': sum(x['f64_matches_reference'] for x in records),
              'cpu_f32_matches_reference': sum(x['cpu_f32_matches_reference'] for x in records),
              'declared_index_location_mismatches': sum(index[k] != v for k, v in declared_index.items()),
              'gpu_initialized': False, 'model_loaded': False, 'model_load_attempts': 0,
              'wall_seconds': time.time() - start,
              'scope': 'Read existing source matrices on CPU, compute 64-element block maxima and mean; no inference'}
    with (root / 'cpu-offset-analysis.json').open('x') as f:json.dump(report, f, indent=2); f.write('\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'records'}), flush=True)


if __name__ == '__main__':
    main()
