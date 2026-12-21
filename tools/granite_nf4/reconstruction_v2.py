"""Candidate exact frozen auxiliary-state restoration; NOT live-qualified.

The two permitted model loads are exhausted. This revision is staged and
CPU-validated only. It must pass a separately authorized fresh model load
before runtime STOP retirement or any training smoke.
"""
import hashlib
from pathlib import Path

try:
    from .reconstruction import ReferenceOffsetReconstruction
except ImportError:
    from reconstruction import ReferenceOffsetReconstruction

RESIDUAL_NAMES = {
    'model.layers.33.self_attn.q_proj.weight',
    'model.layers.34.mlp.up_proj.weight',
    'model.layers.36.mlp.up_proj.weight',
}


def array_identity(array):
    h = hashlib.sha256(); h.update(b'torch.uint8'); h.update(str(array.shape).encode()); h.update(array.tobytes())
    return h.hexdigest()


def validate_scale_arrays(arrays, original_tensors):
    import numpy as np
    if set(arrays) != RESIDUAL_NAMES:
        raise ValueError('Only the three original residual scale tensors may be restored')
    for name, array in arrays.items():
        if array.dtype != np.dtype('uint8') or array.ndim != 1:
            raise ValueError('Frozen scale dtype/shape differs')
        if array_identity(array) != original_tensors[name + '.absmax']:
            raise ValueError('Scale codes do not reproduce the ORIGINAL frozen tensor hash')


class ReferenceStateReconstruction(ReferenceOffsetReconstruction):
    def __init__(self, offsets_path, original_manifest_path, scale_codes_path):
        super().__init__(offsets_path, original_manifest_path)
        import numpy as np
        path = Path(scale_codes_path)
        if path.is_symlink() or path.stat().st_size > 2 * 1024**2:
            raise ValueError('Invalid bounded local scale artifact')
        with np.load(path, allow_pickle=False) as archive:
            self.scale_arrays = {name: archive[name] for name in archive.files}
        validate_scale_arrays(self.scale_arrays, self.reference['tensors'])
        self.scale_codes_sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        self.restored = {}

    def install(self):
        import bitsandbytes.functional as functional
        import torch
        super().install()
        self.original_blockwise = functional.quantize_blockwise
        owner = self

        def blockwise(A, *args, **kwargs):
            codes, state = owner.original_blockwise(A, *args, **kwargs)
            name = owner.current.get()
            if name in owner.scale_arrays:
                if args or kwargs != {'blocksize': 256} or name in owner.restored:
                    raise ValueError('Unexpected request outside the frozen scale restoration')
                frozen = owner.scale_arrays[name]
                if list(codes.shape) != list(frozen.shape) or codes.dtype != torch.uint8:
                    raise ValueError('Native scale shape/dtype differs')
                # These exact buffers were independently checked against the
                # original manifest. No global reciprocal nudge or tolerance.
                codes = torch.from_numpy(frozen.copy()).to(device=codes.device)
                owner.restored[name] = owner.reference['tensors'][name + '.absmax']
            return codes, state

        functional.quantize_blockwise = blockwise

    def uninstall(self):
        if self.installed:
            import bitsandbytes.functional as functional
            functional.quantize_blockwise = self.original_blockwise
        super().uninstall()

    def report(self):
        report = super().report()
        if set(self.restored) != RESIDUAL_NAMES:
            raise ValueError('Frozen residual scale restoration incomplete')
        report.update(repair_version='nf4-reference-state-v2', scale_codes_sha256=self.scale_codes_sha256,
                      restored_scale_tensors=self.restored,
                      warning='Candidate v2 requires new authorized full-load verification; CPU checks alone are not runtime PASS')
        return report
