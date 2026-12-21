"""Process-local reconstruction of the original frozen NF4 statistics.

This does not accept replacement hashes. Every supplied offset must reproduce
the old metadata tensor hash, and the caller still checks ALL1763 original
tensor hashes after preparation. No working package or manifest is edited.
"""
from contextvars import ContextVar
import hashlib
import json
from pathlib import Path

REFERENCE_SHA = '0d9fe46f512e72ec92af1afc4d61574db5d69308dff12b088618bfdf86da6a67'
REVISION = 'e459acceac81e5fe67c07d9cfc72329a332e7eb1'


def packed_metadata_hash(metadata):
    raw = json.dumps(metadata).encode('utf-8')
    digest = hashlib.sha256()
    digest.update(b'torch.uint8')
    digest.update(str((len(raw),)).encode())
    digest.update(raw)
    return digest.hexdigest()


def validate_reconstruction(document, reference):
    if document['schema_version'] != 'LEGION_FROZEN_NF4_OFFSETS_V1' or document['revision'] != REVISION:
        raise ValueError('Wrong frozen reconstruction document')
    records = document['parameters']
    expected_names = {k.removesuffix('.quant_state.bitsandbytes__nf4') for k in reference['tensors']
                      if k.endswith('.quant_state.bitsandbytes__nf4')}
    if set(records) != expected_names or len(records) != 280:
        raise ValueError('Exact frozen quantized-parameter population required')
    for name, record in records.items():
        metadata = record['metadata']
        if (metadata['quant_type'], metadata['blocksize'], metadata['dtype'],
                metadata['nested_blocksize'], metadata['nested_dtype']) != ('nf4', 64, 'bfloat16', 256, 'float32'):
            raise ValueError('Frozen quantization method changed')
        expected = reference['tensors'][name + '.quant_state.bitsandbytes__nf4']
        if record['metadata_tensor_sha256'] != expected or packed_metadata_hash(metadata) != expected:
            raise ValueError('Offset/metadata does not reproduce original tensor identity')
    return records


class ReferenceOffsetReconstruction:
    def __init__(self, document_path, original_manifest_path):
        raw = Path(original_manifest_path).read_bytes()
        if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA:
            raise ValueError('Original frozen manifest differs')
        self.reference = json.loads(raw)
        self.document = json.loads(Path(document_path).read_text())
        if self.document['reference_manifest_sha256'] != REFERENCE_SHA:
            raise ValueError('Reference manifest binding differs')
        self.records = validate_reconstruction(self.document, self.reference)
        self.current = ContextVar('frozen_nf4_parameter', default=None)
        self.observations = {}
        self.installed = False

    def install(self):
        import torch
        import bitsandbytes.functional as functional
        from transformers.quantizers.quantizer_bnb_4bit import Bnb4BitHfQuantizer
        self.original_create = Bnb4BitHfQuantizer.create_quantized_param
        self.original_quantize = functional.quantize_4bit
        owner = self

        def create(quantizer, model, param_value, param_name, target_device, **kwargs):
            if quantizer.pre_quantized or param_name not in owner.records:
                raise ValueError('Only the frozen BF16 source parameters may be reconstructed')
            record = owner.records[param_name]
            if param_value.dtype != torch.bfloat16 or list(param_value.shape) != record['metadata']['shape']:
                raise ValueError('Source parameter dtype/shape differs')
            token = owner.current.set(param_name)
            try:
                return owner.original_create(quantizer, model, param_value, param_name, target_device, **kwargs)
            finally:
                owner.current.reset(token)

        def quantize(A, absmax=None, out=None, blocksize=None, compress_statistics=False,
                     quant_type='fp4', quant_storage=torch.uint8):
            name = owner.current.get()
            if (name not in owner.records or A.dtype != torch.bfloat16 or not A.is_cuda or
                    blocksize != 64 or not compress_statistics or quant_type != 'nf4' or
                    quant_storage != torch.uint8 or absmax is not None or out is not None):
                raise ValueError('Unexpected quantization request outside exact frozen reconstruction')
            if name in owner.observations:
                raise ValueError('Parameter reconstructed more than once')
            metadata = owner.records[name]['metadata']
            # Original native NF4 kernel and primary block maxima are unchanged.
            packed, state = owner.original_quantize(A, blocksize=64, compress_statistics=False,
                                                    quant_type='nf4', quant_storage=torch.uint8)
            native_mean = state.absmax.mean().item()
            # Offset is part of the original frozen quantization state. Reuse it
            # exactly instead of recomputing a backend-dependent float32 mean.
            offset = torch.tensor(metadata['nested_offset'], dtype=torch.float32, device=A.device)
            qabsmax, nested = functional.quantize_blockwise(state.absmax - offset, blocksize=256)
            reconstructed = functional.QuantState(absmax=qabsmax, shape=state.shape, dtype=state.dtype,
                blocksize=state.blocksize, code=state.code, quant_type=state.quant_type,
                offset=offset, state2=nested)
            actual_metadata = reconstructed.as_dict(packed=False)
            actual_metadata = {k: v for k, v in actual_metadata.items() if not isinstance(v, torch.Tensor)}
            expected = owner.records[name]['metadata_tensor_sha256']
            if packed_metadata_hash(actual_metadata) != expected:
                raise ValueError('Reconstruction does not reproduce original metadata')
            owner.observations[name] = {'native_mean': native_mean, 'reference_offset': offset.item(),
                                        'metadata_tensor_sha256': expected}
            return packed, reconstructed

        Bnb4BitHfQuantizer.create_quantized_param = create
        functional.quantize_4bit = quantize
        self.installed = True

    def uninstall(self):
        if self.installed:
            import bitsandbytes.functional as functional
            from transformers.quantizers.quantizer_bnb_4bit import Bnb4BitHfQuantizer
            functional.quantize_4bit = self.original_quantize
            Bnb4BitHfQuantizer.create_quantized_param = self.original_create
            self.installed = False

    def report(self):
        if set(self.observations) != set(self.records):
            raise ValueError('Not all frozen source parameters were reconstructed')
        return {'repair_version': 'nf4-reference-offsets-v1', 'quantization_method': 'unchanged NF4 double/BF16',
                'reference_manifest_sha256': REFERENCE_SHA, 'metadata_tensors_verified': len(self.records),
                'parameters_reconstructed': len(self.observations),
                'offsets_different_from_native_mean': sum(v['native_mean'] != v['reference_offset'] for v in self.observations.values()),
                'observations': self.observations,
                'identity_contract': 'All original1763 dtype/shape/byte hashes still required; no replacement hashes',
                'working_package_files_modified': False}
