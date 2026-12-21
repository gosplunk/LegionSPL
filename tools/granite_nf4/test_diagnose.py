"""Pure offline comparison tests; no ML import or device allocation."""
import unittest
import copy
import json
from pathlib import Path
import tempfile

from tools.granite_nf4.diagnose import compare
from tools.granite_nf4.reconstruction import (packed_metadata_hash, validate_reconstruction,
                                             ReferenceOffsetReconstruction)
from tools.granite_nf4.reconstruction_v2 import RESIDUAL_NAMES, array_identity, validate_scale_arrays


class IdentityComparison(unittest.TestCase):
    def test_exact_match_is_required(self):
        expected = {'layer.weight': 'weight-pin', 'layer.weight.absmax': 'scale-pin'}
        actual = {name: {'sha256': pin} for name, pin in expected.items()}
        self.assertEqual(compare(expected, actual)['strict_identity'], 'PASS')
        actual['layer.weight']['sha256'] = 'different-numeric-state'
        result = compare(expected, actual)
        self.assertEqual(result['strict_identity'], 'FAIL')
        self.assertEqual(result['changed_by_group'], {'parameter': 1})

    def test_metadata_mismatch_stays_failure(self):
        name = 'layer.weight.quant_state.bitsandbytes__nf4'
        result = compare({name: 'original'}, {name: {'sha256': 'different'}})
        self.assertEqual(result['strict_identity'], 'FAIL')
        self.assertEqual(result['changed_by_group'], {'quant_state.bitsandbytes__nf4': 1})

    def test_missing_and_added_keys_never_pass(self):
        result = compare({'missing': 'pin'}, {'extra': {'sha256': 'pin'}})
        self.assertEqual(result['strict_identity'], 'FAIL')
        self.assertEqual(result['missing'], ['missing'])
        self.assertEqual(result['extra'], ['extra'])


class ReconstructionContract(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).with_name('frozen_offsets_v1.json')
        self.document = json.loads(path.read_text())
        self.reference = {'tensors': {name + '.quant_state.bitsandbytes__nf4': item['metadata_tensor_sha256']
                                     for name, item in self.document['parameters'].items()}}

    def test_all_original_metadata_hashes_are_required(self):
        self.assertEqual(len(validate_reconstruction(self.document, self.reference)), 280)
        for name, item in self.document['parameters'].items():
            with self.subTest(name=name):
                self.assertEqual(packed_metadata_hash(item['metadata']), item['metadata_tensor_sha256'])

    def test_changed_offsets_cannot_be_accepted(self):
        for name in list(self.document['parameters'])[::9]:
            changed = copy.deepcopy(self.document)
            changed['parameters'][name]['metadata']['nested_offset'] += 1e-6
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_reconstruction(changed, self.reference)

    def test_population_and_quantization_method_cannot_change(self):
        for change in ('missing', 'blocksize', 'dtype'):
            doc = copy.deepcopy(self.document); name = next(iter(doc['parameters']))
            if change == 'missing':doc['parameters'].pop(name)
            elif change == 'blocksize':doc['parameters'][name]['metadata']['blocksize'] = 128
            else:doc['parameters'][name]['metadata']['dtype'] = 'float16'
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_reconstruction(doc, self.reference)

    def test_new_reference_manifest_is_rejected_before_ml_import(self):
        with tempfile.TemporaryDirectory() as folder:
            ref = Path(folder) / 'reference.json'; ref.write_text('{}')
            with self.assertRaises(ValueError):
                ReferenceOffsetReconstruction(Path(__file__).with_name('frozen_offsets_v1.json'), ref)


class FrozenScaleRestoration(unittest.TestCase):
    def setUp(self):
        import numpy as np
        self.arrays = {name: np.array([0, 1, 128, 255], dtype=np.uint8) for name in RESIDUAL_NAMES}
        self.reference = {name + '.absmax': array_identity(value) for name, value in self.arrays.items()}

    def test_exact_original_buffers_pass(self):
        validate_scale_arrays(self.arrays, self.reference)

    def test_modified_buffers_and_dtypes_fail(self):
        import numpy as np
        for name in RESIDUAL_NAMES:
            changed = {k: v.copy() for k, v in self.arrays.items()}; changed[name][0] = 2
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_scale_arrays(changed, self.reference)
        changed = dict(self.arrays); name = next(iter(changed)); changed[name] = changed[name].astype(np.float32)
        with self.assertRaises(ValueError): validate_scale_arrays(changed, self.reference)

    def test_unrelated_tensor_restoration_is_forbidden(self):
        changed = dict(self.arrays); changed['another.weight'] = next(iter(changed.values()))
        with self.assertRaises(ValueError): validate_scale_arrays(changed, self.reference)


if __name__ == '__main__':
    unittest.main()
