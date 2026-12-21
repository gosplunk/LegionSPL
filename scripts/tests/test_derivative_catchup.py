"""Intercepted tests: lane choice, total budget, denominator and cleanup contracts."""
import contextlib
import importlib.util
import json
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location('catchup', Path(__file__).parents[1] / 'run_derivative_catchup.py')
wrapper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wrapper)


class FakeScreen:
    class Deadline(BaseException):
        pass

    class ScreeningError(Exception):
        pass

    def __init__(self, fail8=False, occupied=False):
        self.now = 0
        self.loaded = occupied
        self.fail8 = fail8
        self.calls = []
        self.lanes = []
        self.budget = None

    def time_limit(self, seconds):
        return contextlib.nullcontext()

    def ollama(self, endpoint, route, payload=None, seconds=10):
        self.calls.append((route, payload, seconds))
        self.now += 1
        if route == '/api/ps':
            return {'models': [{'name': 'model'}] if self.loaded else []}
        self.loaded = payload.get('keep_alive') != 0
        return {}

    def residency(self, endpoint, model, context, seconds):
        self.now += 1
        self.lanes.append(context)
        if self.fail8 and context == 8192:
            raise self.ScreeningError('hardware_gate_failed:' + json.dumps({'within_5_5_GiB': False}))
        return {'full_gpu_proxy': True, 'within_5_5_GiB': True, 'vram_bytes': 100}

    def run_model(self, endpoint, identity, context, suite, output, seconds, arms):
        self.budget = seconds
        self.local_suite = suite
        self.loaded = True
        self.now += seconds
        return {'model': 'model', 'results': [dict(wrapper.missing_results(suite, 'complete')[0], exact=True)],
                'context': context, 'context_lane': 'primary_8k', 'status': 'budget_exhausted', 'unloaded': False}

    @staticmethod
    def write_json(path, data):
        path.write_text(json.dumps(data))

    @staticmethod
    def summarize(results, arms):
        return {'scheduled': len(results)}


@pytest.fixture
def suite():
    return {'suite_sha256': 'unchanged', 'frozen_model_identities': [{'name': 'historic'}],
            'cases': [{'id': str(i), 'family': 'fixed', 'expected_action': 'query'} for i in range(12)]}


def test_highest_lane_once_and_total_budget_includes_probes_cleanup(tmp_path, suite):
    fake = FakeScreen()
    result = wrapper.configuration(fake, 'intercepted', {'name': 'model', 'digest': 'x'},
                                   suite, tmp_path / 'model_00.json', clock=lambda: fake.now)
    assert fake.lanes == [8192]
    assert fake.budget == 570 - 6  # idle, loading, ps, residency, unload, ps
    assert result['configuration_total_seconds'] == 572
    assert result['configuration_total_seconds'] <= 600
    assert result['unloaded']
    assert len(result['results']) == 24
    assert sum(r['exact'] for r in result['results']) == 1
    assert suite['frozen_model_identities'] == [{'name': 'historic'}]
    assert fake.local_suite['cases'] == suite['cases']
    assert fake.local_suite['suite_sha256'] == 'unchanged'
    assert fake.local_suite['frozen_model_identities'][0] == {'name': 'historic'}
    assert fake.local_suite['frozen_model_identities'][-1]['name'] == 'model'
    assert all(call[2] <= 30 for call in fake.calls)


def test_failed_8k_unloaded_before_4k_and_no_rescreen(tmp_path, suite):
    fake = FakeScreen(fail8=True)
    result = wrapper.configuration(fake, 'intercepted', {'name': 'model', 'digest': 'x'},
                                   suite, tmp_path / 'model_00.json', clock=lambda: fake.now)
    assert fake.lanes == [8192, 4096]
    assert result['selected_context'] == 4096
    assert [p['status'] for p in result['residency_probes']] == ['failed', 'passing']
    assert all(p['cleanup_ps'] == {'models': []} for p in result['residency_probes'])
    receipts = json.loads((tmp_path / 'residency_model_00.json').read_text())
    assert receipts == result['residency_probes']
    assert receipts[0]['load_request'] == {
        'model': 'model', 'stream': False, 'keep_alive': '10m', 'options': {'num_ctx': 8192}}
    assert receipts[0]['load_response'] == {}
    assert receipts[0]['load_wall_seconds'] == 1
    assert result['configuration_total_seconds'] <= 600


def test_foreign_resident_model_is_not_unloaded(tmp_path, suite):
    fake = FakeScreen(occupied=True)
    result = wrapper.configuration(fake, 'intercepted', {'name': 'model', 'digest': 'x'},
                                   suite, tmp_path / 'model_00.json', clock=lambda: fake.now)
    assert result['error_code'] == 'preexisting_resident_models'
    assert all(route == '/api/ps' for route, _, _ in fake.calls)
    assert len(result['results']) == 24
    assert not any(r['executed'] for r in result['results'])


def test_no_lane_fit_preserves_all_scheduled_rows(tmp_path, suite):
    fake = FakeScreen()
    def reject(*args):
        raise fake.ScreeningError('hardware_gate_failed:' + json.dumps({'within_5_5_GiB': False}))
    fake.residency = reject
    result = wrapper.configuration(fake, 'intercepted', {'name': 'model', 'digest': 'x'},
                                   suite, tmp_path / 'model_00.json', clock=lambda: fake.now)
    assert result['error_code'] == 'no_passing_residency_lane'
    assert fake.budget is None
    assert len(result['results']) == 24
    assert result['summary']['scheduled'] == 24
    assert all(r['status'] == 'not_run' for r in result['results'])
    assert not fake.loaded


def test_provenance_separates_final_developer_from_foreign_ancestry():
    result = wrapper.provenance_decision({
        'name': 'hf.co/vendor/model:exact',
        'provenance': {'upstream_model': 'nvidia/OpenReasoning-Nemotron-7B',
                       'base_model_ancestry': 'Qwen2.5-7B',
                       'known_teacher_models': ['DeepSeek-R1-0528'],
                       'quantizer': 'bartowski', 'evidence': ['https://huggingface.co/nvidia/OpenReasoning-Nemotron-7B']}})
    assert result['eligible']
    assert result['final_developer']['name'] == 'NVIDIA'
    assert result['base_model'] == 'Qwen2.5-7B'
    assert result['teacher_models'] == ['DeepSeek-R1-0528']
    assert result['quantizer'] == 'bartowski'


def test_unrequested_downloaded_upstream_cannot_join_screen():
    with pytest.raises(ValueError, match='outside_authorized'):
        wrapper.provenance_decision({'name': 'other', 'provenance': {'upstream_model': 'other'}})
