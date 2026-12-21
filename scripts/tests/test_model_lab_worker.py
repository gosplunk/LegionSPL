"""External worker trust tests. Tiny byte fixtures are not real GPU weights."""
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from spl_qlora_model_lab.contracts import Checkpoint, ContractError, InferenceContract, digest
from spl_qlora_model_lab.transports import FrozenWorker, JsonTransport
from spl_qlora_model_lab.worker import CompletedSnapshot, TransformersEngine, WorkerRegistry, files_digest, make_worker_server, validated_decoding, validate_runtime_versions
from scripts.tests.test_model_lab_contracts import H, scenario


TOKEN = "test-only-model-lab-worker-token-00000"


def publish_readiness(root, *, adapter=False, checkpoint_id=None):
    root = Path(root)
    base_path = root / "base"
    base_path.mkdir(exist_ok=True)
    (base_path / "model.safetensors").write_bytes(b"tiny fake bytes, never load in a GPU engine")
    (base_path / "config.json").write_text('{"model_type":"fake"}')
    (base_path / "tokenizer_config.json").write_text('{"chat_template":"original-file-template"}')
    base_files = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in base_path.iterdir()}
    inference = InferenceContract("{{ messages }} frozen template", "Write SPL only.", "frozen-tokenizer",
                                  "bf16", "test-fake-engine", {"seed": 42, "max_new_tokens": 100}, 2048, "test-worker")
    adapter_path, adapter_files = None, {}
    if adapter:
        adapter_path = root / "adapter"
        adapter_path.mkdir()
        (adapter_path / "adapter_model.safetensors").write_bytes(b"tiny adapter bytes, not an actual model")
        (adapter_path / "adapter_config.json").write_text(json.dumps({
            "peft_type": "LORA", "task_type": "CAUSAL_LM", "r": 16, "lora_alpha": 32,
            "lora_dropout": 0.05, "target_modules": ["q_proj", "v_proj"], "base_model_name_or_path": "test/repo",
        }))
        adapter_files = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in adapter_path.iterdir()}
    checkpoint = Checkpoint(checkpoint_id or ("step-10" if adapter else "base"), "test/repo", "frozen-revision",
                             files_digest(base_files), inference.digest, inference.tokenizer_revision,
                             "2026-10-24T00:00:00Z", H, step=10 if adapter else 0,
                             adapter_digest=files_digest(adapter_files) if adapter else None,
                             dataset_digest=H if adapter else None,
                             recipe={"r": 16, "alpha": 32, "dropout": 0.05, "modules": ["q_proj", "v_proj"]} if adapter else {})
    body = checkpoint.to_dict()
    body.pop("readiness_digest")
    checkpoint = replace(checkpoint, readiness_digest=digest({"checkpoint": body, "base_files": base_files, "adapter_files": adapter_files}))
    return {"checkpoint": checkpoint.to_dict(), "inference": inference.to_dict(), "base_path": str(base_path),
            "adapter_path": str(adapter_path) if adapter_path else None, "base_files": base_files, "adapter_files": adapter_files}


def rehash_envelope(envelope):
    """Test-owner republishes a different complete bundle; not mutation bypass."""
    for kind in ("base", "adapter"):
        root = envelope[kind + "_path"]
        if root:
            envelope[kind + "_files"] = {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
                                         for path in Path(root).rglob("*") if path.is_file()}
    envelope["checkpoint"]["base_weight_digest"] = files_digest(envelope["base_files"])
    if envelope["adapter_path"]:
        envelope["checkpoint"]["adapter_digest"] = files_digest(envelope["adapter_files"])
    body = dict(envelope["checkpoint"])
    body.pop("readiness_digest")
    envelope["checkpoint"]["readiness_digest"] = digest({"checkpoint": body, "base_files": envelope["base_files"], "adapter_files": envelope["adapter_files"]})


class FakeEngine:
    def __init__(self):
        self.calls = []
    def generate(self, snapshot, prompt):
        self.calls.append((snapshot.checkpoint.checkpoint_id, snapshot.inference.template, deepcopy(prompt)))
        return 'index=lab_auth | stats count', {"inference_seconds": .001, "input_tokens": 10, "output_tokens": 9}


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_base_and_adapter_frozen_identity(self):
        base = publish_readiness(self.root)
        adapter = publish_readiness(self.root, adapter=True)
        for envelope in (base, adapter):
            snapshot = CompletedSnapshot(envelope)
            snapshot.ensure_unchanged()
            self.assertEqual(snapshot.inference.template, "{{ messages }} frozen template")
        registry = WorkerRegistry([base, adapter], FakeEngine())
        self.assertEqual(set(registry.identity()["checkpoints"]), {"base", "step-10"})

    def test_wrong_hash_and_completion_receipt_rejected(self):
        envelope = publish_readiness(self.root)
        changed = deepcopy(envelope)
        changed["base_files"]["model.safetensors"] = H
        with self.assertRaisesRegex(ContractError, "hash mismatch"):
            CompletedSnapshot(changed)
        changed = deepcopy(envelope)
        changed["checkpoint"]["readiness_digest"] = H
        with self.assertRaisesRegex(ContractError, "completion receipt"):
            CompletedSnapshot(changed)

    def test_partial_not_ready_checkpoint_rejected(self):
        envelope = publish_readiness(self.root)
        envelope["checkpoint"]["ready"] = False
        with self.assertRaises(ContractError):
            CompletedSnapshot(envelope)

    def test_added_or_deleted_loader_file_invalidates_snapshot(self):
        envelope = publish_readiness(self.root)
        snapshot = CompletedSnapshot(envelope)
        extra = Path(envelope["base_path"]) / "generation_config.json"
        extra.write_text('{"do_sample":true}')
        with self.assertRaisesRegex(ContractError, "directory changed"):
            snapshot.ensure_unchanged()
        extra.unlink()
        (Path(envelope["base_path"]) / "model.safetensors").unlink()
        with self.assertRaises(ContractError):
            snapshot.ensure_unchanged()

    def test_same_size_rewrite_preserved_mtime_invalidates_snapshot(self):
        envelope = publish_readiness(self.root)
        snapshot = CompletedSnapshot(envelope)
        path = Path(envelope["base_path"]) / "model.safetensors"
        original = path.stat()
        path.write_bytes(b"x" * original.st_size)
        os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
        with self.assertRaisesRegex(ContractError, "changed after"):
            snapshot.ensure_unchanged()

    def test_unlisted_file_and_symlink_rejected(self):
        envelope = publish_readiness(self.root)
        extra = Path(envelope["base_path"]) / "extra.json"
        extra.write_text("{}")
        with self.assertRaisesRegex(ContractError, "unlisted"):
            CompletedSnapshot(envelope)
        extra.unlink()
        link = Path(envelope["base_path"]) / "linked.json"
        link.symlink_to("config.json")
        envelope["base_files"]["linked.json"] = hashlib.sha256(link.read_bytes()).hexdigest()
        envelope["checkpoint"]["base_weight_digest"] = files_digest(envelope["base_files"])
        with self.assertRaisesRegex(ContractError, "symlink"):
            CompletedSnapshot(envelope)

    def test_path_traversal_and_pickle_content_prohibited(self):
        envelope = publish_readiness(self.root)
        outside = self.root / "outside.safetensors"
        outside.write_bytes(b"outside")
        envelope["base_files"]["../outside.safetensors"] = hashlib.sha256(outside.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ContractError, "escapes"):
            CompletedSnapshot(envelope)
        envelope["base_files"].pop("../outside.safetensors")
        (Path(envelope["base_path"]) / "pytorch_model.bin").write_bytes(b"unsafe pickle fallback")
        rehash_envelope(envelope)
        with self.assertRaisesRegex(ContractError, "pickle"):
            CompletedSnapshot(envelope)

    def test_adapter_recipe_and_frozen_base_must_match(self):
        envelope = publish_readiness(self.root, adapter=True)
        config_path = Path(envelope["adapter_path"]) / "adapter_config.json"
        config = json.loads(config_path.read_text())
        config["r"] = 32
        config_path.write_text(json.dumps(config))
        rehash_envelope(envelope)
        with self.assertRaisesRegex(ContractError, "recipe differs"):
            CompletedSnapshot(envelope)
        config["r"] = 16
        config["base_model_name_or_path"] = "different/base"
        config_path.write_text(json.dumps(config))
        rehash_envelope(envelope)
        with self.assertRaisesRegex(ContractError, "base model differs"):
            CompletedSnapshot(envelope)

    def test_inference_identity_and_duplicate_registry_entries_rejected(self):
        envelope = publish_readiness(self.root)
        changed = deepcopy(envelope)
        changed["inference"]["template"] = "unfrozen changed template"
        with self.assertRaisesRegex(ContractError, "inference readiness"):
            CompletedSnapshot(changed)
        with self.assertRaisesRegex(ContractError, "duplicate checkpoint"):
            WorkerRegistry([envelope, envelope], FakeEngine())

    def test_registry_rejects_oracle_payload_and_uses_frozen_template(self):
        envelope = publish_readiness(self.root)
        engine = FakeEngine()
        registry = WorkerRegistry([envelope], engine)
        snapshot = registry.snapshots["base"]
        request = {"checkpoint_id": "base", "checkpoint_digest": snapshot.checkpoint.digest,
                   "inference_digest": snapshot.inference.digest, "input": scenario().worker_prompt()}
        response = registry.infer(request)
        self.assertEqual(response["case_id"], scenario().case_id)
        self.assertEqual(engine.calls[0][1], snapshot.inference.template)
        request["input"]["expected_rows"] = [{"count": 2}]
        with self.assertRaisesRegex(ContractError, "grounding only"):
            registry.infer(request)
        self.assertEqual(len(engine.calls), 1)

    def test_mutation_during_inference_is_rejected(self):
        envelope = publish_readiness(self.root)
        class MutatingEngine:
            def generate(self, snapshot, prompt):
                (snapshot.base_path / "new_config.json").write_text("{}")
                return "index=lab_auth", {}
        registry = WorkerRegistry([envelope], MutatingEngine())
        snapshot = registry.snapshots["base"]
        with self.assertRaises(ContractError):
            registry.infer({"checkpoint_id": "base", "checkpoint_digest": snapshot.checkpoint.digest,
                            "inference_digest": snapshot.inference.digest, "input": scenario().worker_prompt()})


class WorkerHttpTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        envelope = publish_readiness(Path(self.directory.name))
        self.registry = WorkerRegistry([envelope], FakeEngine())
        self.server = make_worker_server(self.registry, TOKEN, port=0)
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        thread.start()
        self.addCleanup(lambda: thread.join(timeout=2))
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.endpoint = "http://127.0.0.1:" + str(self.server.server_address[1])

    def test_authenticated_http_frozen_worker_roundtrip(self):
        worker = FrozenWorker(JsonTransport(self.endpoint, TOKEN, allow_loopback_http=True))
        snapshot = self.registry.snapshots["base"]
        response, costs = worker.infer(snapshot.checkpoint, snapshot.inference, scenario())
        self.assertIn("stats count", response)
        self.assertEqual(costs["input_tokens"], 10)

    def test_missing_token_http_rejected_and_listener_loopback(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        with self.assertRaises(HTTPError) as exc:
            urlopen(self.endpoint + "/identity", timeout=2)
        self.assertEqual(exc.exception.code, 401)

    def test_template_cannot_be_overridden_in_http_request(self):
        snapshot = self.registry.snapshots["base"]
        payload = {"checkpoint_id": "base", "checkpoint_digest": snapshot.checkpoint.digest,
                   "inference_digest": snapshot.inference.digest, "input": scenario().worker_prompt(),
                   "template": "attacker override"}
        request = Request(self.endpoint + "/infer", data=json.dumps(payload).encode(), headers={"Authorization": "Bearer " + TOKEN})
        with self.assertRaises(HTTPError) as exc:
            urlopen(request, timeout=2)
        self.assertEqual(exc.exception.code, 409)


class EnginePreflightTests(unittest.TestCase):
    def inference(self, **changes):
        body = dict(template="frozen", system_prompt="SPL only", tokenizer_revision="rev", quantization="bf16",
                    engine="transformers-peft", decoding={"seed": 42, "max_new_tokens": 100, "do_sample": False},
                    max_context=2048, worker_identity="external-gpu")
        body.update(changes)
        return InferenceContract(**body)

    def test_explicit_decoding_and_runtime_versions(self):
        seed, params = validated_decoding(self.inference())
        self.assertEqual(seed, 42)
        self.assertNotIn("seed", params)
        versions = {"torch": "test-torch", "transformers": "test-transformers", "peft": "test-peft", "cuda": "test-cuda"}
        contract = self.inference(hardware={"runtime_versions": versions})
        validate_runtime_versions(contract, versions)
        with self.assertRaisesRegex(ContractError, "versions differ"):
            validate_runtime_versions(contract, versions | {"torch": "changed"})
        with self.assertRaisesRegex(ContractError, "must freeze"):
            validate_runtime_versions(self.inference(), versions)

    def test_invalid_generation_controls_rejected_without_gpu_import(self):
        defaults = {"seed": 42, "max_new_tokens": 100, "do_sample": False}
        for changes in ({"seed": True}, {"seed": -1}, {"max_new_tokens": 4096}, {"max_new_tokens": 0},
                        {"do_sample": None}, {"do_sample": True}, {"temperature": -1}, {"top_p": 0},
                        {"top_p": 2}, {"top_k": True}, {"top_k": -1}, {"repetition_penalty": 0},
                        {"generation_config": "override"}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                validated_decoding(self.inference(decoding=defaults | changes))
        validated_decoding(self.inference(decoding=defaults | {"do_sample": True, "temperature": 0.7, "top_p": 0.9}))

    def test_cuda_device_must_be_explicit(self):
        for device in ("cpu", "cuda", "cuda:anything", "cuda:0;bad"):
            with self.subTest(device=device), self.assertRaises(ValueError):
                TransformersEngine(device)
        self.assertEqual(TransformersEngine("cuda:0").device, "cuda:0")


if __name__ == "__main__":
    unittest.main()
