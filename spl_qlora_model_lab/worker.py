"""Optional external GPU worker, never imported by the Pi controller.

Run only on an explicitly allocated GPU worker. Checkpoint manifests reference
local files; startup hashes every artifact and rejects changing/partial files.
The service loads frozen local Transformers/PEFT models, with no downloads or
training. This module has no mandatory torch dependency for controller/tests.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
import time

from .contracts import Checkpoint, ContractError, InferenceContract, digest, require_digest, thaw


def publish_readiness(*, base_path, adapter_path, inference, checkpoint_metadata, output):
    """Publish a small atomic receipt on the worker; never copy model weights.

    The training owner decides when a checkpoint is complete. This helper then
    hashes stable files, validates the recipe and publishes without overwriting
    previous evidence. It neither stops training nor writes inside model dirs.
    """
    from dataclasses import replace
    inference = InferenceContract.from_dict(inference)
    roots = {"base": Path(base_path).resolve(strict=True),
             "adapter": Path(adapter_path).resolve(strict=True) if adapter_path else None}
    output = Path(output).resolve()
    if output.exists() or any(root and output.is_relative_to(root) for root in roots.values()):
        raise ContractError("readiness output must be new and outside immutable model directories")
    output.parent.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(output.parent).free < 512*1024*1024:
        raise OSError("worker disk reserve exhausted before readiness publication")
    maps = {}
    for kind, root in roots.items():
        maps[kind] = {name: hash_file(root / name)[0] for name in sorted(CompletedSnapshot._file_set(root))} if root else {}
    body = dict(checkpoint_metadata)
    body.update(base_weight_digest=files_digest(maps["base"]), inference_digest=inference.digest,
                tokenizer_revision=inference.tokenizer_revision, readiness_digest="0"*64, ready=True,
                adapter_digest=files_digest(maps["adapter"]) if roots["adapter"] else None)
    checkpoint = Checkpoint.from_dict(body)
    ready_body = {key: value for key, value in checkpoint.to_dict().items() if key != "readiness_digest"}
    checkpoint = replace(checkpoint, readiness_digest=digest({"checkpoint": ready_body,
                          "base_files": maps["base"], "adapter_files": maps["adapter"]}))
    envelope = {"checkpoint": checkpoint.to_dict(), "inference": inference.to_dict(),
                "base_path": str(roots["base"]), "adapter_path": str(roots["adapter"]) if roots["adapter"] else None,
                "base_files": maps["base"], "adapter_files": maps["adapter"]}
    snapshot = CompletedSnapshot(envelope)
    snapshot.ensure_unchanged()
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=output.parent, prefix=".model-lab-ready-", delete=False) as stream:
            temp_name = Path(stream.name)
            json.dump(envelope, stream, indent=2, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        snapshot.ensure_unchanged()
        # Atomic no-replace publication, including concurrent publishers.
        os.link(temp_name, output)
    finally:
        if temp_name:
            temp_name.unlink(missing_ok=True)
    return envelope


def _fingerprint(stat):
    # ctime catches rewrites whose owner restores the previous mtime; inode
    # and device catch path replacement. Content is hashed at admission.
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def hash_file(path):
    before = path.stat()
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(block)
    after = path.stat()
    if _fingerprint(before) != _fingerprint(after):
        raise ContractError("partially written/changing checkpoint artifact")
    return sha.hexdigest(), _fingerprint(after)


def files_digest(hashes):
    return digest(hashes)


def validated_decoding(inference):
    """Pure preflight; model defaults cannot silently change decoding policy."""
    import math
    params = thaw(inference.decoding)
    seed = params.pop("seed", None)
    if type(seed) is not int or not 0 <= seed < 2**63:
        raise ContractError("frozen nonnegative integer seed required")
    maximum = params.get("max_new_tokens")
    if type(maximum) is not int or not 1 <= maximum <= inference.max_context:
        raise ContractError("frozen max_new_tokens outside context capacity")
    if type(params.get("do_sample")) is not bool:
        raise ContractError("frozen explicit do_sample required")
    if set(params) - {"max_new_tokens", "temperature", "do_sample", "top_p", "top_k", "repetition_penalty"}:
        raise ContractError("unsupported decoding parameter")
    for name in ("temperature", "top_p", "repetition_penalty"):
        value = params.get(name)
        if value is not None and (type(value) not in (int, float) or not math.isfinite(value)):
            raise ContractError("decoding controls require finite numbers")
    if params.get("temperature", 0) < 0 or (params["do_sample"] and params.get("temperature", 0) <= 0):
        raise ContractError("sampling requires explicit positive temperature")
    if "top_p" in params and not 0 < params["top_p"] <= 1:
        raise ContractError("top_p outside (0,1]")
    if "top_k" in params and (type(params["top_k"]) is not int or params["top_k"] < 0):
        raise ContractError("top_k must be nonnegative integer")
    if "repetition_penalty" in params and params["repetition_penalty"] <= 0:
        raise ContractError("repetition_penalty must be positive")
    return seed, params


def validate_runtime_versions(inference, actual):
    expected = inference.hardware.get("runtime_versions")
    if not isinstance(expected, dict) and not hasattr(expected, "items"):
        raise ContractError("inference must freeze torch/transformers/peft/cuda runtime_versions")
    if dict(expected) != actual:
        raise ContractError("worker runtime versions differ from inference freeze")


class CompletedSnapshot:
    """Read-only worker-local readiness bundle published atomically by the owner.

    envelope = {checkpoint,inference,base_path,adapter_path,base_files,adapter_files}
    File maps are relative path -> SHA256. No paths or files cross to controller.
    """
    def __init__(self, envelope):
        if set(envelope) != {"checkpoint", "inference", "base_path", "adapter_path", "base_files", "adapter_files"}:
            raise ContractError("invalid worker readiness envelope")
        self.checkpoint = Checkpoint.from_dict(envelope["checkpoint"])
        self.inference = InferenceContract.from_dict(envelope["inference"])
        if self.checkpoint.inference_digest != self.inference.digest:
            raise ContractError("inference readiness mismatch")
        if self.checkpoint.tokenizer_revision != self.inference.tokenizer_revision:
            raise ContractError("tokenizer readiness mismatch")
        self.base_path = Path(envelope["base_path"]).resolve(strict=True)
        self.adapter_path = Path(envelope["adapter_path"]).resolve(strict=True) if envelope["adapter_path"] else None
        self.stats = {}
        self.directory_files = {}
        for kind, root, declared, expected in (
            ("base", self.base_path, envelope["base_files"], self.checkpoint.base_weight_digest),
            ("adapter", self.adapter_path, envelope["adapter_files"], self.checkpoint.adapter_digest),
        ):
            if root is None:
                if declared or expected is not None:
                    raise ContractError("adapter readiness missing local artifacts")
                continue
            if not root.is_dir() or not isinstance(declared, dict) or not declared:
                raise ContractError("completed artifact file map required")
            for name, sha in declared.items():
                if not isinstance(name, str):
                    raise ContractError("artifact names must be relative strings")
                require_digest(sha, "artifact hash")
                if name.lower().endswith((".bin", ".pt", ".pth", ".pkl", ".pickle")):
                    raise ContractError("pickle checkpoint content prohibited")
                path = (root / name).resolve(strict=True)
                if not path.is_relative_to(root) or not path.is_file():
                    raise ContractError("checkpoint file escapes worker-owned directory")
                actual, stat = hash_file(path)
                if actual != sha:
                    raise ContractError("checkpoint artifact hash mismatch")
                self.stats[path] = stat
            if files_digest(declared) != expected:
                raise ContractError(f"{kind} aggregate artifact digest mismatch")
            # Hash all files that model loaders might consume; unlisted weights,
            # tokenizer/config or custom code cannot influence inference.
            actual_files = self._file_set(root)
            if actual_files != set(declared):
                raise ContractError("unlisted checkpoint directory content; publish a dedicated immutable snapshot")
            self.directory_files[root] = frozenset(actual_files)
            if not any(name.endswith(".safetensors") for name in declared):
                raise ContractError("safetensors weights required; pickle model loading prohibited")
        if self.adapter_path:
            self._validate_adapter_recipe()
        readiness = {"checkpoint": {k: v for k, v in self.checkpoint.to_dict().items() if k != "readiness_digest"},
                     "base_files": envelope["base_files"], "adapter_files": envelope["adapter_files"]}
        if digest(readiness) != self.checkpoint.readiness_digest:
            raise ContractError("atomic completion receipt digest mismatch")

    def ensure_unchanged(self):
        for root, expected in self.directory_files.items():
            if self._file_set(root) != expected:
                raise ContractError("checkpoint directory changed after qualification")
        for path, expected in self.stats.items():
            stat = path.stat()
            if _fingerprint(stat) != expected:
                raise ContractError("checkpoint changed after qualification")

    @staticmethod
    def _file_set(root):
        result = set()
        for path in root.rglob("*"):
            if path.is_symlink():
                raise ContractError("symlinks are not immutable checkpoint artifacts")
            if path.is_file():
                result.add(str(path.relative_to(root)).replace(os.sep, "/"))
        return result

    def _validate_adapter_recipe(self):
        if not {"adapter_config.json", "adapter_model.safetensors"} <= self.directory_files[self.adapter_path]:
            raise ContractError("PEFT adapter requires adapter_config.json and adapter_model.safetensors")
        raw = (self.adapter_path / "adapter_config.json").read_bytes()
        if len(raw) > 1024 * 1024:
            raise ContractError("adapter config exceeds readiness quota")
        try:
            config = json.loads(raw)
        except (ValueError, UnicodeError) as exc:
            raise ContractError("invalid PEFT adapter config") from exc
        if not isinstance(config, dict) or config.get("peft_type") != "LORA" or config.get("task_type") != "CAUSAL_LM":
            raise ContractError("worker supports causal-LM LoRA adapters only")
        recipe = self.checkpoint.recipe
        expected = {
            "r": recipe.get("r"), "lora_alpha": recipe.get("alpha", recipe.get("lora_alpha")),
            "lora_dropout": recipe.get("dropout", recipe.get("lora_dropout")),
            "target_modules": thaw(recipe.get("modules", recipe.get("target_modules"))),
        }
        if any(value is None for value in expected.values()):
            raise ContractError("checkpoint recipe must freeze rank/alpha/dropout/modules")
        if type(expected["r"]) is not int or expected["r"] < 1 or type(expected["lora_alpha"]) not in (int, float) or expected["lora_alpha"] <= 0:
            raise ContractError("LoRA rank/alpha must be positive")
        if type(expected["lora_dropout"]) not in (int, float) or not 0 <= expected["lora_dropout"] < 1:
            raise ContractError("LoRA dropout outside [0,1)")
        modules = expected["target_modules"]
        if not (isinstance(modules, str) and modules or isinstance(modules, list) and modules and all(isinstance(item, str) and item for item in modules)):
            raise ContractError("LoRA target modules must be explicit names/regex")
        for key, value in expected.items():
            actual = config.get(key)
            if key == "target_modules" and isinstance(value, list) and isinstance(actual, list):
                actual, value = sorted(actual), sorted(value)
            if actual != value:
                raise ContractError("adapter recipe differs from completion receipt")
        if config.get("base_model_name_or_path") not in (self.checkpoint.base_repo, str(self.base_path)):
            raise ContractError("adapter base model differs from frozen checkpoint")
        if config.get("revision") not in (None, self.checkpoint.base_revision):
            raise ContractError("adapter base revision differs from frozen checkpoint")


class TransformersEngine:
    """Local safetensors only, explicit CUDA/precision, serialized model loading."""
    def __init__(self, device="cuda:0"):
        if not isinstance(device, str) or re.fullmatch(r"cuda:[0-9]+", device) is None:
            raise ValueError("this optional engine requires an explicitly allocated CUDA worker")
        self.device = device
        self.loaded = None
        self.model, self.tokenizer = None, None
        self.lock = threading.Lock()

    def generate(self, snapshot, prompt):
        inference = snapshot.inference
        if inference.engine != "transformers-peft" or inference.quantization not in ("bf16", "nf4-bf16-double"):
            raise ContractError("engine/quantization has no implemented frozen recipe")
        seed, params = validated_decoding(inference)
        import torch
        import transformers
        import peft
        from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
        if not torch.cuda.is_available():
            raise RuntimeError("allocated CUDA device unavailable")
        validate_runtime_versions(inference, {"torch": str(torch.__version__), "transformers": str(transformers.__version__),
            "peft": str(peft.__version__), "cuda": str(torch.version.cuda)})
        if inference.hardware.get("gpu_name") != torch.cuda.get_device_name(self.device):
            raise ContractError("GPU identity differs from inference freeze")
        with self.lock:
            snapshot.ensure_unchanged()
            if self.loaded != snapshot.checkpoint.digest:
                self.model, self.tokenizer, self.loaded = None, None, None
                gc.collect()
                torch.cuda.empty_cache()
                kwargs = {"local_files_only": True, "trust_remote_code": False,
                          "use_safetensors": True, "torch_dtype": torch.bfloat16,
                          "device_map": {"": self.device}}
                if inference.quantization == "nf4-bf16-double":
                    kwargs["quantization_config"] = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                              bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
                self.tokenizer = AutoTokenizer.from_pretrained(snapshot.base_path, local_files_only=True, trust_remote_code=False)
                self.tokenizer.chat_template = inference.template
                self.model = AutoModelForCausalLM.from_pretrained(snapshot.base_path, **kwargs)
                if snapshot.adapter_path:
                    from peft import PeftModel
                    self.model = PeftModel.from_pretrained(self.model, snapshot.adapter_path, is_trainable=False, local_files_only=True)
                self.model.eval()
                self.loaded = snapshot.checkpoint.digest
            messages = [{"role": "system", "content": inference.system_prompt},
                        {"role": "user", "content": json.dumps(prompt, sort_keys=True)}]
            text = self.tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
            inputs = self.tokenizer(text, return_tensors="pt").to(self.device)
            input_tokens = inputs["input_ids"].shape[-1]
            if input_tokens + params["max_new_tokens"] > inference.max_context:
                raise ContractError("frozen context capacity exceeded")
            torch.manual_seed(seed)
            torch.cuda.reset_peak_memory_stats(self.device)
            started = time.monotonic()
            with torch.inference_mode():
                output = self.model.generate(**inputs, **params)
            torch.cuda.synchronize(self.device)
            snapshot.ensure_unchanged()
            response = self.tokenizer.decode(output[0, input_tokens:], skip_special_tokens=True)
            return response, {"inference_seconds": time.monotonic()-started, "input_tokens": input_tokens,
                              "output_tokens": int(output.shape[-1])-input_tokens,
                              "gpu_vram_peak_bytes": torch.cuda.max_memory_allocated(self.device)}


class WorkerRegistry:
    def __init__(self, envelopes, engine):
        snapshots = [CompletedSnapshot(e) for e in envelopes]
        if not snapshots or len({s.inference.digest for s in snapshots}) != 1:
            raise ContractError("worker must freeze one identical inference contract")
        self.snapshots = {s.checkpoint.checkpoint_id: s for s in snapshots}
        if len(self.snapshots) != len(snapshots):
            raise ContractError("duplicate checkpoint identity")
        if len({(s.checkpoint.base_repo, s.checkpoint.base_revision, s.checkpoint.base_weight_digest) for s in snapshots}) != 1:
            raise ContractError("worker registry must use one identical frozen base model")
        self.inference = snapshots[0].inference
        self.engine = engine

    def identity(self):
        for snapshot in self.snapshots.values():
            snapshot.ensure_unchanged()
        return {"worker_identity": self.inference.worker_identity, "inference_digest": self.inference.digest,
                "checkpoints": {key: {"checkpoint_digest": s.checkpoint.digest, "ready": True} for key, s in self.snapshots.items()}}

    def infer(self, request):
        if set(request) != {"checkpoint_id", "checkpoint_digest", "inference_digest", "input"}:
            raise ContractError("invalid inference request fields")
        snapshot = self.snapshots[request["checkpoint_id"]]
        if request["checkpoint_digest"] != snapshot.checkpoint.digest or request["inference_digest"] != self.inference.digest:
            raise ContractError("inference identity mismatch")
        expected = {"case_id", "prompt", "indexes", "sourcetypes", "fields", "earliest", "latest", "tenant_field", "tenant_value",
                    "field_schema", "source_provenance"}
        if not isinstance(request["input"], dict) or set(request["input"]) != expected:
            raise ContractError("worker accepts grounding only, never oracle/holdout answers")
        snapshot.ensure_unchanged()
        response, costs = self.engine.generate(snapshot, request["input"])
        snapshot.ensure_unchanged()
        return {k: request[k] for k in ("checkpoint_id", "checkpoint_digest", "inference_digest")} | {
            "case_id": request["input"]["case_id"], "response": response, "costs": costs}


def make_worker_server(registry, token, *, port=8799):
    if not token or len(token) < 24:
        raise ValueError("MODEL_LAB_WORKER_TOKEN with at least 24 characters required")
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            self.dispatch(False)
        def do_POST(self):
            self.dispatch(True)
        def dispatch(self, post):
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), ("Bearer " + token).encode()):
                self.respond(401, {"error": "unauthorized"})
                return
            try:
                if not post and self.path == "/identity":
                    value = registry.identity()
                elif post and self.path == "/infer":
                    size = int(self.headers.get("Content-Length", "0"))
                    if size < 1 or size > 128*1024 or self.headers.get("Transfer-Encoding"):
                        raise ContractError("request outside bounds")
                    value = registry.infer(json.loads(self.rfile.read(size)))
                else:
                    self.respond(404, {"error": "not_found"})
                    return
                self.respond(200, value)
            except (ContractError, KeyError, ValueError, TypeError, OSError):
                self.respond(409, {"error": "snapshot_or_request_invalid"})
            except Exception:
                self.respond(503, {"error": "worker_resource_or_engine_failure"})
        def respond(self, code, value):
            data = json.dumps(value, allow_nan=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
    # Serve through an authorized TLS reverse proxy or SSH local tunnel. The
    # raw listener never opens a LAN interface or auto-establishes SSH access.
    class Server(ThreadingHTTPServer):
        daemon_threads = True
        slots = threading.BoundedSemaphore(4)
        def process_request(self, request, address):
            if not self.slots.acquire(blocking=False):
                request.close()
                return
            request.settimeout(120)
            try:
                super().process_request(request, address)
            except BaseException:
                self.slots.release()
                raise
        def process_request_thread(self, request, address):
            try:
                super().process_request_thread(request, address)
            finally:
                self.slots.release()
    server = Server(("127.0.0.1", port), Handler)
    return server


def main():
    parser = argparse.ArgumentParser(description="External allocated GPU worker only; never launch on Pi")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("readiness_files", nargs="+")
    serve.add_argument("--port", type=int, default=8799)
    serve.add_argument("--device", default="cuda:0")
    publish = sub.add_parser("publish")
    publish.add_argument("--base-path", required=True)
    publish.add_argument("--adapter-path")
    publish.add_argument("--inference-json", required=True)
    publish.add_argument("--checkpoint-json", required=True)
    publish.add_argument("--output", required=True)
    args = parser.parse_args()
    if args.command == "publish":
        envelope = publish_readiness(base_path=args.base_path, adapter_path=args.adapter_path,
                    inference=json.loads(Path(args.inference_json).read_text()),
                    checkpoint_metadata=json.loads(Path(args.checkpoint_json).read_text()), output=args.output)
        print(json.dumps({"checkpoint_id": envelope["checkpoint"]["checkpoint_id"], "status": "READY",
                          "readiness_digest": envelope["checkpoint"]["readiness_digest"]}))
        return
    registry = WorkerRegistry([json.loads(Path(p).read_text()) for p in args.readiness_files], TransformersEngine(args.device))
    server = make_worker_server(registry, os.environ.get("MODEL_LAB_WORKER_TOKEN"), port=args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
