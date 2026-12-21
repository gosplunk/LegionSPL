#!/usr/bin/env python3
"""Safety-first, no-training scaffolding for Ornith native-SFT design V1.

This module only builds immutable training views, token/loss masks, freeze maps,
and deterministic design metadata.  It never imports a model class, loads model
weights, initializes an optimizer, runs backward, or performs an optimizer step.
"""
from __future__ import annotations

import hashlib
import json
import math
import random
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

ROOT = Path(__file__).resolve().parent.parent
CORPUS_ROOT = ROOT / "benchmarks" / "spl_domain_specialization_v1_1"
DESIGN_ROOT = ROOT / "artifacts" / "spl_specialization_sft_design_v1"
UPSTREAM_METADATA_ROOT = DESIGN_ROOT / "upstream_metadata"
ALLOWED_TRAINING_SOURCE_NAMES = frozenset({"hardened_train.jsonl", "hardened_dev.jsonl"})
PROTECTED_REFERENCE_MARKERS = (
    "/artifacts/protected/",
    "/benchmarks/protected/",
    "holdout",
    "eval21",
)
FORBIDDEN_INPUT_KEYS = frozenset(
    {
        "target_spl",
        "target_response",
        "gold",
        "gold_spl",
        "validator_result",
        "validator_results",
        "parser_result",
        "semantic_result",
        "commands",
        "correct_answer",
    }
)
MODEL_REPOSITORY = "ornith-ai/Ornith-1.5-35B-A3B"
MODEL_REVISION = "10fbf86fed7ecee4a061f8b499a618f46001cac1"
CORPUS_MANIFEST_SHA256 = "7ad3361693d6d5038f9d94623e635e5502bfb02fb0235c69150373f5d4a8df46"
PARSER_OVERLAY_MANIFEST_SHA256 = "5da334b99590e9c8427b30ecf7358b17f4a72e37b89baee4432b9a4bc77d0bb0"
WRITER_PROMPT_SHA256 = "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1"
CHAT_TEMPLATE_SHA256 = "182e77dd83bd8e9ca818b240b82e28f243762cd5dda32e6eef327df7b1cd107e"
TOKENIZER_JSON_SHA256 = "5f9e4d4901a92b997e463c1f46055088b6cca5ca61a6522d1b9f64c4bb81cb42"
SAMPLING_SEED = 1701
OBJECTIVE_TARGET_SHARES = {
    "PLAN_TO_SPL": 0.45,
    "SPL_REPAIR": 0.20,
    "ADVANCED_SPL_COMPOSITION": 0.125,
    "WORKSPACE_GROUNDED_SPL": 0.125,
    "DIRECT_NL_TO_SPL": 0.10,
}
STRATEGIES = (
    "FULL_NATIVE_SFT",
    "SELECTIVE_NATIVE_UPPER_BLOCKS",
    "SELECTIVE_NATIVE_MOE",
    "SELECTIVE_NATIVE_TOP_BLOCKS_PLUS_MOE",
)


class DesignSafetyError(RuntimeError):
    """Fail-closed design-safety violation."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_json(value).encode("utf-8"))


def _looks_protected(path: Path) -> bool:
    normalized = "/" + path.as_posix().casefold().lstrip("/")
    return any(marker in normalized for marker in PROTECTED_REFERENCE_MARKERS)


def assert_training_source(path: str | Path) -> Path:
    """Allow only V1.1 train/dev JSONL, rejecting protected names before I/O."""
    candidate = Path(path)
    lexical = candidate if candidate.is_absolute() else ROOT / candidate
    if _looks_protected(lexical):
        raise DesignSafetyError("protected evaluation paths are denied before filesystem access")
    resolved = lexical.resolve(strict=True)
    allowed_root = CORPUS_ROOT.resolve(strict=True)
    if _looks_protected(resolved):
        raise DesignSafetyError("protected evaluation paths are denied")
    if resolved.parent != allowed_root or resolved.name not in ALLOWED_TRAINING_SOURCE_NAMES:
        raise DesignSafetyError(f"training source is not an allow-listed V1.1 split: {resolved}")
    if resolved.is_symlink() or not resolved.is_file():
        raise DesignSafetyError("training source must be a regular non-symlink file")
    return resolved


def iter_examples(path: str | Path) -> Iterator[dict[str, Any]]:
    source = assert_training_source(path)
    with source.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if len(line) > 2_000_000:
                raise DesignSafetyError(f"oversized JSONL record at {source.name}:{line_number}")
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise DesignSafetyError(f"invalid JSON at {source.name}:{line_number}") from exc
            if not isinstance(row, dict):
                raise DesignSafetyError(f"non-object record at {source.name}:{line_number}")
            yield row


def load_examples(path: str | Path) -> list[dict[str, Any]]:
    return list(iter_examples(path))


def writer_system_prompt() -> str:
    source = UPSTREAM_METADATA_ROOT / "writer_system_prompt.txt"
    prompt = source.read_text(encoding="utf-8")
    actual = sha256_bytes(prompt.encode("utf-8"))
    if actual != WRITER_PROMPT_SHA256:
        raise DesignSafetyError(f"frozen writer prompt changed: {actual}")
    return prompt


TRAINING_WRITER_INPUT_KEYS = (
    "analyst_goal",
    "analyst_requirement_contract",
    "analytical_plan",
    "bindings",
    "environment_scope",
    "repair_context",
    "required_outputs",
    "retrieved_context",
    "workspace_evidence",
)


def training_writer_input(writer_input: Mapping[str, Any]) -> dict[str, Any]:
    """Project only authoritative production input; remove validator answer hints."""
    projected = {key: writer_input.get(key, {} if key not in {"required_outputs", "retrieved_context"} else []) for key in TRAINING_WRITER_INPUT_KEYS}
    repair = projected.get("repair_context")
    if isinstance(repair, Mapping):
        # The faulty candidate is legitimate user-side repair context.  Detailed
        # validator findings are target-derived hints and are deliberately absent.
        projected["repair_context"] = (
            {"faulty_candidate": str(repair["faulty_candidate"])}
            if isinstance(repair.get("faulty_candidate"), str)
            else {}
        )
    else:
        projected["repair_context"] = {}
    return projected


def production_user_content(writer_input: Mapping[str, Any]) -> str:
    """Match call_ollama_json's production-facing user text exactly."""
    return "Return strict JSON only. No prose.\n\nINPUT:\n" + json.dumps(
        training_writer_input(writer_input), indent=2
    )


def production_target_content(target_response: Mapping[str, Any]) -> str:
    """Stable strict-JSON target; no prose, rationale, or thinking trace."""
    return canonical_json(dict(target_response))


def _walk_input_keys(value: Any) -> Iterator[str]:
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key)
            yield from _walk_input_keys(item)
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for item in value:
            yield from _walk_input_keys(item)


def validate_training_example(row: Mapping[str, Any]) -> None:
    example_id = str(row.get("example_id", ""))
    writer_input = row.get("writer_input")
    target = row.get("target_response")
    target_spl = row.get("target_spl")
    if not example_id or not isinstance(writer_input, Mapping) or not isinstance(target, Mapping):
        raise DesignSafetyError(f"invalid production-shaped training row: {example_id or '<missing>'}")
    tool_args = target.get("tool_args")
    if target.get("selected_tool") != "splunk_run_query" or not isinstance(tool_args, Mapping):
        raise DesignSafetyError(f"invalid target response contract: {example_id}")
    if not isinstance(target_spl, str) or tool_args.get("query") != target_spl:
        raise DesignSafetyError(f"tool_args.query does not equal target SPL: {example_id}")
    projected_input = training_writer_input(writer_input)
    bad_keys = sorted(set(_walk_input_keys(projected_input)) & FORBIDDEN_INPUT_KEYS)
    if bad_keys:
        raise DesignSafetyError(f"gold/validator key leaked into input for {example_id}: {bad_keys}")
    model_input = writer_system_prompt() + "\n" + production_user_content(projected_input)
    if target_spl and target_spl in model_input:
        raise DesignSafetyError(f"exact gold SPL leaked into model input: {example_id}")
    target_text = production_target_content(target)
    if "<think>" in target_text or "</think>" in target_text:
        raise DesignSafetyError(f"thinking content is forbidden in target: {example_id}")


class OrnithChatTemplate:
    """Render the exact pinned Jinja template without importing model weights."""

    def __init__(self, template_path: Path | None = None) -> None:
        from jinja2.sandbox import ImmutableSandboxedEnvironment

        self.path = template_path or (UPSTREAM_METADATA_ROOT / "chat_template.jinja")
        if sha256_file(self.path) != CHAT_TEMPLATE_SHA256:
            raise DesignSafetyError("chat template hash mismatch")
        environment = ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True)

        def raise_exception(message: str) -> None:
            raise DesignSafetyError(str(message))

        environment.globals["raise_exception"] = raise_exception
        environment.filters["tojson"] = lambda value: json.dumps(
            value, ensure_ascii=False, separators=(",", ":")
        )
        self._template = environment.from_string(self.path.read_text(encoding="utf-8"))

    def render(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        add_generation_prompt: bool,
        enable_thinking: bool = False,
        preserve_thinking: bool = False,
        tools: Sequence[Mapping[str, Any]] | None = None,
    ) -> str:
        return self._template.render(
            messages=list(messages),
            add_generation_prompt=add_generation_prompt,
            enable_thinking=enable_thinking,
            preserve_thinking=preserve_thinking,
            tools=tools,
            add_vision_id=False,
        )


class LocalOrnithTokenizer:
    """Pinned tokenizer.json adapter; importing tokenizers never loads model weights."""

    def __init__(self, tokenizer_path: Path | None = None) -> None:
        from tokenizers import Tokenizer

        self.path = tokenizer_path or (UPSTREAM_METADATA_ROOT / "tokenizer.json")
        if sha256_file(self.path) != TOKENIZER_JSON_SHA256:
            raise DesignSafetyError("tokenizer.json hash mismatch")
        self._tokenizer = Tokenizer.from_file(str(self.path))
        expected = {"<|im_start|>": 248045, "<|im_end|>": 248046}
        for token, token_id in expected.items():
            if self._tokenizer.token_to_id(token) != token_id:
                raise DesignSafetyError(f"unexpected token id for {token}")

    def encode_ids(self, text: str) -> list[int]:
        return self._tokenizer.encode(text, add_special_tokens=False).ids


@dataclass(frozen=True)
class TrainingViewRecord:
    example_id: str
    objective: str
    prompt_text: str
    target_json: str
    full_text: str
    input_ids: tuple[int, ...]
    labels: tuple[int, ...]
    prompt_tokens: int
    target_json_tokens: int
    assistant_target_tokens: int
    total_tokens: int

    @property
    def active_loss_tokens(self) -> int:
        return sum(label != -100 for label in self.labels)

    @property
    def digest(self) -> str:
        return sha256_json(
            {
                "example_id": self.example_id,
                "objective": self.objective,
                "input_ids": self.input_ids,
                "labels": self.labels,
            }
        )


def build_training_view_record(
    row: Mapping[str, Any],
    template: OrnithChatTemplate,
    tokenizer: LocalOrnithTokenizer,
) -> TrainingViewRecord:
    validate_training_example(row)
    system = writer_system_prompt()
    user = production_user_content(row["writer_input"])
    target_json = production_target_content(row["target_response"])
    prompt_messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    prompt_text = template.render(
        prompt_messages,
        add_generation_prompt=True,
        enable_thinking=False,
        preserve_thinking=False,
    )
    full_messages = prompt_messages + [
        {"role": "assistant", "content": target_json, "reasoning_content": ""}
    ]
    full_text = template.render(
        full_messages,
        add_generation_prompt=False,
        enable_thinking=False,
        preserve_thinking=True,
    )
    expected_full_text = prompt_text + target_json + "<|im_end|>\n"
    if full_text != expected_full_text:
        raise DesignSafetyError(f"chat-template boundary mismatch: {row.get('example_id')}")
    prompt_ids = tokenizer.encode_ids(prompt_text)
    full_ids = tokenizer.encode_ids(full_text)
    if full_ids[: len(prompt_ids)] != prompt_ids:
        raise DesignSafetyError(f"token boundary crosses assistant start: {row.get('example_id')}")
    assistant_ids = full_ids[len(prompt_ids) :]
    labels = [-100] * len(prompt_ids) + assistant_ids
    if not assistant_ids or len(labels) != len(full_ids):
        raise DesignSafetyError(f"empty or malformed assistant loss span: {row.get('example_id')}")
    return TrainingViewRecord(
        example_id=str(row["example_id"]),
        objective=str(row["objective"]),
        prompt_text=prompt_text,
        target_json=target_json,
        full_text=full_text,
        input_ids=tuple(full_ids),
        labels=tuple(labels),
        prompt_tokens=len(prompt_ids),
        target_json_tokens=len(tokenizer.encode_ids(target_json)),
        assistant_target_tokens=len(assistant_ids),
        total_tokens=len(full_ids),
    )


def nearest_rank(values: Sequence[int], quantile: float) -> int:
    if not values:
        raise ValueError("empty percentile input")
    ordered = sorted(int(value) for value in values)
    index = max(0, min(len(ordered) - 1, math.ceil(quantile * len(ordered)) - 1))
    return ordered[index]


def length_summary(values: Sequence[int]) -> dict[str, int]:
    return {
        "min": min(values),
        "median": nearest_rank(values, 0.50),
        "p90": nearest_rank(values, 0.90),
        "p95": nearest_rank(values, 0.95),
        "p99": nearest_rank(values, 0.99),
        "max": max(values),
    }


def deterministic_schedule(
    rows: Sequence[Mapping[str, Any]], seed: int = SAMPLING_SEED
) -> tuple[list[str], dict[str, Any]]:
    """One-pass, no-replacement, objective-interleaved schedule."""
    groups: dict[str, list[str]] = defaultdict(list)
    for row in rows:
        groups[str(row["objective"])].append(str(row["example_id"]))
    for objective, identifiers in groups.items():
        objective_seed = int.from_bytes(
            hashlib.sha256(f"{seed}:{objective}".encode("utf-8")).digest()[:8], "big"
        )
        random.Random(objective_seed).shuffle(identifiers)
    merged: list[tuple[float, str, int, str]] = []
    for objective, identifiers in groups.items():
        size = len(identifiers)
        for index, identifier in enumerate(identifiers):
            merged.append(((index + 0.5) / size, objective, index, identifier))
    merged.sort(key=lambda item: (item[0], item[1], item[2]))
    schedule = [item[3] for item in merged]
    if len(schedule) != len(rows) or len(set(schedule)) != len(rows):
        raise DesignSafetyError("deterministic schedule lost or duplicated an example")
    counts = Counter(str(row["objective"]) for row in rows)
    total = len(rows)
    raw_shares = {key: counts[key] / total for key in sorted(counts)}
    multipliers = {
        key: OBJECTIVE_TARGET_SHARES[key] / raw_shares[key] for key in sorted(counts)
    }
    return schedule, {
        "seed": seed,
        "algorithm": "objective_interleaved_one_pass_no_replacement_plus_loss_weighting_v1",
        "epoch_definition": "every V1.1 train example exactly once",
        "counts": dict(sorted(counts.items())),
        "raw_exposure_shares": raw_shares,
        "target_effective_loss_shares": dict(sorted(OBJECTIVE_TARGET_SHARES.items())),
        "objective_loss_multipliers": multipliers,
        "difficulty_loss_multipliers": {"ADVANCED": 1.0, "CORE": 1.0, "WORKSPACE": 1.0},
        "schedule_sha256": sha256_json(schedule),
    }


def load_tensor_inventory(path: Path | None = None) -> dict[str, dict[str, Any]]:
    source = path or (UPSTREAM_METADATA_ROOT / "safetensors_tensor_inventory.json")
    payload = json.loads(source.read_text(encoding="utf-8"))
    tensors = payload.get("tensors")
    if not isinstance(tensors, dict) or len(tensors) != 1811:
        raise DesignSafetyError("invalid safetensors tensor inventory")
    return tensors


def parameter_count(meta: Mapping[str, Any]) -> int:
    result = 1
    for dimension in meta["shape"]:
        result *= int(dimension)
    return result


def _text_layer(name: str) -> int | None:
    prefix = "model.language_model.layers."
    if not name.startswith(prefix):
        return None
    return int(name[len(prefix) :].split(".", 1)[0])


def _is_router(name: str) -> bool:
    return name.endswith(".mlp.gate.weight")


def _is_moe_non_router(name: str) -> bool:
    return any(
        marker in name
        for marker in (
            ".mlp.experts.",
            ".mlp.shared_expert.",
            ".mlp.shared_expert_gate.",
        )
    )


def strategy_trainable(name: str, strategy: str) -> bool:
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown strategy: {strategy}")
    if strategy == "FULL_NATIVE_SFT":
        return not name.startswith("mtp.")
    layer = _text_layer(name)
    if strategy == "SELECTIVE_NATIVE_UPPER_BLOCKS":
        return (layer is not None and 36 <= layer <= 39 and not _is_router(name)) or name == "model.language_model.norm.weight"
    if strategy == "SELECTIVE_NATIVE_MOE":
        return layer is not None and 36 <= layer <= 39 and (_is_moe_non_router(name) or _is_router(name))
    if strategy == "SELECTIVE_NATIVE_TOP_BLOCKS_PLUS_MOE":
        upper = layer is not None and 36 <= layer <= 39 and not _is_router(name)
        lower_moe = layer is not None and 32 <= layer <= 35 and _is_moe_non_router(name)
        return upper or lower_moe or name == "model.language_model.norm.weight"
    return False


def strategy_accounting(
    inventory: Mapping[str, Mapping[str, Any]], strategy: str
) -> dict[str, Any]:
    loadable = {name: meta for name, meta in inventory.items() if not name.startswith("mtp.")}
    trainable_names = sorted(name for name in loadable if strategy_trainable(name, strategy))
    total = sum(parameter_count(meta) for meta in loadable.values())
    trainable = sum(parameter_count(loadable[name]) for name in trainable_names)
    trainable_layers = sorted({layer for name in trainable_names if (layer := _text_layer(name)) is not None})
    expert_layers = sorted(
        {layer for name in trainable_names if _is_moe_non_router(name) and (layer := _text_layer(name)) is not None}
    )
    router_layers = sorted(
        {layer for name in trainable_names if _is_router(name) and (layer := _text_layer(name)) is not None}
    )
    freeze_map = {name: name in set(trainable_names) for name in sorted(loadable)}
    return {
        "strategy": strategy,
        "loadable_parameters": total,
        "trainable_parameters": trainable,
        "frozen_parameters": total - trainable,
        "trainable_percent": round(100.0 * trainable / total, 6),
        "trainable_tensor_count": len(trainable_names),
        "trainable_transformer_blocks": trainable_layers,
        "trainable_expert_blocks": expert_layers,
        "trainable_routed_expert_instances": len(expert_layers) * 256,
        "router_trainable": bool(router_layers),
        "trainable_router_blocks": router_layers,
        "trainable_module_names": trainable_names,
        "freeze_map_sha256": sha256_json(freeze_map),
        "trainable_module_fingerprint": sha256_json(trainable_names),
    }


def gibibytes(byte_count: int | float) -> float:
    return round(float(byte_count) / (1024**3), 3)


def static_memory_model(loadable_parameters: int, trainable_parameters: int) -> dict[str, Any]:
    frozen = loadable_parameters - trainable_parameters
    components = {
        "resident_frozen_bf16_weights_gib": gibibytes(frozen * 2),
        "resident_trainable_bf16_weights_gib": gibibytes(trainable_parameters * 2),
        "bf16_gradients_gib": gibibytes(trainable_parameters * 2),
        "fp32_master_weights_gib": gibibytes(trainable_parameters * 4),
        "fp32_adam_first_moment_gib": gibibytes(trainable_parameters * 4),
        "fp32_adam_second_moment_gib": gibibytes(trainable_parameters * 4),
    }
    components["static_subtotal_gib"] = round(sum(components.values()), 3)
    return components


def cross_tab(rows_by_split: Mapping[str, Sequence[Mapping[str, Any]]]) -> dict[str, Any]:
    cells: Counter[tuple[str, str, str, int, str]] = Counter()
    for split, rows in rows_by_split.items():
        for row in rows:
            cells[
                (
                    str(row["objective"]),
                    str(row["complexity"]),
                    str(row["source_family"]),
                    int(row["composition_depth"]),
                    split,
                )
            ] += 1
    records = [
        {
            "objective": key[0],
            "difficulty": key[1],
            "capability_family": key[2],
            "composition_depth": key[3],
            "split": key[4],
            "count": count,
        }
        for key, count in sorted(cells.items())
    ]
    train = list(rows_by_split.get("train", []))
    advanced_by_objective = Counter(
        str(row["objective"]) for row in train if str(row["complexity"]) == "ADVANCED"
    )
    depth4_by_objective = Counter(
        str(row["objective"]) for row in train if int(row["composition_depth"]) >= 4
    )
    command_counts = Counter(command for row in train for command in row.get("commands", []))
    function_counts = Counter(function for row in train for function in row.get("functions", []))
    capability_counts = Counter(str(row["source_family"]) for row in train)
    return {
        "schema_version": "objective_difficulty_capability_depth_cross_tab_v1",
        "difficulty_field": "complexity",
        "capability_family_field": "source_family",
        "cell_count": len(records),
        "cells": records,
        "train_advanced_exposure": {
            "train_examples": len(train),
            "difficulty_advanced_count": sum(advanced_by_objective.values()),
            "difficulty_advanced_by_objective": dict(sorted(advanced_by_objective.items())),
            "composition_depth_gte_4_count": sum(depth4_by_objective.values()),
            "composition_depth_gte_4_by_objective": dict(sorted(depth4_by_objective.items())),
            "capability_family_counts": dict(sorted(capability_counts.items())),
            "command_counts": dict(sorted(command_counts.items())),
            "function_counts": dict(sorted(function_counts.items())),
        },
    }


def design_run_id(
    *,
    training_view_hash: str,
    strategy: str,
    module_fingerprint: str,
    hyperparameter_fingerprint: str,
    seed: int,
) -> str:
    fields = {
        "model_revision": MODEL_REVISION,
        "corpus_manifest": CORPUS_MANIFEST_SHA256,
        "training_view": training_view_hash,
        "strategy": strategy,
        "modules": module_fingerprint,
        "hyperparameters": hyperparameter_fingerprint,
        "seed": seed,
    }
    return "ornsftv1-" + sha256_json(fields)[:20]
