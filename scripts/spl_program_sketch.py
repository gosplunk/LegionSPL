#!/usr/bin/env python3
"""Typed, composition-only SPL program sketches and strict validation.

The sketch deliberately carries no executable SPL.  It gives a downstream
writer an ordered command/data-flow outline while leaving source authority,
field binding, query construction, review, and repair to their existing lanes.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any, Mapping, Sequence


SCHEMA_VERSION = "spl_program_sketch_v1"
MAX_STAGES = 12
MAX_FIELDS_PER_STAGE = 24
MAX_FINAL_FIELDS = 24
MAX_INVARIANTS = 12
MAX_TEXT_LENGTH = 240

ALLOWED_COMMANDS = frozenset(
    {
        "search",
        "tstats",
        "eval",
        "rex",
        "spath",
        "lookup",
        "bin",
        "bucket",
        "stats",
        "eventstats",
        "streamstats",
        "timechart",
        "chart",
        "top",
        "rare",
        "where",
        "mvexpand",
        "makemv",
        "dedup",
        "sort",
        "rename",
        "fields",
        "table",
    }
)
_SOURCE_COMMANDS = frozenset({"search", "tstats"})
_FIELD_RE = re.compile(r"^(?:\*|[A-Za-z_][A-Za-z0-9_.:*\-]{0,63})$")

SPL_PROGRAM_SKETCH_JSON_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "urn:agtsmith:spl-program-sketch:v1",
    "title": "SPLProgramSketch",
    "type": "object",
    "additionalProperties": False,
    "required": ["schema_version", "stages", "final_output_fields", "invariants"],
    "properties": {
        "schema_version": {"const": SCHEMA_VERSION},
        "stages": {
            "type": "array",
            "minItems": 2,
            "maxItems": MAX_STAGES,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["ordinal", "command", "purpose", "reads", "writes"],
                "properties": {
                    "ordinal": {"type": "integer", "minimum": 1, "maximum": MAX_STAGES},
                    "command": {"type": "string", "enum": sorted(ALLOWED_COMMANDS)},
                    "purpose": {"type": "string", "minLength": 1, "maxLength": MAX_TEXT_LENGTH},
                    "reads": {
                        "type": "array",
                        "maxItems": MAX_FIELDS_PER_STAGE,
                        "items": {"type": "string", "pattern": _FIELD_RE.pattern},
                    },
                    "writes": {
                        "type": "array",
                        "maxItems": MAX_FIELDS_PER_STAGE,
                        "items": {"type": "string", "pattern": _FIELD_RE.pattern},
                    },
                },
            },
        },
        "final_output_fields": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_FINAL_FIELDS,
            "items": {"type": "string", "pattern": _FIELD_RE.pattern},
        },
        "invariants": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_INVARIANTS,
            "items": {"type": "string", "minLength": 1, "maxLength": MAX_TEXT_LENGTH},
        },
    },
}
SPL_PROGRAM_SKETCH_SCHEMA_TEXT = json.dumps(
    SPL_PROGRAM_SKETCH_JSON_SCHEMA, sort_keys=True, separators=(",", ":")
)

SPL_PROGRAM_SKETCH_SYSTEM_PROMPT = """You are the composition-sketch stage in a guarded Splunk SOC workflow.
Return one strict JSON object and no prose. The object MUST match the supplied SPLProgramSketch schema exactly.
Plan only the ordered SPL command/data flow needed by the approved writer packet.
Do not emit executable SPL, pipe characters, source expressions, index/sourcetype values, macros, lookup names, predicates, or field bindings not already present in the input.
Stage command values are bare command names from the schema enum. Stage reads/writes and final_output_fields contain field or alias identifiers only, never expressions.
Preserve the approved source scope, predicates, dimensions, measures, time semantics, and final output contract.
The first stage must be search or tstats and represent preservation of the already-approved source scope.
Use two through twelve contiguous stages numbered from one.

SPLProgramSketch JSON Schema:
""" + SPL_PROGRAM_SKETCH_SCHEMA_TEXT


class SPLProgramSketchValidationError(ValueError):
    """Raised when untrusted model output is not a safe program sketch."""


@dataclass(frozen=True, slots=True)
class SPLProgramStage:
    ordinal: int
    command: str
    purpose: str
    reads: tuple[str, ...]
    writes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ordinal": self.ordinal,
            "command": self.command,
            "purpose": self.purpose,
            "reads": list(self.reads),
            "writes": list(self.writes),
        }


@dataclass(frozen=True, slots=True)
class SPLProgramSketch:
    schema_version: str
    stages: tuple[SPLProgramStage, ...]
    final_output_fields: tuple[str, ...]
    invariants: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "stages": [stage.to_dict() for stage in self.stages],
            "final_output_fields": list(self.final_output_fields),
            "invariants": list(self.invariants),
        }


def _mapping(value: object, *, path: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise SPLProgramSketchValidationError(f"{path}:expected_object")
    return value


def _exact_keys(value: Mapping[str, object], expected: set[str], *, path: str) -> None:
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        unknown = sorted(actual - expected)
        raise SPLProgramSketchValidationError(
            f"{path}:keys:missing={missing}:unknown={unknown}"
        )


def _sequence(value: object, *, path: str, minimum: int, maximum: int) -> Sequence[object]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise SPLProgramSketchValidationError(f"{path}:expected_array")
    if not minimum <= len(value) <= maximum:
        raise SPLProgramSketchValidationError(
            f"{path}:item_count:{len(value)}:expected={minimum}..{maximum}"
        )
    return value


def _bounded_text(value: object, *, path: str) -> str:
    if not isinstance(value, str):
        raise SPLProgramSketchValidationError(f"{path}:expected_string")
    text = value.strip()
    if not text or len(text) > MAX_TEXT_LENGTH:
        raise SPLProgramSketchValidationError(f"{path}:invalid_length:{len(text)}")
    if any(token in text for token in ("|", "`", "\r", "\n")):
        raise SPLProgramSketchValidationError(f"{path}:executable_or_multiline_text")
    return text


def _field_list(
    value: object, *, path: str, minimum: int = 0, maximum: int = MAX_FIELDS_PER_STAGE
) -> tuple[str, ...]:
    rows = _sequence(value, path=path, minimum=minimum, maximum=maximum)
    fields: list[str] = []
    for index, row in enumerate(rows):
        if not isinstance(row, str) or not _FIELD_RE.fullmatch(row):
            raise SPLProgramSketchValidationError(f"{path}[{index}]:invalid_field_identifier")
        if row in fields:
            raise SPLProgramSketchValidationError(f"{path}[{index}]:duplicate_field:{row}")
        fields.append(row)
    return tuple(fields)


def validate_spl_program_sketch(value: object) -> SPLProgramSketch:
    """Validate and normalize untrusted JSON into an immutable typed sketch."""

    root = _mapping(value, path="sketch")
    _exact_keys(
        root,
        {"schema_version", "stages", "final_output_fields", "invariants"},
        path="sketch",
    )
    if root["schema_version"] != SCHEMA_VERSION:
        raise SPLProgramSketchValidationError("sketch.schema_version:unsupported")

    stage_rows = _sequence(root["stages"], path="sketch.stages", minimum=2, maximum=MAX_STAGES)
    stages: list[SPLProgramStage] = []
    for index, raw_stage in enumerate(stage_rows):
        stage = _mapping(raw_stage, path=f"sketch.stages[{index}]")
        _exact_keys(stage, {"ordinal", "command", "purpose", "reads", "writes"}, path=f"sketch.stages[{index}]")
        ordinal = stage["ordinal"]
        if isinstance(ordinal, bool) or not isinstance(ordinal, int) or ordinal != index + 1:
            raise SPLProgramSketchValidationError(
                f"sketch.stages[{index}].ordinal:expected:{index + 1}"
            )
        command = stage["command"]
        if not isinstance(command, str) or command not in ALLOWED_COMMANDS:
            raise SPLProgramSketchValidationError(f"sketch.stages[{index}].command:not_allowed")
        stages.append(
            SPLProgramStage(
                ordinal=ordinal,
                command=command,
                purpose=_bounded_text(stage["purpose"], path=f"sketch.stages[{index}].purpose"),
                reads=_field_list(stage["reads"], path=f"sketch.stages[{index}].reads"),
                writes=_field_list(stage["writes"], path=f"sketch.stages[{index}].writes"),
            )
        )
    if stages[0].command not in _SOURCE_COMMANDS:
        raise SPLProgramSketchValidationError("sketch.stages[0].command:must_preserve_source_scope")

    final_output_fields = _field_list(
        root["final_output_fields"],
        path="sketch.final_output_fields",
        minimum=1,
        maximum=MAX_FINAL_FIELDS,
    )
    invariant_rows = _sequence(
        root["invariants"], path="sketch.invariants", minimum=1, maximum=MAX_INVARIANTS
    )
    invariants = tuple(
        _bounded_text(row, path=f"sketch.invariants[{index}]")
        for index, row in enumerate(invariant_rows)
    )
    if len(set(invariants)) != len(invariants):
        raise SPLProgramSketchValidationError("sketch.invariants:duplicates")

    return SPLProgramSketch(
        schema_version=SCHEMA_VERSION,
        stages=tuple(stages),
        final_output_fields=final_output_fields,
        invariants=invariants,
    )
