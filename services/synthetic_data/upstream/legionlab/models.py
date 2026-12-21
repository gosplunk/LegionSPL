"""Versioned local contract. Shared SPLJudge contracts are external and read-only."""
from dataclasses import dataclass, asdict, field
from enum import Enum
from typing import Any


class Pool(str, Enum):
    TRAINING_GENERATION = "TRAINING_GENERATION"
    DEVELOPMENT = "DEVELOPMENT"
    PROMOTION = "PROMOTION"
    CONFIRMATION = "CONFIRMATION"
    DISPOSABLE_QUALIFICATION = "DISPOSABLE_QUALIFICATION"


class LabError(ValueError):
    pass


class GateError(LabError):
    pass


@dataclass(frozen=True)
class Field:
    path: str
    kind: str
    optional: bool = False
    nullable: bool = False
    multivalue: bool = False


@dataclass(frozen=True)
class Environment:
    family: str
    layout: str
    index: str
    sourcetype: str
    fields: dict[str, Field]
    vendor: str
    population: int = 4
    timezone: str = "+00:00"
    time_format: str = "iso8601"
    duplicate_stride: int = 0

    def to_dict(self) -> dict[str, Any]:
        value=asdict(self)
        if not self.duplicate_stride:value.pop('duplicate_stride')
        return value


@dataclass(frozen=True)
class Operation:
    name: str
    output: dict[str, str]
    ordered: bool = True
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass
class Scenario:
    scenario_id: str
    generator_version: str
    seed: str
    difficulty: int
    data_family_id: str
    environment: dict[str, Any]
    typed_field_contract: dict[str, Any]
    request: str
    operation: dict[str, Any]
    required_output: dict[str, str]
    fixture_hash: str
    oracle_hash: str
    mutations: list[dict[str, str]]
    provenance: dict[str, Any]
    benchmark_use_class: str
    events: list[dict[str, Any]]
    oracle: list[dict[str, Any]]
    reference_spl: str
    schema_version: str = "legionlab.local-adapter/1"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
