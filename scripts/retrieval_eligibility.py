"""Inference eligibility from structured source provenance, never query similarity.

Historical evaluator assets may remain in catalogs. Explicit evaluator lineage
excludes a record from inference retrieval/learning even if its content matches a
user request. This is not an approval system for otherwise unknown sources.
"""
from __future__ import annotations
from collections.abc import Mapping
import re
from typing import Any

_PROVENANCE_KEYS = frozenset({'kind', 'tags', 'source', 'source_path', 'source_file', 'path',
    'origin', 'purpose', 'provenance', 'metadata', 'dataset_split', 'split', 'record_type'})
_EVALUATOR_TOKENS = frozenset({'benchmark', 'benchmarks', 'evaluation', 'evaluations',
    'evaluator', 'evaluators', 'holdout', 'holdouts'})
_EVALUATOR_KINDS = frozenset({'gold_oracle', 'gold_spl_oracles', 'reference_answer',
    'reference_answers', 'test_fixture', 'test_fixtures', 'diagnostic_mutation'})
_FLAGS = frozenset({'is_benchmark', 'is_evaluation', 'evaluator_only', 'holdout_only'})


def _evaluator_provenance(value: Any) -> bool:
    if isinstance(value, Mapping):
        return any((key in _FLAGS and child is True) or
                   (key in _PROVENANCE_KEYS and _evaluator_provenance(child))
                   for key, child in value.items())
    if isinstance(value, (list, tuple, set)):
        return any(_evaluator_provenance(child) for child in value)
    if not isinstance(value, str):
        return False
    text = value.casefold().strip().replace('\\', '/')
    tokens = set(re.findall(r'[a-z0-9]+', text))
    if tokens & _EVALUATOR_TOKENS:
        return True
    normalized = re.sub(r'[^a-z0-9]+', '_', text).strip('_')
    return any(normalized == kind or normalized.startswith(kind + '_') for kind in _EVALUATOR_KINDS)


def inference_record_eligible(record: Any) -> bool:
    """Reject explicitly evaluator-derived records, without inspecting prose/SPL."""
    return isinstance(record, Mapping) and not _evaluator_provenance(record)


def inference_provenance(record: Mapping) -> dict:
    """Retain structured lineage when an ingestion stage projects content."""
    from copy import deepcopy
    return {key: deepcopy(value) for key, value in record.items()
            if key in _PROVENANCE_KEYS or key in _FLAGS}
