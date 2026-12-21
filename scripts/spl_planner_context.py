"""Project deterministic semantic hints without granting them output-name authority."""
from __future__ import annotations

from copy import deepcopy
from typing import Any


def planner_shape_guidance(hints: dict[str, Any], requirement_contract: Any) -> dict[str, Any]:
    """Keep analytical structure; literal output names belong to the request.

    No role-to-alias matching is guessed here. A canonical semantic role helps
    select an operation or eventual field binding, but is not a required SPL
    result column. Ratios/intersections keep their internal references intact.
    """
    from analyst_requirements import parse_analyst_requirement_contract

    projected = deepcopy(hints)
    contract = parse_analyst_requirement_contract(requirement_contract)
    exact_outputs = list(dict.fromkeys(
        item.value for item in (contract.required_literals if contract else [])
        if item.kind == "exact_output_field" and item.required
    ))
    if contract and contract.output_projection:
        exact_outputs = list(contract.output_projection)
    if not exact_outputs:
        return projected
    original_outputs = projected.get("output_fields", [])
    original_dimensions = projected.pop("dimensions", [])
    projected["semantic_dimensions"] = original_dimensions
    projected["output_fields"] = exact_outputs
    projected["output_name_authority"] = "analyst_exact_projection"
    projected["advisory_alias_hints"] = {
        "source": "deterministic_semantic_shape_inference",
        "output_fields": original_outputs,
        "dimensions": original_dimensions,
        "authority": "semantic_concepts_only_not_required_output_names",
    }
    for measure in projected.get("measures", []):
        if isinstance(measure, dict) and "name_hint" in measure:
            measure["advisory_name_hint"] = measure.pop("name_hint")
    return projected
