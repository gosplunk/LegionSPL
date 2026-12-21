"""Contract-owned recovery guidance and non-analytical public projection.

These helpers do not generate SPL or certify a candidate's meaning. All
population, aggregation, ranking and safety checks remain at their owners.
"""
from __future__ import annotations


def public_projection_correction(contract, query: str, failures: list[str]):
    from analyst_requirements import _literal_query_output_fields, _query_output_projection
    if contract is None or not contract.output_projection:
        return None
    # An explicit final projection that contradicts the request is a proposal
    # defect to repair. Only implicit aggregate/helper columns are projected.
    if _query_output_projection(query) is not None:
        return None
    required = list(contract.output_projection)
    visible = _literal_query_output_fields(query)
    if not set(required) < visible:
        return None
    # Dropping columns cannot fix analytical failures. Other checks and runtime
    # proofs must succeed before this certificate can authorize completion.
    remaining = [f for f in failures if f != "EXACT_OUTPUT_SCHEMA_MISMATCH"]
    # Numeric default-sort equivalence is proved later by the native census
    # producer. Schema-only projection must not prevent that producer from
    # running; the numeric failure itself remains a blocking requirement.
    if any(not f.startswith('REQUIRED_NUMERIC_SORT_MISSING:') for f in remaining):
        return None
    import hashlib
    return {"mode": "implicit_helper_projection", "columns": required,
            "dropped_columns": sorted(visible - set(required)),
            "candidate_sha256": hashlib.sha256(query.encode()).hexdigest(),
            "pending_numeric_type_checks": remaining,
            "meaning_changed": False, "runtime_schema_check_required": True}


def repair_contract_feedback(contract, args: dict, reason: str):
    from analyst_requirements import parse_analyst_requirement_contract
    c = parse_analyst_requirement_contract(contract)
    if c is None:
        return {"validation_defect": reason, "authority": "original_question"}
    ranking = [{"kind": x.kind, "literal": x.value}
               for x in c.required_literals if 'sort' in x.kind or 'rank' in x.kind]
    # Keep literal output and ordered ranking requirements, not a model plan or
    # a reference query. Full contract remains available in the existing packet.
    feedback = {"validation_defect": reason, "final_columns": list(c.output_projection),
                "ranking": ranking, "ranking_contract": dict(c.ranking),
                "time_authority": {k: args.get(k) for k in ('earliest_time', 'latest_time')},
                "collection_limit": args.get('row_limit'),
                "repair_stage": "SPL before execution; never re-sort a truncated result table",
                "preserve": "original population, measures, paths, units and request-owned limits"}
    if 'SORT' in reason or 'RANK' in reason:
        feedback['sort_syntax'] = ('A detached minus applies globally to following fields. '
                                  'Use attached per-field signs for mixed directions; '
                                  'sort all requested keys before head/limit. '
                                  'sort 0 disables the default sort cap, not the sort direction.')
    if 'SPL_COUNT_EMPTY_ARGUMENT' in reason:
        feedback['syntax_defect'] = ('On the configured SPL stats dialect, count() has an empty '
                                    'field specifier and expands to count(*); it is not bare '
                                    'event count. Preserve the requested event-count meaning.')
    if any(item.kind == 'epoch_bucket' for item in c.derivations) and '%' in str(args.get('query', '')):
        feedback['bucket_representation'] = (
            'Modulo subtraction can preserve different decimal scales and split '
            'one numeric epoch into several SPL grouping keys. Mathematical '
            'equality does not prove grouping identity. Use a representation-stable '
            'bucket construction while preserving the requested width, origin, '
            'population, output alias and ordering.')
    return feedback
