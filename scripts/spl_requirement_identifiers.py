"""Typed model-facing identifiers alongside the immutable analyst contract.

Concept vocabulary, literal source fields, derived outputs, and final column
aliases are different namespaces. This projection never invents a binding or
changes the contract used by validation.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib

REQUIREMENT_IDENTIFIER_GUIDANCE = (
    "Use requirement_identifier_guide.grouping_requirements: semantic roles, literal source fields and derived outputs are distinct. "
    "Role dimensions are not SPL identifiers. Contract measure names are logical identifiers; preserve explicit output aliases "
    "and required_output_columns spelling/case from the question. "
    "If request_interpretation is refuse/clarify, return selected_tool=none, an empty query and that disposition; no executable subset. "
    "A literal measure input must remain that exact field; coalesce can change its values and null population. "
    "Role normalizations only implement separately requested concepts. "
    "Population operator not_eq means exclude matching field=value using NOT equality; it does not mean strict !=. "
    "Preserve required presence; alternative inequalities need native domain verification. "
    "Use population_boolean_context for source-proven grouping. Flat predicates lack AND/OR: repeated same-field equalities "
    "can mean F=A AND F=B on multivalue data. Preserve original parentheses and connectives; unknown provenance does not authorize guessing. "
    "Derivation kinds are not commands; use eval output=expression, not AS. "
    "Sampled fields are not a function list or proof of absent _raw paths."
)


def literal_measure_fields(raw):
    from analyst_requirements import compact_contract
    return sorted({str(item['field']) for item in compact_contract(raw).get('measures', [])
                   if item.get('required', True) and item.get('field_is_literal') and item.get('field')})


def requirement_scoped_field_hints(raw, contract):
    """Keep observed facts while withholding optional coalesce substitutions.

    Verified bindings for separately requested concepts are supplied by the
    field strategy. Profile/discovery hints cannot replace literal measures.
    The original diagnostic source remains unchanged.
    """
    result = deepcopy(raw) if isinstance(raw, dict) else {}
    literals = literal_measure_fields(contract)
    if literals:
        result.pop('coalesce_hints', None)
        discovery = result.get('field_discovery')
        if isinstance(discovery, dict):
            discovery.pop('coalesce_hints', None)
    return result


def requirement_identifier_guide(raw, *, question=""):
    from analyst_requirements import compact_contract
    from question_intelligence import canonical_semantic_role

    contract = compact_contract(raw)
    derived = {item['output']: item for item in contract.get('derivations', [])
               if isinstance(item, dict) and item.get('output')}
    literals = [str(item['value']) for item in contract.get('required_literals', [])
                if item.get('kind') == 'literal_dimension' and item.get('value')]
    groups = []
    for dimension in contract.get('dimensions', []):
        outputs = [output for output in derived if output.casefold() == str(dimension).casefold()]
        if not outputs:
            outputs = [output for output in derived
                       if canonical_semantic_role(output) == canonical_semantic_role(dimension)]
        if len(outputs) == 1:
            output = outputs[0]
            groups.append({'kind': 'derived_output', 'output_field': output,
                           'derivation': deepcopy(derived[output])})
            continue
        if outputs:
            groups.append({'kind': 'ambiguous_derived_identifier', 'identifier': dimension,
                           'candidate_outputs': outputs, 'binding_status': 'unresolved'})
            continue
        fields = [field for field in literals
                  if canonical_semantic_role(field) == canonical_semantic_role(dimension)]
        if fields:
            groups.append({'kind': 'literal_source_fields', 'source_fields': list(dict.fromkeys(fields))})
        else:
            groups.append({'kind': 'semantic_role', 'semantic_role': dimension})
    from population_boolean_context import original_population_boolean_clauses
    authority = contract.get('population_authority', {})
    bound = bool(question) and hashlib.sha256(question.encode()).hexdigest() == authority.get('question_sha256')
    clauses, unresolved = original_population_boolean_clauses(question) if bound else ([], ['original_question_binding_unavailable'])
    population_context = {'original_question_sha256': authority.get('question_sha256'),
                          'question_binding_verified': bound, 'source_proven_clauses': clauses,
                          'flat_scope_limitations': unresolved, 'flat_predicate_connective': 'not_inferred',
                          'required_predicate_groups': deepcopy(contract.get('predicate_groups', [])),
                          'scope': 'Recorded source clauses retain their original connectives. Flat-scope limitations do not override supported required_predicate_groups; the full original contract governs verification. Preserve remaining original-question constraints without guessing connectives.'}
    from request_interpretation import interpret_request
    interpretation = interpret_request(question, dataset_locks=contract.get('dataset_locks', {})) if bound else None
    from report_language import report_context
    report = report_context(question, contract.get('output_projection')) if bound else {}
    requested_source = report.get('requested_source')
    if requested_source:
        for group in groups:
            if group.get('source_fields') == [requested_source['output']]:
                group.clear()
                group.update(kind='derived_output', output_field=requested_source['output'],
                             requested_source=requested_source.copy())
    return {
        **({'report': report} if report else {}),
        'request_interpretation': interpretation,
        'population_boolean_context': population_context,
        'grouping_requirements': groups,
        'population_operator_meanings': {'not_eq': 'NOT (field=value): exclude matching events; preserve any separately requested field presence. Do not assume strict != is equivalent.'},
        'literal_measure_inputs': literal_measure_fields(contract),
        'required_output_columns': list(contract.get('required_outputs', [])),
        'literal_output_projection': list(contract.get('output_projection', [])),
        'output_column_order': 'Preserve literal_output_projection in this exact order when provided.',
        'dimension_identifiers': 'Contract dimensions are semantic roles unless identified here as literal source fields or derived outputs. A role identifier is not an SPL field or an output alias.',
        'measure_identifiers': 'Contract measure names identify analytical requirements. They do not override explicit required output column names; keep aggregate functions and input fields while applying the requested aliases.',
        'source_field_evidence': 'Use exact observed source names and verified semantic bindings. Field existence alone does not prove a conceptual mapping, value meaning, or equivalence to a requested output alias.',
    }
