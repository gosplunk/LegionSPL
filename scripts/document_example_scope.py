"""Population compatibility for optional SPL documentation examples.

This is a relevance filter, never execution authorization. Analytical functions,
output aliases and grouping need not match the answer. Under an explicit source
population, full searches must preserve the same supported literal population;
unproven forms and additional narrowing are omitted rather than rewritten.
"""
from __future__ import annotations

from itertools import product
from functools import lru_cache

from selection_ast import SelectionSyntaxError, junction, parse_selection

_DATASETS = {'index', 'sourcetype', 'source'}
_AGGREGATES = {'stats', 'chart', 'timechart'}
# These commands do not add/drop source events. A later selection after one of
# them needs field-lineage proof that this optional-example filter does not own.
_TRANSFORMS = {'eval', 'rex', 'spath', 'rename', 'bin', 'bucket', 'fields', 'table', 'sort'}
_POST_AGGREGATE = _TRANSFORMS | {'head', 'tail'} | _AGGREGATES


def _branch_key(branch):
    atoms = set(branch)
    # A literal equality already proves presence; redundant f=* does not narrow
    # that branch. Wildcard equality beyond presence is retained exactly.
    for field, op, value in tuple(atoms):
        if op == '=' and value == '*' and any(f == field and o == '=' and v != '*' for f, o, v in atoms):
            atoms.remove((field, op, value))
    return frozenset(atoms)


def _required_branches(contract, question):
    """Use ingest-owned exact fields, not conceptual roles or writer aliases."""
    authority = contract.population_authority
    if authority.unresolved_population_terms:
        raise SelectionSyntaxError('unresolved_requested_population')
    atoms = {(p.field, p.operator, str(p.value)) for p in authority.predicates
             if p.field not in {'earliest_time', 'latest_time'}}
    if not atoms:
        if contract.predicates or contract.predicate_groups:
            raise SelectionSyntaxError('semantic_population_binding_unavailable')
        return None
    from question_intelligence import canonical_semantic_role
    roles = {canonical_semantic_role(field) for field, _, _ in atoms}
    if any(p.required and canonical_semantic_role(p.semantic_role) not in roles for p in contract.predicates):
        raise SelectionSyntaxError('semantic_population_binding_unavailable')
    equality = {}
    fixed = set()
    for field, operator, value in atoms:
        if operator == '=':
            equality.setdefault(field, set()).add(value)
        else:
            fixed.add((field, operator, value))
    choices = []
    for field, values in equality.items():
        if len(values) > 1 and '*' in values:
            values = values - {'*'}
        if len(values) > 1 and field not in _DATASETS:
            # Multiple same-field literals need the shared contract's explicit
            # set/OR representation; never guess that an AND means alternatives.
            represented = any(p.operator == 'in' and canonical_semantic_role(p.semantic_role) == canonical_semantic_role(field) and isinstance(p.value, (tuple, list))
                              and {str(v) for v in p.value} == values for p in contract.predicates)
            represented = represented or any(g.operator.casefold() == 'or'
                and all(canonical_semantic_role(p.semantic_role) == canonical_semantic_role(field) for p in g.members)
                and {str(p.value) for p in g.members} == values for g in contract.predicate_groups)
            if not represented:
                # The shared literal-population producer supplies the complete
                # natural-language same-field alternative span (including OR).
                # Inspect its tokens, never a new text-pattern approximation.
                from intent_scope import explicit_population_predicates
                from selection_ast import tokens
                _, spans = explicit_population_predicates(question)
                for start, end in spans:
                    fragment = tokens(question[start:end])
                    if (fragment and fragment[0].value == field
                            and any(t.value.casefold() == 'or' and not t.quote for t in fragment)
                            and values <= {t.value for t in fragment}):
                        represented = True
                        break
            if not represented:
                raise SelectionSyntaxError('ambiguous_requested_alternatives')
        choices.append([(field, '=', value) for value in sorted(values)])
    count = 1
    for choice in choices:
        count *= len(choice)
    if count > 16:
        raise SelectionSyntaxError('boolean_proof_budget')
    return frozenset(_branch_key((*fixed, *combination)) for combination in product(*choices))


@lru_cache(maxsize=64)
def _request_population(question):
    # Cache only immutable ingest authority/projection, never mutable full plans.
    from analyst_requirements import build_analyst_requirement_contract
    contract = build_analyst_requirement_contract(question)
    try:
        return contract.population_authority, _required_branches(contract, question), ''
    except SelectionSyntaxError as exc:
        return contract.population_authority, None, str(exc)


def assess_document_example_scope(question, query, *, requirement_contract=None):
    """Return why an optional complete example is compatible or omitted.

    Only standalone non-selecting command fragments bypass population comparison.
    Pipe-first search/where and generating/unknown commands do not receive that
    exemption. The caller still applies safety and source-provenance filters.
    """
    from analyst_requirements import parse_analyst_requirement_contract
    from query_templates import _split_pipeline
    from spl_query_normalize import normalize_search_prefix

    def result(eligible, reason):
        return {'eligible': eligible, 'reason': reason, 'authority': 'optional_document_population_filter'}

    if not isinstance(question, str) or not question.strip() or not isinstance(query, str) or not query.strip():
        return result(False, 'missing_example_or_question')
    authority, expected, proof_error = _request_population(question)
    if requirement_contract is not None:
        contract = parse_analyst_requirement_contract(requirement_contract)
        if contract is None or contract.population_authority != authority:
            return result(False, 'request_authority_mismatch')
    try:
        stripped = query.strip()
        from analyst_requirements import _unquoted_text
        if any(char in _unquoted_text(stripped) for char in '[]`'):
            return result(False, 'subsearch_or_macro_population_unproven')
        stages = _split_pipeline(stripped)
        if not stages:
            return result(False, 'missing_example')
        first = stages[0].split(None, 1)[0].casefold()
        if stripped.startswith('|') and first in (_TRANSFORMS | _AGGREGATES | {'head', 'tail'}):
            # A syntax-only fragment must stay syntax-only throughout. A later
            # search/where or generating/branch command can alter populations.
            commands = [stage.split(None, 1)[0].casefold() for stage in stages]
            if all(command in _POST_AGGREGATE for command in commands):
                return result(True, 'standalone_nonselecting_syntax_fragment')
            return result(False, 'population_selection_inside_fragment')
        if proof_error:
            return result(False, proof_error)
        if expected is None:
            return result(True, 'no_explicit_population_constraint')
        stages = _split_pipeline(normalize_search_prefix(stripped))
        selection = None
        transformed = False
        aggregate = False
        for stage in stages:
            parts = stage.split(None, 1)
            command = parts[0].casefold()
            expression = parts[1] if len(parts) > 1 else ''
            if command in {'search', 'where'}:
                if transformed or aggregate:
                    return result(False, 'selection_requires_unproven_field_lineage')
                node = parse_selection(expression, where=command == 'where')
                selection = node if selection is None else junction('and', selection, node)
            elif command in _AGGREGATES:
                aggregate = True
            elif command in _TRANSFORMS:
                transformed = True
            elif aggregate and command in _POST_AGGREGATE:
                pass
            else:
                return result(False, 'population_effect_unproven')
        if selection is None:
            return result(False, 'explicit_population_missing')
        actual = {_branch_key(branch) for branch in selection.branches()}
        if actual != expected:
            return result(False, 'explicit_population_differs_or_is_unproven')
        return result(True, 'explicit_population_preserved')
    except (SelectionSyntaxError, TypeError, ValueError):
        return result(False, 'population_proof_unavailable')


def document_example_scope_compatible(question, query, *, requirement_contract=None):
    return assess_document_example_scope(question, query, requirement_contract=requirement_contract)['eligible']
