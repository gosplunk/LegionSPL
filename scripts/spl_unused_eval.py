"""Bounded proof that a pure eval is discarded by the next closed stats stage.

This is proof metadata only. Candidate SPL and its syntax remain unchanged.
"""
import re


def unused_eval_before_stats(stages, position):
    if position < 0 or position + 1 >= len(stages):
        return None
    match = re.fullmatch(r'(?i:eval)\s+([A-Za-z][A-Za-z0-9_]*)\s*=\s*(.{1,4096})',
                         str(stages[position]).strip(), re.S)
    if not match:
        return None
    target, expression = match.groups()
    # Internal/indexed fields can have implicit command semantics.
    if target in {'index', 'sourcetype', 'source', 'host'}:
        return None
    from analyst_derivations import _function_arguments
    arguments = _function_arguments(expression, 'coalesce')
    if not arguments or len(arguments) > 32:
        return None
    # Both a field and a dotted concatenation operand are pure expressions here;
    # their VALUES are deliberately not interpreted or granted field identity.
    atom = r'''(?:[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|[+-]?\d+(?:\.\d+)?|(?i:null)\(\))'''
    if not all(re.fullmatch(atom, value.strip()) for value in arguments):
        return None
    following = str(stages[position + 1]).strip()
    if not re.match(r'(?i:stats)\s', following):
        return None
    from analyst_requirements import _closed_fields_before_stage, _query_aggregate_output_bindings
    closed = _closed_fields_before_stage([following])
    if closed is None:
        return None
    bindings = _query_aggregate_output_bindings('search index=* | ' + following)
    from spl_field_expressions import literal_field_operand
    inputs = set()
    for _, argument, _ in bindings:
        if not argument:
            continue
        field = literal_field_operand(argument, context='stats')
        if field is None:
            return None
        inputs.add(field)
    grouped = re.search(r'(?i:\sby\s)(.*)$', following)
    if grouped:
        inputs.update(re.findall(r'[A-Za-z_][A-Za-z0-9_.:]*', grouped.group(1)))
    if target in inputs:
        return None
    return {'kind': 'unused_pure_eval', 'effect': 'discarded_by_closed_aggregation',
            'output': target, 'expression_family': 'coalesce_atoms',
            'next_stage': position + 1, 'aggregate_inputs': sorted(inputs)}
