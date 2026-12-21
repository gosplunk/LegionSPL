"""Render and interpret literal field operands in their actual SPL context."""
import re


def eval_field_operand(field):
    """Preserve exact field identity; special names need single-quote syntax."""
    value = str(field)
    if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', value):
        return value
    return "'" + value.replace('\\', '\\\\').replace("'", "\\'") + "'"


def coalesce_expression(fields, *, always_coalesce=False):
    operands = [eval_field_operand(field) for field in fields]
    if not operands:
        return ''
    if len(operands) == 1 and not always_coalesce:
        return operands[0]
    return 'coalesce(' + ','.join(operands) + ')'


def literal_field_operand(value, *, context):
    """Return an exact source name only for a supported context's field syntax.

    Stats field arguments use bare or double-quoted names. Eval operands use
    bare simple names or single-quoted names; a dotted bare eval token is an
    expression, and a double-quoted eval token is a string, not a field.
    """
    value = str(value).strip()
    field = r"[A-Za-z_][A-Za-z0-9_.:-]*"
    if context == "stats":
        match = re.fullmatch(rf'(?:({field})|"({field})")', value)
    elif context == "eval":
        match = re.fullmatch(rf"(?:([A-Za-z_][A-Za-z0-9_]*)|'({field})')", value)
    else:
        raise ValueError("unsupported_field_operand_context")
    return next((item for item in match.groups() if item is not None), None) if match else None
