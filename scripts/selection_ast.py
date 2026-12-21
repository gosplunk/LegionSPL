"""Bounded, exact-field Boolean representation for SPL search/where proof.

Parsing is not authorization. In particular a NOT node cannot be lowered to
inequality without an independent population proof about missing/MV values.
"""
from __future__ import annotations

from dataclasses import dataclass
import re


class SelectionSyntaxError(ValueError):
    pass


_FIELD = r"[A-Za-z_][\w.:-]*"
_TOKEN = re.compile(r'''\s*(?:("(?:\\.|[^"\\])*")|('(?:\\.|[^'\\])*')|(<=|>=|!=|==|=|<|>)|([(),])|([^\s(),<>=!\[\]|]+))''')


@dataclass(frozen=True)
class Token:
    value: str
    quote: str = ""

    def spl(self):
        return self.quote + self.value + self.quote


def tokens(expression):
    result, pos = [], 0
    while pos < len(expression):
        if not expression[pos:].strip():
            break
        match = _TOKEN.match(expression, pos)
        if not match:
            raise SelectionSyntaxError("unrecognized_selection_syntax")
        raw = next(v for v in match.groups() if v is not None)
        quote = raw[0] if match.group(1) is not None or match.group(2) is not None else ""
        result.append(Token(raw[1:-1] if quote else raw, quote))
        pos = match.end()
        if len(result) > 512:
            raise SelectionSyntaxError("boolean_proof_budget")
    return result


@dataclass(frozen=True)
class Selection:
    kind: str
    children: tuple["Selection", ...] = ()
    field: Token | None = None
    operator: str = ""
    value: Token | None = None

    def spl(self):
        if self.kind == 'raw_term':
            return self.value.spl()
        if self.kind == "comparison":
            if self.operator == "isnum":
                return "isnum(" + self.field.spl() + ")"
            return self.field.spl() + self.operator + self.value.spl()
        if self.kind == "not":
            return "NOT (" + self.children[0].spl() + ")"
        if self.kind == "true":
            return ""
        return "(" + (" " + self.kind.upper() + " ").join(child.spl() for child in self.children) + ")"

    def branches(self, *, casefold_fields=False, authorized_negations=frozenset()):
        if self.kind == "not":
            child = self.children[0]
            if child.kind == "comparison" and child.operator == "=" and (child.field.value, child.value.value) in authorized_negations:
                field = child.field.value.casefold() if casefold_fields else child.field.value
                return [[(field, "not_eq", child.value.value)]]
            raise SelectionSyntaxError("negated_selection")
        if self.kind == "true":
            return [[]]
        if self.kind == "comparison":
            field = self.field.value.casefold() if casefold_fields else self.field.value
            return [[(field, self.operator, self.value.value)]]
        if self.kind == 'raw_term':
            # A proof atom for Splunk's quoted event search, not a guessed
            # extracted field or a rewrite to field substring matching.
            return [[('_raw', 'search_term', self.value.value)]]
        result = [[]] if self.kind == "and" else []
        for child in self.children:
            incoming = child.branches(casefold_fields=casefold_fields, authorized_negations=authorized_negations)
            result = [a + b for a in result for b in incoming] if self.kind == "and" else result + incoming
            if len(result) > 16:
                raise SelectionSyntaxError("boolean_proof_budget")
        return result


def junction(kind, *children):
    items = []
    for child in children:
        if child.kind == "true":
            if kind == "or":
                return child
            continue
        items.extend(child.children if child.kind == kind else (child,))
    if not items:
        return Selection("true")
    return items[0] if len(items) == 1 else Selection(kind, tuple(items))


def parse_selection(expression, *, where=False, max_set_values=16):
    stream = tokens(expression)
    pos = 0

    def peek(word):
        return pos < len(stream) and not stream[pos].quote and stream[pos].value.upper() == word

    def field_operand(token):
        if not re.fullmatch(_FIELD, token.value):
            raise SelectionSyntaxError("unsupported_selection_expression")
        if where and (token.quote == '"' or (any(char in token.value for char in '.:-') and token.quote != "'")):
            raise SelectionSyntaxError("where_field_identifier_requires_single_quotes")
        return token

    def factor(depth):
        nonlocal pos
        if depth > 32:
            raise SelectionSyntaxError("boolean_proof_budget")
        if peek("NOT"):
            pos += 1
            return Selection("not", (factor(depth + 1),))
        if peek("("):
            pos += 1
            result = low(depth + 1)
            if not peek(")"):
                raise SelectionSyntaxError("unbalanced_selection")
            pos += 1
            return result
        function = stream[pos].value.casefold() if pos < len(stream) else ""
        if (not where and pos < len(stream) and stream[pos].quote == '"'
                and (pos + 1 == len(stream) or stream[pos+1].value not in {'=', '==', '!=', '<', '>', '<=', '>='})):
            value = stream[pos]
            if not value.value or any(c in value.value for c in '*?') or any(ord(c) < 32 for c in value.value):
                raise SelectionSyntaxError('unsupported_raw_search_literal')
            pos += 1
            return Selection('raw_term', value=value)
        if where and function in {"isnotnull", "isnum"} and pos + 3 < len(stream):
            if stream[pos+1].value != "(" or stream[pos+3].value != ")":
                raise SelectionSyntaxError("unsupported_presence_expression")
            field = field_operand(stream[pos+2])
            pos += 4
            return Selection("comparison", field=field, operator="isnum" if function == "isnum" else "=", value=Token("true" if function == "isnum" else "*"))
        infix_in = pos + 2 < len(stream) and not stream[pos+1].quote and stream[pos+1].value.upper() == "IN" and stream[pos+2].value == "("
        function_in = where and function == "in" and pos + 3 < len(stream) and stream[pos+1].value == "(" and stream[pos+3].value == ","
        if infix_in or function_in:
            field = field_operand(stream[pos] if infix_in else stream[pos+2])
            pos += 3 if infix_in else 4
            values = []
            while pos < len(stream) and not peek(")"):
                value = stream[pos]
                if where and value.quote == "'":
                    raise SelectionSyntaxError("where_field_reference")
                if not value.quote and (value.value.upper() in {"AND", "OR", "NOT", "(", ","} or (where and not re.fullmatch(r"-?\d+(?:\.\d+)?", value.value))):
                    raise SelectionSyntaxError("unsupported_set_value")
                values.append(Selection("comparison", field=field, operator="=", value=value))
                pos += 1
                if peek(","):
                    pos += 1
                    if peek(")"):
                        raise SelectionSyntaxError("missing_set_value")
                elif not peek(")"):
                    raise SelectionSyntaxError("missing_set_separator")
                if len(values) > max_set_values:
                    raise SelectionSyntaxError("boolean_proof_budget")
            if not values or not peek(")"):
                raise SelectionSyntaxError("unbalanced_set")
            pos += 1
            return junction("or", *values)
        if pos + 2 >= len(stream):
            raise SelectionSyntaxError("bare_search_term")
        field = field_operand(stream[pos])
        operator, value = stream[pos+1], stream[pos+2]
        if operator.quote or operator.value not in {"=", "==", "!=", "<", ">", "<=", ">="}:
            raise SelectionSyntaxError("unsupported_selection_expression")
        if not value.quote and value.value.upper() in {"AND", "OR", "NOT", "(", ")", ","}:
            raise SelectionSyntaxError("missing_comparison_value")
        if where and (value.quote == "'" or (not value.quote and not re.fullmatch(r"-?\d+(?:\.\d+)?", value.value))):
            raise SelectionSyntaxError("where_field_reference")
        pos += 3
        return Selection("comparison", field=field, operator="=" if operator.value == "==" else operator.value, value=value)

    def high(depth):
        nonlocal pos
        result = factor(depth)
        while pos < len(stream) and not peek(")"):
            if where:
                if peek("OR"):
                    break
                if peek("AND"):
                    pos += 1
                result = junction("and", result, factor(depth))
            else:
                if not peek("OR"):
                    break
                pos += 1
                result = junction("or", result, factor(depth))
        return result

    def low(depth):
        nonlocal pos
        result = high(depth)
        while pos < len(stream) and not peek(")"):
            if where:
                if not peek("OR"):
                    raise SelectionSyntaxError("unsupported_boolean")
                pos += 1
                result = junction("or", result, high(depth))
            else:
                if peek("AND"):
                    pos += 1
                result = junction("and", result, high(depth))
        return result

    result = low(0) if stream else Selection("true")
    if pos != len(stream):
        raise SelectionSyntaxError("unconsumed_selection")
    return result


def project_scalar_negations(selection, conditional_inequalities=frozenset()):
    """Return hypothetical inequality, safe superset and exact source fields.

    The first return value is only a proof obligation until a complete native
    presence/scalar witness is bound to it. It is never executable rewriting.
    """
    if selection.kind == "not":
        child = selection.children[0]
        if child.kind != "comparison" or child.operator != "=" or "*" in child.value.value or "?" in child.value.value:
            raise SelectionSyntaxError("unsupported_negation")
        return Selection("comparison", field=child.field, operator="!=", value=child.value), Selection("true"), {child.field.value}
    if selection.kind in {"comparison", "true", "raw_term"}:
        if selection.kind == "comparison" and selection.operator == "!=" and (selection.field.value, selection.value.value) in conditional_inequalities:
            return selection, Selection("true"), {selection.field.value}
        return selection, selection, set()
    lowered, population, fields = [], [], set()
    for child in selection.children:
        proof, prefix, needed = project_scalar_negations(child, conditional_inequalities)
        lowered.append(proof)
        population.append(prefix)
        fields.update(needed)
    return junction(selection.kind, *lowered), junction(selection.kind, *population), fields
