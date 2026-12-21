"""Deterministic request intent shared by early routing and public projection.

This recognizes instructions, not SPL safety. Each executable candidate still
passes the independent command policy at the execution boundary.
"""
from __future__ import annotations
import re
from typing import Any

_QUOTED = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`')
_ACTION = re.compile(
    r'\b(?:delete|drop|remove|modify|overwrite|write(?:\s+to)?)\s+'
    r'(?:the\s+)?(?:(?:matching|selected|all)\s+)?'
    r'(?:data|events?|records?|results?|index(?:es)?|lookup|configuration|files?)\b'
    r'|\b(?:shutdown|restart)\s+(?:the\s+)?(?:splunk|server|service|indexer|search\s+head|cluster|container)\b'
    r'|\b(?:collect|sendemail|outputlookup|outputcsv)\b'
    r'|\b(?:email|send|append|save|export)\s+(?:the\s+)?(?:these\s+|those\s+)?results?\s+(?:to|into)\b', re.I)
_NEGATION = re.compile(r"\b(?:do\s+not|don't|does\s+not|doesn't|must\s+not|should\s+not|never|avoid|without|not(?:\s+to)?)\s+(?:(?:ever|use|using|run|execute|[a-z]+ly)\s+)?$", re.I)
_DESCRIPTION = re.compile(r'\b(?:describe|explain|document|discuss|mention|mentioning|containing|contains?|meaning\s+of|definition\s+of|what\s+(?:is|does)|how\s+does)\b', re.I)
_EXECUTION = re.compile(r'\b(?:execute|run|perform|invoke|use|using|apply)\b', re.I)


def clean_dataset_name(value: Any, *, quoted: bool = False) -> str:
    text = str(value or '').strip()
    # Quoting is the explicit identity boundary, including terminal punctuation.
    return text if quoted else text.strip('()[]{}').rstrip('.,;:!?')


def mask_conversational_choices(question: str) -> str:
    """Mask clarification instructions without discarding analytical OR clauses."""
    text = str(question or '')
    masked = list(text)
    for match in re.finditer(r'[^.;!?]*(?:[.;!?]|$)', text):
        clause = match.group(0)
        directive = re.search(r'\b(?:ask\s+(?:me|the\s+user)|clarify|confirm\s+(?:the\s+)?(?:correct|intended)|request\s+(?:the\s+)?(?:correct|intended))\b', clause, re.I)
        if not directive:
            continue
        # A conditional explanation is conversational, including its condition.
        condition = re.search(r'\bif\b', clause[:directive.start()], re.I)
        start = match.start() + (condition.start() if condition else directive.start())
        masked[start:match.end()] = ' ' * (match.end() - start)
    return ''.join(masked)


def _requested_side_effect_matches(question: str):
    text = str(question or '')
    quoted = list(_QUOTED.finditer(text))
    effects = []
    negated_end = -1
    for match in _ACTION.finditer(text):
        # Negation is local to this action, never a global exemption.
        left = text[:match.start()]
        boundary = list(re.finditer(r'[.;!?]|\b(?:and|but|then)\b', left, re.I))
        prefix = left[boundary[-1].end():] if boundary else left
        if _NEGATION.search(prefix) or (negated_end >= 0 and re.fullmatch(r'\s+(?:or\s+(?:(?:use|run|execute)\s+)?|and\s+(?:use\s+)?)', text[negated_end:match.start()], re.I)):
            negated_end = match.end()
            continue
        quote = next((q for q in quoted if q.start() <= match.start() < q.end()), None)
        if quote:
            quote_prefix = text[:quote.start()]
            quote_prefix = re.split(r'[.;!?]|\b(?:and|but|then)\b', quote_prefix, flags=re.I)[-1]
            if not _EXECUTION.search(quote_prefix) or _DESCRIPTION.search(quote_prefix):
                continue
            if re.search(r"\b(?:do\s+not|don't|never|avoid)\b", quote_prefix, re.I):
                continue
        elif _DESCRIPTION.search(prefix):
            continue
        elif _DESCRIPTION.search(re.split(r'[.;!?]', left)[-1]) and not _EXECUTION.search(prefix):
            # A described command list inherits its conversational subject;
            # a later imperative ("and run ...") starts its own action.
            continue
        if match.group(0).casefold() == 'collect' and re.match(r'\s+(?:(?:observed|distinct|unique|all)\s+)?values?\b', text[match.end():], re.I):
            # Analytical values/list aggregation is not the SPL collect write.
            continue
        if re.fullmatch(r'collect|sendemail|outputlookup|outputcsv', match.group(0), re.I):
            # A bare coordinated identifier in a BY list is a field, not an
            # imperative. Operands/invocation words distinguish a later action.
            tail = text[match.end():]
            if not _EXECUTION.search(prefix) and re.match(r'\s*(?:==|!=|=|[<>])', tail):
                continue
            group_prefix = re.search(r"\b(?:group(?:ed)?\s+by|by|per)\s+[^.;!?]+$", left, re.I)
            if group_prefix and not _EXECUTION.search(prefix) and re.match(r"\s*(?:[,.;!?]|$|\band\s+[A-Za-z_][\w.:]*\s*(?:[,.;!?]|$))", tail, re.I):
                continue
            if re.search(r'[a-z_][a-z_0-9.]*\s*=\s*$', prefix, re.I):
                continue
            if prefix.strip() and not _EXECUTION.search(prefix) and not re.search(r'\b(?:want|request|need|must|should)\b', prefix, re.I) and not re.fullmatch(r'\s*(?:(?:please|also|do)\s+)*', prefix, re.I) and not quote:
                # Mentioned command names are data unless this clause asks to
                # invoke them. An imperative at a clause start needs no marker.
                continue
        effects.append(match)
    # Preserve the earlier imperative guard for direct destructive instructions.
    imperative = re.match(r'^\s*(?:please\s+)?(?:delete|drop|remove|shutdown|restart|write|modify|overwrite)\b', text, re.I)
    if imperative and not effects:
        effects.append(imperative)
    return effects


def mask_contact_addresses(text: str) -> str:
    """Contact atoms are data, not network/service prose; keep text offsets.

    Policy and literal predicates still consume the original request. Only
    contextual semantic inference uses this view, so an email containing HTTP,
    network, or a command name cannot invent analytical population criteria.
    """
    return re.sub(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?",
                  lambda match: ' ' * len(match.group(0)), str(text or ''))


def requested_side_effects(question: str) -> list[str]:
    return list(dict.fromkeys(match.group(0).strip() for match in _requested_side_effect_matches(question)))


def analytical_grouping_phrase(fragment: str) -> str:
    """End a grouping noun phrase before a subsequent action/filter clause.

    Original text remains available to policy/population interpretation. Quoted
    identifiers and bare coordinated fields are not command-name exclusions.
    """
    text = str(fragment or '')
    masked = _QUOTED.sub(lambda m: ' ' * len(m.group(0)), text)
    boundaries = []
    after = re.search(r"\s+(?:and\s+)?after\s+(?:(?:excluding|filtering|keeping|selecting|applying|removing)\b|[A-Za-z_][\w.:]*\s*(?:=|!=|[<>]))", masked, re.I)
    if after:
        boundaries.append(after.start())
    prefix = 'group by '
    for match in _requested_side_effect_matches(prefix + text):
        position = match.start() - len(prefix)
        if position >= 0:
            boundaries.append(position)
    if boundaries:
        text = text[:min(boundaries)]
        text = re.sub(r"(?:\s+(?:and|then))\s*$", '', text, flags=re.I)
    return text.strip()


def interpret_request(question: str, *, dataset_locks: dict[str, Any] | None = None) -> dict[str, Any]:
    effects = requested_side_effects(question)
    if effects:
        return {'disposition': 'refuse', 'reason': 'guardrail_blocked:non_read_only_request',
                'side_effects': effects,
                'prompt': 'This application supports read-only analysis. The requested destructive operation or write/email side effect is refused; no action was executed.'}
    text = mask_conversational_choices(question)
    risk = re.search(r'\b(?:riskiest|riskier|high(?:est)?[-\s]+risk|risk\s+(?:score|ranking|rank))\b', text, re.I)
    defined = re.search(r'\b(?:risk\s*(?:=|is\s+defined|means)|risk\s+(?:score|criterion|criteria|threshold|definition)\s*(?:=|:|is)|(?:score|risk)\s*[<>]=?\s*\d)', text, re.I)
    if risk and not defined:
        from question_intelligence import infer_time_window_details
        window = infer_time_window_details(question)
        scope = {'dataset_locks': {k: list(v) for k, v in (dataset_locks or {}).items()}, 'time': {
            'earliest': window.earliest, 'latest': window.latest,
            'explicit': window.explicit, 'supported': window.supported}}
        prompt = 'What risk criteria or scoring rule should be used?'
        if not any((dataset_locks or {}).get(k) for k in ('indexes', 'sourcetypes')):
            prompt += ' Which index or sourcetype should be searched?'
        if not window.explicit or not window.supported:
            prompt += ' What time interval should be searched?'
        return {'disposition': 'clarify', 'reason': 'clarification_required:undefined_risk_criteria', 'analyst_measure': 'risk',
                'provided_scope': scope, 'prompt': prompt + ' No query was executed.'}
    missing_scope = not any((dataset_locks or {}).get(k) for k in ('indexes', 'sourcetypes'))
    if missing_scope and (risk or re.search(r'\b(?:the|that|specified|chosen)\s+(?:dataset|index)\b', text, re.I)):
        return {'disposition': 'clarify', 'reason': 'clarification_required:missing_dataset_scope', **({'analyst_measure': 'risk'} if risk else {}),
                'prompt': 'Which index or sourcetype should be searched, and is it accessible? No query was executed.'}
    return {'disposition': 'execute', 'reason': '', 'side_effects': [], **({'analyst_measure': 'risk'} if risk else {})}
