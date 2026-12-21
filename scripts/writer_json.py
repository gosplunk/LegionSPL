"""Conservative transport normalization shared with the LegionSPL evaluator."""
import json
import math
import re


_FENCE = re.compile(r'[ \t\r\n]*```json[ \t]*\r?\n(.+?)\r?\n```[ \t\r\n]*', re.DOTALL)
_WRITER_KEYS = {'selected_tool', 'tool_args', 'confidence', 'reason', 'caveats'}
_ARGS = {'query', 'earliest_time', 'latest_time', 'row_limit'}


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate writer JSON key')
        obj[key] = value
    return obj


def _invalid_constant(value):
    raise ValueError('invalid writer JSON constant')


def writer_json_text(raw, role='writer'):
    """Unwrap a single finished SPL tool object, preserving its exact JSON bytes.

    Completion checks belong to the caller. Everything else passes through to
    the same strict provider, schema, scope and query checks as before.
    """
    if role != 'writer' or not isinstance(raw, str) or '```' not in raw:
        return raw
    block = _FENCE.fullmatch(raw)
    if not block or '```' in block[1]:
        return raw
    inner = block[1]
    try:
        obj = json.loads(inner, object_pairs_hook=_unique, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        return raw
    if not isinstance(obj, dict) or set(obj) != _WRITER_KEYS or obj['selected_tool'] != 'splunk_run_query':
        return raw
    args = obj['tool_args']
    if not isinstance(args, dict) or set(args) != _ARGS:
        return raw
    if any(not isinstance(args[k], str) or not args[k].strip()
           for k in ('query', 'earliest_time', 'latest_time')):
        return raw
    if type(args['row_limit']) is not int or args['row_limit'] < 1:
        return raw
    confidence = obj['confidence']
    if type(confidence) not in (float, int) or not 0 <= confidence <= 1 or not math.isfinite(confidence):
        return raw
    if not isinstance(obj['reason'], str) or not isinstance(obj['caveats'], list):
        return raw
    if not all(isinstance(v, str) for v in obj['caveats']):
        return raw
    return inner
