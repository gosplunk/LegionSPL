"""Native HTTP response evidence; physical source labels never certify status."""
from copy import deepcopy
from datetime import datetime, timezone
import re
from evidence_source_plan import _json_object
from source_selection import digest

VERSION = 'native-http-response/1'
REFERENCE = 'https://www.rfc-editor.org/rfc/rfc9110.html#section-15'
METHODS = {'GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'CONNECT', 'OPTIONS', 'TRACE', 'PATCH'}


def native_status(raw):
    obj = _json_object(raw)
    if obj is not None:
        method = obj.get('http_method', obj.get('request_method'))
        path = obj.get('path', obj.get('uri', obj.get('request_path')))
        if method not in METHODS or not isinstance(path, str) or not path.startswith(('/', 'http://', 'https://')):
            return None
        values = [(key, str(value)) for key, value in obj.items()
            if key.casefold() in {'status', 'status_code', 'http_status', 'sc_status', 'response_code'}
            and re.fullmatch(r'[1-5]\d{2}', str(value))]
        if len(values) != 1:
            return None
        return {'kind': 'explicit_http_response_json', 'value': values[0][1], 'native_field': values[0][0]}
    if not isinstance(raw, str) or len(raw) > 65536:
        return None
    # Combined/common access-log response position, following an actual HTTP
    # request line. A bare three-digit number cannot establish this format.
    match = re.fullmatch(r'\S+ \S+ \S+ \[[^\]\r\n]+\] "([A-Z]+) [^"\r\n]+ HTTP/\d(?:\.\d)?" ([1-5]\d{2}) (?:\d+|-)(?: "[^"\r\n]*" "[^"\r\n]*")?\s*', raw)
    if match and match[1] in METHODS:
        return {'kind': 'http_access_response_position', 'value': match[2], 'native_field': None}
    return None


def interpret(rows, dataset, earliest, latest):
    if not isinstance(rows, list) or not rows or len(rows) > 200 or any(not isinstance(r, dict) for r in rows):
        return None
    if any(any(row.get(k, v) != v for k, v in dataset.items()) for row in rows):
        return None
    native = [native_status(row.get('_raw')) for row in rows]
    if not all(native) or len({r['kind'] for r in native}) != 1:
        return None
    fields = sorted(set.intersection(*(set(row) for row in rows)))
    candidates = [field for field in fields if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', field)
        and all(str(row[field]) == item['value'] and (item['native_field'] == field if item['native_field'] else
            field.casefold() in {'status', 'status_code', 'http_status', 'sc_status', 'response_code'})
            for row, item in zip(rows, native))]
    if len(candidates) != 1:
        return None
    field = candidates[0]
    from source_inventory import context_identity
    evidence = {'kind': VERSION, 'dataset': deepcopy(dataset), 'field': field,
        'native_witness_rows': deepcopy(rows[:3]), 'context_identity': context_identity(), 'references': [REFERENCE]}
    binding = {'semantic_role': 'http_status', 'binding_status': 'verified', 'classification': 'native',
        'binding_kind': 'native', 'evidence_level': 'live_verified',
        'scope': {'domains': [deepcopy(dataset)], 'earliest': earliest, 'latest': latest},
        'trusted_fields': [field], 'normalization': {'kind': 'native', 'output': field, 'fields': [field]},
        'mapping_fingerprint': digest(evidence), 'evidence': [evidence],
        'verified_at': datetime.now(timezone.utc).isoformat(),
        'semantic_support': {'kind': VERSION, 'positive_error_example_required': False}}
    return {'dataset': deepcopy(dataset), 'binding': binding, 'context_predicates': [],
        'limitations': ['HTTP response records are not unique requests or service availability measurements.']}


def validate(source):
    binding = source.get('binding') or {}; evidence = binding.get('evidence') or []; scope = binding.get('scope') or {}
    if len(evidence) != 1 or evidence[0].get('kind') != VERSION:
        return False
    checked = interpret(evidence[0].get('native_witness_rows'), source.get('dataset'), scope.get('earliest'), scope.get('latest'))
    return bool(checked and all(checked['binding'].get(k) == binding.get(k) for k in
        ('evidence', 'mapping_fingerprint', 'trusted_fields', 'normalization', 'semantic_role', 'binding_status', 'binding_kind', 'evidence_level')))
