"""Windows native schema evidence, independent of physical dataset names.

This adapter verifies both the documented event meaning and the deployment's
actual extracted fields. It cannot promote a sourcetype label to authority.
"""
from copy import deepcopy
from datetime import datetime, timezone
import xml.etree.ElementTree as ET

from source_selection import digest

NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'
PROVIDER = 'Microsoft-Windows-Security-Auditing'
REFERENCES = [
    'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625',
    'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624',
]
VERSION = 'windows-security-logon-native/1'


def native_fields(raw):
    if (not isinstance(raw, str) or len(raw) > 65536
            or '<!DOCTYPE' in raw.upper() or '<!ENTITY' in raw.upper()):
        return None
    try:
        root = ET.fromstring(raw)
        systems = root.findall(NS + 'System')
        if root.tag != NS + 'Event' or len(systems) != 1:
            return None
        system = systems[0]
        if any(len(system.findall(NS + key)) != 1 for key in ('Provider', 'Channel', 'EventID')):
            return None
        provider = system.find(NS + 'Provider').get('Name')
        channel = system.findtext(NS + 'Channel')
        event = system.findtext(NS + 'EventID')
        if not provider or not channel or not event or not event.isdigit():
            return None
        return {'provider': provider, 'channel': channel, 'event_id': event}
    except (ValueError, TypeError, ET.ParseError):
        return None


def interpret(rows, dataset, earliest, latest):
    if not isinstance(rows, list) or not rows or len(rows) > 200:
        return None
    native = [native_fields(row.get('_raw')) if isinstance(row, dict) else None for row in rows]
    if not any(item and item['provider'] == PROVIDER and item['channel'] == 'Security' for item in native):
        return None
    # Every sampled discriminator must agree. Mixed/unparsed records cannot
    # silently enter the exact context filter using unrelated derived aliases.
    if not all(native):
        return None
    aliases = {'provider': ('Provider_Name', 'ProviderName', 'Provider', 'Name'),
        'channel': ('Channel', 'LogName'), 'event_id': ('EventCode', 'EventID')}
    fields, wrappers = {}, {}
    for role, names in aliases.items():
        # Some XML search extractions retain the native attribute's quote
        # delimiters. Accept only a consistently observed literal wrapper;
        # never infer another field/value alias from its name.
        candidates = [(name, wrapper) for name in names for wrapper in ('', "'", '"')
            if all(str(row.get(name, '')) == wrapper + item[role] + wrapper
                   for row, item in zip(rows, native))]
        if not candidates:
            return None
        fields[role], wrappers[role] = candidates[0]
    wrapped = lambda role, value: wrappers[role] + value + wrappers[role]
    context = [{'field': fields['provider'], 'operator': 'eq', 'value': wrapped('provider', PROVIDER)},
        {'field': fields['channel'], 'operator': 'eq', 'value': wrapped('channel', 'Security')}]
    projection = {meaning: {'field': fields['event_id'], 'operator': 'eq', 'value': wrapped('event_id', code)}
        for meaning, code in [('failure', '4625'), ('success', '4624')]}
    from source_inventory import context_identity
    witnesses = [row for row, item in zip(rows, native) if item['provider'] == PROVIDER and item['channel'] == 'Security'][:1]
    witnesses.extend(row for row in rows if row not in witnesses)
    evidence = {'kind': VERSION, 'dataset': deepcopy(dataset), 'fields': fields, 'wrappers': wrappers,
        'native_witness_rows': deepcopy(witnesses[:3]), 'context_identity': context_identity(),
        'references': REFERENCES, 'schema_fingerprint': digest([VERSION, fields, REFERENCES])}
    binding = {'semantic_role': 'authentication_outcome', 'binding_status': 'verified',
        'binding_kind': 'native_event_field_map', 'evidence_level': 'live_verified',
        'scope': {'domains': [deepcopy(dataset)], 'earliest': earliest, 'latest': latest},
        'trusted_fields': [fields['event_id']], 'predicate_projection': projection,
        'mapping_fingerprint': digest(evidence), 'evidence': [evidence],
        'verified_at': datetime.now(timezone.utc).isoformat(),
        'semantic_support': {'kind': VERSION, 'positive_failure_example_required': False,
            'limitations': ['Windows Security logon outcome records; no unique-attempt or complete authentication coverage claim.']},
        'occurrence_evidence': {'sampled_records': len(rows),
            'failure_observed': any(item['event_id'] == '4625' for item in native)}}
    return {'dataset': deepcopy(dataset), 'binding': binding, 'context_predicates': context}


def validate(source):
    binding = source.get('binding') or {}
    evidence = binding.get('evidence') or []
    if len(evidence) != 1 or evidence[0].get('kind') != VERSION:
        return False
    item = evidence[0]
    scope = binding.get('scope') or {}
    checked = interpret(item.get('native_witness_rows'), source.get('dataset'),
        scope.get('earliest'), scope.get('latest'))
    if not checked:
        return False
    return (checked['binding']['evidence'] == evidence
        and checked['binding']['mapping_fingerprint'] == binding.get('mapping_fingerprint')
        and checked['binding']['predicate_projection'] == binding.get('predicate_projection')
        and checked['context_predicates'] == source.get('context_predicates'))
