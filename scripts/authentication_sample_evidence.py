"""Conservative request-local interpretation of explicit structured event labels.

Dataset names and field-name hints rank probes but cannot establish a mapping.
An applicable documented format can support values absent from a sample. The
fallback for unknown formats only supports actually witnessed label conjunctions.
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
from datetime import datetime, timezone
from environment_profile import KNOWN_EVENT_FORMAT_SEMANTICS

AUTHENTICATION_DEFINITION_FINGERPRINT = hashlib.sha256(json.dumps(
    KNOWN_EVENT_FORMAT_SEMANTICS, sort_keys=True).encode()).hexdigest()


def _unique_kv(text):
    """Parse one bounded KV level; quoted prose stays one value, never code."""
    tokens = shlex.split(text, comments=False, posix=True)
    if tokens and tokens[0] == 'user':
        tokens = tokens[1:]  # Documented older audit envelope marker.
    result = {}
    for token in tokens:
        key, sep, value = token.partition('=')
        if not sep and not result:
            raise ValueError('native_non_key_value_prefix')
        if not sep or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', key) or key in result:
            raise ValueError('ambiguous_native_fields')
        result[key] = value
    return result


def _audit_nested_message(raw):
    """Recognize the documented audit envelope before parsing its message.

    Generic quoted messages are still excluded by _raw_corroborates. Only this
    independently defined record grammar permits its specified nested KV level.
    """
    if not isinstance(raw, str) or not 0 < len(raw) <= 8192:
        return None
    # libaudit defines 0x1d as the separator for optional interpreted fields.
    native = raw.split('\x1d', 1)[0]
    match = re.fullmatch(r'(?:node=\S+\s+)?type=([A-Z_]+)\s+msg=audit\(\d+(?:\.\d+)?:\d+\):\s+([^\r\n]+)', native)
    if not match:
        return None
    try:
        outer = _unique_kv(match[2])
    except ValueError as exc:
        return {'type': match[1], 'invalid': True, 'invalid_stage': 'outer', 'invalid_reason': str(exc)}
    try:
        message = _unique_kv(outer.get('msg', ''))
    except ValueError as exc:
        return {'type': match[1], 'invalid': True, 'invalid_stage': 'message', 'invalid_reason': str(exc)}
    return {'type': match[1], 'outer': outer, 'message': message}


def _non_key_value_native_body(parsed):
    return (parsed.get('invalid_stage') == 'outer'
            and parsed.get('invalid_reason') == 'native_non_key_value_prefix')


def _documented_authentication_sample(rows, *, dataset, earliest, latest):
    from spl_field_strategy import SemanticFieldBinding
    for definition_id, definition in KNOWN_EVENT_FORMAT_SEMANTICS.items():
        if definition.get('parser') != 'audit_nested_message_v1':
            continue
        context = definition['context']
        outcome = definition['outcome']
        recognized = {v: meaning for meaning, values in outcome['values'].items() for v in values}
        witnesses = []
        observed = []
        unrelated_outcome_extraction_mismatches = 0
        family_identified = any(_audit_nested_message(row.get('_raw')) is not None
            for row in rows if isinstance(row, dict))
        for row in rows:
            parsed = _audit_nested_message(row.get('_raw')) if isinstance(row, dict) else None
            if family_identified and not parsed and isinstance(row, dict) and row.get(context['field']) == context['value']:
                return {}, 'authentication_format_structure_unverified'
            if parsed and isinstance(row, dict):
                if context['field'] not in row:
                    return {}, 'authentication_format_extractions_unverified'
                if context['field'] in row and row[context['field']] != parsed['type']:
                    return {}, 'authentication_format_contradictory_extraction'
                native = parsed.get('message', {}).get(outcome['field'], parsed.get('outer', {}).get(outcome['field']))
                if parsed['type'] != context['value'] and native is not None and row.get(outcome['field']) != native:
                    # Outcome fields are scoped to their record definition.
                    # A LOGIN/session res encoding or extraction cannot refute
                    # USER_AUTH outcome meaning. Its discriminator must still
                    # agree with native evidence, so it cannot enter the final
                    # authentication predicate accidentally.
                    unrelated_outcome_extraction_mismatches += 1
            if not parsed or parsed['type'] != context['value']:
                # A contradictory extracted context cannot promote unrelated raw
                # event types (for example authorization) to authentication.
                if parsed and row.get(context['field']) == context['value']:
                    return {}, 'authentication_format_contradictory_extraction'
                continue
            outer, message = parsed.get('outer', {}), parsed.get('message', {})
            if (parsed.get('invalid') or any(k not in outer for k in definition['required_outer_fields'])
                    or any(k not in message for k in definition['required_message_fields'])):
                return {}, 'authentication_format_structure_unverified'
            native_outcome = message[outcome['field']]
            if context['field'] not in row or outcome['field'] not in row:
                return {}, 'authentication_format_extractions_unverified'
            if (row.get(context['field']) != context['value'] or row.get(outcome['field']) != native_outcome
                    or native_outcome not in recognized):
                return {}, 'authentication_format_contradictory_extraction'
            witnesses.append(hashlib.sha256(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest())
            observed.append(native_outcome)
        applicability_basis = 'target_record_schema'
        family_witnesses = []
        uninterpreted_nonmatching_bodies = 0
        if not witnesses:
            # The documented user-message schema is shared across native
            # record types. Prove BOTH extractions against the same native
            # envelope, rather than requiring target-event occurrence. Merely
            # recognizing an audit header or seeing field names is insufficient.
            schema = definition.get('family_schema') or {}
            if (schema.get('version') != 'audit_user_message_v1'
                    or schema.get('context_location') != 'record_header'
                    or schema.get('outcome_location') != 'message'):
                continue
            for row in rows:
                parsed = _audit_nested_message(row.get('_raw')) if isinstance(row, dict) else None
                if not parsed or row.get(context['field']) != parsed['type']:
                    family_witnesses = []
                    break
                if parsed.get('invalid'):
                    if parsed['type'] != context['value'] and _non_key_value_native_body(parsed):
                        # Non-KV audit subformats are excluded by their verified
                        # discriminator; they supply no shared-schema witness.
                        uninterpreted_nonmatching_bodies += 1
                        continue
                    family_witnesses = []
                    break
                if (any(key not in parsed.get('outer', {}) for key in schema['required_outer_fields'])
                        or any(key not in parsed.get('message', {}) for key in schema['required_message_fields'])
                        or parsed['message'][outcome['field']] not in recognized):
                    # Other native sub-schemas (for example kernel records)
                    # neither prove nor refute the documented user-message
                    # schema. Their verified discriminator excludes them.
                    continue
                if row.get(outcome['field']) != parsed['message'][outcome['field']]:
                    family_witnesses = []
                    break
                family_witnesses.append(hashlib.sha256(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest())
            if not family_witnesses:
                continue
            applicability_basis = 'shared_native_schema'
        projection = {meaning: {'field': outcome['field'], 'operator': 'eq' if len(values) == 1 else 'in',
                               'value': values[0] if len(values) == 1 else list(values)}
                      for meaning, values in outcome['values'].items()}
        predicates = [{'field': context['field'], 'operator': 'eq', 'value': context['value']}]
        receipt = {'definition_fingerprint': AUTHENTICATION_DEFINITION_FINGERPRINT,
                   'definition_id': definition_id, 'dataset': dataset, 'earliest': earliest, 'latest': latest,
                   'context_predicates': predicates, 'predicate_projection': projection,
                   'sample_row_sha256': sorted(set(witnesses or family_witnesses)),
                   'applicability_basis': applicability_basis}
        fingerprint = hashlib.sha256(json.dumps(receipt, sort_keys=True).encode()).hexdigest()
        binding = SemanticFieldBinding(
            semantic_role='authentication_outcome', binding_status='verified', binding_kind='documented_value_map',
            evidence_level='live_verified', scope={'domains': [dict(dataset)], 'earliest': earliest, 'latest': latest},
            trusted_fields=(outcome['field'],), observed_values=tuple(sorted(set(observed))),
            predicate_projection=projection, mapping_fingerprint=fingerprint,
            verified_at=datetime.now(timezone.utc).isoformat(),
            sample_stats={'sampled_records': len(rows), 'applicable_records': len(witnesses),
                          'family_schema_records': len(family_witnesses),
                          'uninterpreted_nonmatching_bodies': uninterpreted_nonmatching_bodies,
                          'failure_sample_records': sum(recognized[v] == 'failure' for v in observed),
                          'unrelated_outcome_extraction_mismatches': unrelated_outcome_extraction_mismatches},
            evidence=({'kind': 'documented_event_format', 'definition_id': definition_id,
                       'definition_version': definition['version'],
                       'definition_fingerprint': AUTHENTICATION_DEFINITION_FINGERPRINT,
                       'applicability_fingerprint': fingerprint, 'provenance': list(definition['sources']),
                       'applicability_basis': applicability_basis,
                       'applicability_receipt': receipt,
                       'meaning': definition['meaning']},),
        ).to_dict()
        binding['semantic_support'] = {
            'kind': 'documented_event_format', 'format_identified': True,
            'authentication_meaning_supported': True, 'failure_predicate_supported': True,
            'definition_fingerprint': AUTHENTICATION_DEFINITION_FINGERPRINT,
            'applicability_fingerprint': fingerprint, 'positive_failure_example_required': False,
            'applicability_basis': applicability_basis,
            'family_schema_version': (definition.get('family_schema') or {}).get('version') if family_witnesses else None,
            'verification_scope': predicates,
            'limitations': ([
                'Outcome extraction disagreed with native values in other record contexts. Those records are excluded by the verified authentication context predicate.'
            ] if unrelated_outcome_extraction_mismatches else []) + ([
                'The current sample verifies the shared native record schema and field extractions, but contains no authentication records. The local format definition supplies authentication meaning; only the final search determines matches.'
            ] if family_witnesses else []) + ([
                'Other native record types use uninterpreted message formats and are excluded by the verified authentication record-type predicate.'
            ] if uninterpreted_nonmatching_bodies else [])}
        binding['occurrence_evidence'] = {'sampled_records': len(rows), 'applicable_records': len(witnesses),
            'family_schema_records': len(family_witnesses),
            'failure_observed': any(recognized[v] == 'failure' for v in observed)}
        return {'dataset': dict(dataset), 'binding': binding, 'context_predicates': predicates}, ''
    return {}, ''


def assess_nonmatching_authentication_sample(data, source, *, fresh_target_schema=False):
    """Verify compatible native rows outside a previously identified context.

    This does not identify a source by name or infer absence of authentication.
    The prior binding supplies meaning; current native structure independently
    rules out a demonstrated extraction/format contradiction in this sample.
    """
    binding = source.get('binding') or {}
    if binding.get('binding_kind') != 'documented_value_map':
        return {}, 'authentication_cached_format_unidentified'
    definition_ids = {item.get('definition_id') for item in binding.get('evidence', [])
                      if isinstance(item, dict) and item.get('kind') == 'documented_event_format'}
    if len(definition_ids) != 1:return {}, 'authentication_cached_format_unidentified'
    definition = KNOWN_EVENT_FORMAT_SEMANTICS.get(next(iter(definition_ids)))
    if not definition or definition.get('parser') != 'audit_nested_message_v1':
        return {}, 'authentication_cached_format_unidentified'
    structured = data.get('structured') if isinstance(data, dict) else None
    if not isinstance(structured, dict):return {}, 'authentication_sample_transport_incomplete'
    rows = structured.get('results')
    if (not isinstance(rows, list) or not 0 < len(rows) <= 200 or structured.get('truncated') is not False
            or type(structured.get('total_rows')) is not int or structured['total_rows'] != len(rows)):
        return {}, 'authentication_sample_transport_incomplete'
    context, outcome = definition['context'], definition['outcome']
    hashes = []
    unrelated_outcome_extraction_mismatches = 0
    uninterpreted_nonmatching_bodies = 0
    for row in rows:
        if not isinstance(row, dict):return {}, 'authentication_sample_malformed'
        parsed = _audit_nested_message(row.get('_raw'))
        if not parsed or (parsed.get('invalid') and not (fresh_target_schema and _non_key_value_native_body(parsed))):
            return {}, 'authentication_format_structure_unverified'
        outer, message = parsed.get('outer', {}), parsed.get('message', {})
        # Outer fields belong to the target record definition, not every
        # member of its native family. For example, a kernel audit record can
        # correctly have no process/account envelope or outcome field. Here
        # the prior independently verified mapping supplies target semantics;
        # current family grammar and discriminator must still agree.
        if context['field'] not in row:
            return {}, 'authentication_format_extractions_unverified'
        if row[context['field']] != parsed['type']:
            return {}, 'authentication_format_contradictory_extraction'
        if parsed['type'] == context['value']:
            return {}, 'authentication_current_context_requires_live_verification'
        if parsed.get('invalid'):
            # A fresh, independently verified target schema supplies meaning.
            # Other audit subformats (for example AVC prose) need only an
            # unambiguous native discriminator to prove they are excluded.
            # This exception is never used to authorize a cached mapping.
            uninterpreted_nonmatching_bodies += 1
            hashes.append(hashlib.sha256(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest())
            continue
        native = message.get(outcome['field'], outer.get(outcome['field']))
        if (outcome['field'] in row or native is not None) and row.get(outcome['field']) != native:
            unrelated_outcome_extraction_mismatches += 1
        hashes.append(hashlib.sha256(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest())
    return {'transport_complete': True, 'sampled_records': len(rows),
            'format_compatible_records': len(rows), 'authentication_records_observed': 0,
            'failure_observed': False, 'current_window_empty': False,
            'unrelated_outcome_extraction_mismatches': unrelated_outcome_extraction_mismatches,
            'uninterpreted_nonmatching_bodies': uninterpreted_nonmatching_bodies,
            'fresh_target_schema': fresh_target_schema,
            'sample_row_sha256': hashes, 'definition_fingerprint': AUTHENTICATION_DEFINITION_FINGERPRINT}, ''


def documented_authentication_context_probe(data):
    """Propose a definition context only after recognizing its native family.

    This creates a bounded discovery question, not semantic authority. The
    target records still need the normal independent definition/extraction
    verification. No dataset name or model assertion participates.
    """
    structured = data.get('structured') if isinstance(data, dict) else None
    if not isinstance(structured, dict):
        return None
    rows = structured.get('results')
    if (not isinstance(rows, list) or not rows or structured.get('truncated') is not False
            or structured.get('total_rows') != len(rows)):
        return None
    candidates = []
    for definition_id, definition in KNOWN_EVENT_FORMAT_SEMANTICS.items():
        if definition.get('parser') != 'audit_nested_message_v1':
            continue
        context = definition['context']
        recognized = 0
        for row in rows:
            if not isinstance(row, dict):
                return None
            native = _audit_nested_message(row.get('_raw'))
            if not native:
                continue
            if row.get(context['field']) != native['type']:
                return None
            # Only a discovery proposal: the anchored native header and its
            # extracted discriminator identify a useful context to inspect.
            # Kernel subformats need not share the USER_AUTH message grammar.
            # Target fields/values still require independent live validation.
            recognized += 1
        if recognized:
            candidates.append({**context, 'operator': 'eq', 'definition_id': definition_id,
                'definition_fingerprint': AUTHENTICATION_DEFINITION_FINGERPRINT,
                'recognized_native_records': recognized})
    return candidates[0] if len(candidates) == 1 else None

# Semantic vocabulary, not source-specific field names or executable predicates.
# Full values are recognized; embedded prose/instructions never match.
AUTHENTICATION_LABELS = frozenset({
    'authentication', 'user_auth', 'user_authentication', 'authenticate',
    'login', 'logon', 'user_login', 'user_logon', 'credential_verification',
})
OUTCOME_LABELS = {
    'failed': 'failure', 'failure': 'failure', 'denied': 'failure',
    'rejected': 'failure', 'unsuccessful': 'failure',
    'success': 'success', 'successful': 'success', 'succeeded': 'success',
    'allowed': 'success', 'accepted': 'success',
}
NON_SEMANTIC_FIELDS = frozenset({
    'index', 'sourcetype', 'source', 'host', 'hostname', 'server',
    'user', 'username', 'user_name', 'account', 'account_name', 'uid',
    'src', 'dest', 'src_ip', 'dest_ip', 'address', 'ip', 'command', 'commandline',
    'message', 'msg', 'description', 'comment', 'url', 'uri', 'path',
    'principal', 'actor', 'identity',
})


def _label(value):
    if not isinstance(value, str) or len(value) > 64:
        return ''
    return re.sub(r'[ -]', '_', value.casefold())


def _semantic_field(field):
    from spl_field_strategy import _safe_field_identifier
    return (isinstance(field, str) and not field.startswith('_')
            and not set(field.casefold().split('.')) & NON_SEMANTIC_FIELDS
            and not re.search(r'(?:^|[_.])(?:previous|prior|historical|report|reference|expected|template)(?:$|[_.])', field, re.I)
            and _safe_field_identifier(field))


def _raw_corroborates(row, field, value):
    """Compare a native scalar with its literal origin; never extract SPL.

    A complete raw record can distinguish a native outcome from an unrelated
    derived alias. Raw prose alone cannot create fields or semantic evidence.
    """
    raw = row.get('_raw')
    if raw is None:
        return True  # Structured-only transports still require explicit roles.
    if not isinstance(raw, str) or not 0 < len(raw) <= 2048:
        return False
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            if field in parsed:
                return parsed[field] == value
            current = parsed
            for part in field.split('.')[:8]:
                if not isinstance(current, dict) or part not in current:
                    return False
                current = current[part]
            return len(field.split('.')) <= 8 and current == value
    except (ValueError, TypeError):
        pass
    try:
        tokens = shlex.split(raw, comments=False, posix=True)
    except ValueError:
        return False
    # A field-like string inside message="..." is prose, not native origin.
    # Unknown nested KV formats need independent format evidence; do not peel
    # apart quoted message bodies to manufacture a semantic witness.
    matches = [token.partition('=')[2] for token in tokens
               if token.partition('=')[0] == field and '=' in token]
    return matches == [value]


def authentication_binding_matches_selection(source, selection, required_outcome):
    """A proven mapping cannot silently replace the analyst's selected operation."""
    if not selection:return True
    if selection.get('required_outcome') != required_outcome or source.get('dataset') != selection.get('dataset'):
        return False
    predicate=(source.get('binding') or {}).get('predicate_projection', {}).get(required_outcome) or {}
    values=predicate.get('value') if predicate.get('operator')=='in' else [predicate.get('value')]
    return (predicate.get('field') == selection.get('field') and isinstance(values, list)
            and selection.get('value') in values)


def _selected_source(source, selection, required_outcome):
    if not selection:return source, ''
    if not authentication_binding_matches_selection(source, selection, required_outcome):
        return {}, 'authentication_selected_outcome_mapping_mismatch'
    # Preserve the independently verified mapping and its fingerprint. The
    # immutable literal contract separately requires the exact selected value.
    return source, ''


def authentication_context_probe(data, *, outcome_selection=None):
    """An observed context may narrow another discovery probe, never final SPL."""
    rows = (data.get('structured') or {}).get('results') or []
    contexts = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        outcomes = [field for field, value in row.items()
                    if _semantic_field(field) and _label(value) in OUTCOME_LABELS
                    and (not outcome_selection or field == outcome_selection['field'])
                    and _raw_corroborates(row, field, value)]
        if len(outcomes) != 1:
            continue
        for field, value in row.items():
            if (_semantic_field(field)
                    and _label(value) in AUTHENTICATION_LABELS
                    and _raw_corroborates(row, field, value)):
                contexts.add((field, value, outcomes[0]))
    if len(contexts) != 1:
        return None
    field, value, outcome_field = next(iter(contexts))
    return {'field': field, 'operator': 'eq', 'value': value, 'outcome_field': outcome_field}


def interpret_authentication_sample(data, *, dataset, earliest, latest, required_outcome,
                                    revocation_token=None, outcome_selection=None, applicability_sample=None):
    """Return an applicable documented binding or a witnessed label conjunction.

    A repeated record is evidence of a label, not an independent attempt. We do
    not infer population purity, complete coverage or a deduplication identity.
    """
    from spl_field_strategy import SemanticFieldBinding
    if outcome_selection and (outcome_selection.get('dataset') != dataset
            or outcome_selection.get('required_outcome') != required_outcome
            or not _semantic_field(outcome_selection.get('field'))
            or OUTCOME_LABELS.get(_label(outcome_selection.get('value'))) != required_outcome):
        return {}, 'authentication_selected_outcome_meaning_unverified'
    structured = data.get('structured', {}) if isinstance(data, dict) else {}
    rows = structured.get('results')
    if (not isinstance(rows, list) or structured.get('truncated') is not False
            or type(structured.get('total_rows')) is not int
            or structured['total_rows'] != len(rows)):
        return {}, 'authentication_sample_transport_incomplete'
    from environment_profile import load_environment_profile
    from spl_field_strategy import reuse_verified_authentication_source
    if not rows:
        # An empty context-filtered probe does not erase a complete source
        # sample and does not establish an empty source window. Reuse only an
        # authenticated prior mapping whose current family remains compatible.
        if applicability_sample is not None:
            prior = reuse_verified_authentication_source(dataset, earliest=earliest, latest=latest,
                profile=load_environment_profile(), definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT,
                current_window_empty=False, current_sample=applicability_sample, revocation_token=revocation_token)
            if prior:return _selected_source(prior, outcome_selection, required_outcome)
            return {}, 'authentication_context_empty_mapping_unverified'
        return {}, 'authentication_sample_empty'
    from native_authentication_evidence import interpret as interpret_native
    native_source = interpret_native(rows, dataset, earliest, latest)
    if native_source:
        return _selected_source(native_source, outcome_selection, required_outcome)
    source, reason = _documented_authentication_sample(rows, dataset=dataset, earliest=earliest, latest=latest)
    if source or reason:
        if source and applicability_sample is not None:
            fresh_target = source['binding'].get('semantic_support', {}).get('applicability_basis') == 'target_record_schema'
            compatible, compatibility_reason = assess_nonmatching_authentication_sample(
                applicability_sample, source, fresh_target_schema=fresh_target)
            if not compatible:
                source, reason = {}, compatibility_reason
            elif compatible.get('uninterpreted_nonmatching_bodies'):
                source['binding']['semantic_support']['current_discriminator_compatibility'] = {
                    'fresh_target_schema': True,
                    'sampled_records': compatible['sampled_records'],
                    'uninterpreted_nonmatching_bodies': compatible['uninterpreted_nonmatching_bodies'],
                    'receipt_sha256': hashlib.sha256(json.dumps(compatible, sort_keys=True).encode()).hexdigest()}

        if reason == 'authentication_format_contradictory_extraction':
            reuse_verified_authentication_source(dataset, earliest=earliest, latest=latest,
                profile=load_environment_profile(), definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT,
                current_window_empty=False, contradiction=True, revocation_token=revocation_token)
        return _selected_source(source, outcome_selection, required_outcome) if source else (source, reason)
    # A complete sample containing only other compatible event types does not
    # invalidate fresh, independently verified authentication meaning. The
    # cache authenticates both the old semantics and this current probe.
    prior = reuse_verified_authentication_source(dataset, earliest=earliest, latest=latest,
        profile=load_environment_profile(), definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT,
        current_window_empty=False, current_sample=data, revocation_token=revocation_token)
    if prior:return _selected_source(prior, outcome_selection, required_outcome)
    witnesses = {}
    other_outcome_fields=set()
    for row in rows:
        if not isinstance(row, dict):
            return {}, 'authentication_sample_malformed'
        labels = {key: value for key, value in row.items()
                  if _semantic_field(key) and isinstance(value, str)}
        contexts = [(field, value) for field, value in labels.items()
                    if _label(value) in AUTHENTICATION_LABELS
                    and _raw_corroborates(row, field, value)]
        outcomes = [(field, value, OUTCOME_LABELS[_label(value)])
                    for field, value in labels.items() if _label(value) in OUTCOME_LABELS
                    and _raw_corroborates(row, field, value)]
        if outcome_selection:
            # The reply selects which independently native operation to ask
            # about. It cannot create a field, extraction, label or context.
            selected_field=outcome_selection['field']
            if contexts and selected_field in row and (not isinstance(row.get('_raw'), str)
                    or not _raw_corroborates(row, selected_field, row[selected_field])):
                return {}, 'authentication_selected_outcome_extraction_unverified'
            other_outcome_fields.update(field for field, _, _ in outcomes if field != outcome_selection['field'])
            outcomes=[item for item in outcomes if item[0] == outcome_selection['field']]
            if not isinstance(row.get('_raw'), str):outcomes=[]
        if not contexts or not outcomes:
            continue
        # Two outcome fields may describe different operations in one record.
        # Their presence is material ambiguity, even if a preferred field looks
        # plausible. Never choose by dictionary order.
        if len(contexts) != 1 or len(outcomes) != 1:
            return {}, 'authentication_sample_multiple_contexts_or_outcomes'
        context_field, context_value = contexts[0]
        outcome_field, outcome_value, outcome = outcomes[0]
        if context_field == outcome_field:
            continue
        key = (context_field, context_value, outcome_field)
        entry = witnesses.setdefault(key, {'values': {}, 'rows': []})
        entry['values'].setdefault(outcome, set()).add(outcome_value)
        entry['rows'].append(hashlib.sha256(json.dumps(
            row, sort_keys=True, default=str).encode()).hexdigest())
    if len(witnesses) > 1:
        return {}, 'authentication_sample_multiple_definitions'
    usable = [(key, evidence) for key, evidence in witnesses.items()
              if required_outcome in evidence['values'] or outcome_selection]
    if len(usable) != 1:
        return {}, ('authentication_sample_multiple_definitions' if len(usable) > 1
                    else 'authentication_sample_required_outcome_unobserved')
    (context_field, context_value, outcome_field), evidence = usable[0]
    projection = {}
    for outcome, values in evidence['values'].items():
        ordered = sorted(values)
        projection[outcome] = {'field': outcome_field,
                              'operator': 'eq' if len(ordered) == 1 else 'in',
                              'value': ordered[0] if len(ordered) == 1 else ordered}
    if outcome_selection:
        # A native success label proves this is an outcome field too. The
        # selected literal must belong to our explicit outcome vocabulary; its
        # occurrence is answered by the final search, not this small sample.
        projection[required_outcome]={'field':outcome_field, 'operator':'eq', 'value':outcome_selection['value']}
    context = [{'field': context_field, 'operator': 'eq', 'value': context_value}]
    receipt = {'dataset': dataset, 'earliest': earliest, 'latest': latest,
               'context_predicates': context, 'predicate_projection': projection,
               'sample_row_sha256': sorted(set(evidence['rows']))}
    fingerprint = hashlib.sha256(json.dumps(receipt, sort_keys=True).encode()).hexdigest()
    binding = SemanticFieldBinding(
        semantic_role='authentication_outcome', binding_status='verified',
        binding_kind='request_local_value_map', evidence_level='live_verified',
        scope={'domains': [dict(dataset)], 'earliest': earliest, 'latest': latest},
        trusted_fields=(outcome_field,),
        observed_values=tuple(sorted({value for values in evidence['values'].values() for value in values})),
        predicate_projection=projection, mapping_fingerprint=fingerprint,
        verified_at=datetime.now(timezone.utc).isoformat(),
        sample_stats={'sampled_records': len(rows), 'witness_records': len(evidence['rows']),
                      'distinct_witness_payloads': len(set(evidence['rows']))},
        evidence=({'kind': 'live_structured_label_conjunction',
                   'receipt_sha256': fingerprint,
                   'meaning': 'Matching records with explicit authentication and outcome labels; not unique attempts or complete coverage.'},),
    ).to_dict()
    binding['semantic_support'] = {
        'kind': 'selected_native_label_conjunction' if outcome_selection else 'observed_label_conjunction', 'format_identified': False,
        'authentication_meaning_supported': True,
        'failure_predicate_supported': 'failure' in projection,
        'positive_failure_example_required': not bool(outcome_selection),
        'applicability_fingerprint': fingerprint}
    if outcome_selection:
        binding['semantic_support'].update(request_local_outcome_selection=True,
            limitations=['Other native outcome fields describe unselected operations: '+', '.join(sorted(other_outcome_fields))] if other_outcome_fields else [])
    binding['occurrence_evidence'] = {
        'sampled_records': len(rows), 'applicable_records': len(evidence['rows']),
        'failure_observed': 'failure' in evidence['values']}
    return {'dataset': dict(dataset), 'binding': binding,
            'context_predicates': context}, ''
