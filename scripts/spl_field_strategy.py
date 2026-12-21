#!/usr/bin/env python3
"""Provenance-aware field capability resolution and fields-first SPL rewriting."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Any

from apache_intent import APACHE_INTENTS, requested_apache_roles
from environment_profile import KNOWN_SOURCETYPE_SEMANTICS, load_environment_profile
from minimal_question_to_answer import map_question_to_template, template_to_query_args
from question_intelligence import infer_time_window
from query_policy import initial_query_command
from query_templates import TEMPLATES, split_field_extractions
from spl_field_expressions import coalesce_expression

PROFILE_FRESHNESS_SECONDS = 24 * 60 * 60
LIVE_CACHE_TTL_SECONDS = 5 * 60
SEMANTIC_OBSERVATION_TTL_SECONDS = 60 * 60
SEMANTIC_OBSERVATION_VERSION = '2.0'
LIVE_SAMPLE_SIZE = 50
SEMANTIC_SAMPLE_SIZE = 200
MAX_SEMANTIC_CANDIDATES = 4
MAX_SEMANTIC_PROBES = 16
SEMANTIC_BINDING_VERSION = "1.0"
HTTP_METHODS = (
    "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
)
HTTP_STATUS_MIN = 100
HTTP_STATUS_MAX = 599
# Repository-owned Apache request-line parsing is intentionally restricted to
# the sourcetypes whose format this repository registers.  An Apache-looking
# question must not authorize the extraction against an arbitrary custom
# sourcetype merely because the regular expression happens to parse it.
REGISTERED_APACHE_RAW_SOURCETYPES = frozenset(
    {"access_combined", "apache:access", "nginx:access"}
)

FieldVerifier = Callable[[str, str, str, str], Any]
SemanticValueVerifier = Callable[[dict[str, Any]], Any]


@dataclass(frozen=True)
class SemanticFieldBinding:
    """Authoritative scoped semantic binding serialized into field strategy state."""

    semantic_role: str
    binding_status: str = "unresolved"
    binding_kind: str = ""
    normalization: dict[str, Any] = field(default_factory=dict)
    scope: dict[str, Any] = field(default_factory=dict)
    evidence_level: str = "name_hint"
    observed_values: tuple[str, ...] = ()
    sample_stats: dict[str, Any] = field(default_factory=dict)
    verified_at: str = ""
    profile_fingerprint: str = ""
    reason_codes: tuple[str, ...] = ()
    trusted_fields: tuple[str, ...] = ()
    candidate_fields: tuple[str, ...] = ()
    hint_fields: tuple[str, ...] = ()
    evidence: tuple[dict[str, Any], ...] = ()
    predicate_projection: dict[str, dict[str, Any]] = field(default_factory=dict)
    attempt_scope_predicate: dict[str, Any] = field(default_factory=dict)
    mapping_fingerprint: str = ""
    semantic_support: dict[str, Any] = field(default_factory=dict)
    occurrence_evidence: dict[str, Any] = field(default_factory=dict)
    version: str = SEMANTIC_BINDING_VERSION

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["observed_values"] = list(self.observed_values)
        payload["reason_codes"] = list(self.reason_codes)
        payload["trusted_fields"] = list(self.trusted_fields)
        payload["candidate_fields"] = list(self.candidate_fields)
        payload["hint_fields"] = list(self.hint_fields)
        payload["evidence"] = [dict(item) for item in self.evidence]
        payload["classification"] = self.binding_kind or "unresolved"
        fields = list(self.trusted_fields)
        payload["coalesce_expression"] = (
            coalesce_expression(fields)
        )
        payload["value_evidence_source"] = self.evidence_level
        payload["recoverability"] = (
            "native"
            if self.binding_status == "verified"
            else "extract"
            if self.binding_kind in {"rex", "spath", "structured", "regex_fallback", "json"}
            else "probe"
            if self.candidate_fields
            else "reason"
        )
        return payload

ROLE_FIELDS: dict[str, tuple[str, ...]] = {
    "user": (
        "user",
        "username",
        "user_name",
        "account",
        "uid",
        "subjectusername",
        "targetusername",
        "caller_user_name",
        "src_user",
        "dest_user",
        "failed_user",
        "useridentity.arn",
        "userid",
        "userprincipalname",
    ),
    "src_ip": (
        "src_ip",
        "src",
        "srcip",
        "clientip",
        "ip",
        "ipaddress",
        "source_network_address",
        "sourceipaddress",
        "rhost",
        "failed_src_ip",
        "remote_ip",
    ),
    "dest_ip": ("dest_ip", "dest", "destip", "destinationip", "destination_ip"),
    "src_port": ("src_port", "srcport", "sourceport", "source_port", "sport"),
    "dest_port": ("dest_port", "destport", "destinationport", "destination_port", "dstport", "dport"),
    "host": ("host", "hostname", "computer", "dvc", "device"),
    "status": ("status", "status_code", "sc_status", "http_status", "response_code", "loginstatus"),
    "event_code": ("eventcode", "eventid", "event_id"),
    "process_name": (
        "process_name",
        "process",
        "processname",
        "image",
        "new_process_name",
        "newprocessname",
        "exe",
        "executable",
        "comm",
    ),
    "process_path": (
        "process_path",
        "executable_path",
        "image",
        "new_process_name",
        "newprocessname",
        "exe",
    ),
    "action": ("action", "eventname", "event_name", "activity", "operation"),
    "operation": ("eventName", "event_name", "operation"),
    "uri": ("uri", "uri_path", "url", "request", "path", "site"),
    "user_agent": ("useragent", "user_agent", "http_user_agent"),
    "method": ("method", "http_method", "verb"),
    "authentication_outcome": (
        "authentication_outcome",
        "auth_outcome",
        "login_result",
        "auth_result",
        "loginstatus",
        "result",
        "status",
        "action",
        "outcome",
        "eventcode",
        "eventid",
    ),
    "protocol": ("protocol", "protocol_num"),
}

INTENT_ROLE_NEEDS: dict[str, tuple[str, ...]] = {
    "linux_auth_failures": ("user", "src_ip", "host"),
    "windows_auth_failures": ("user", "src_ip", "host", "event_code"),
    "failed_login_activity": ("user", "src_ip", "host"),
    "apache_access_top_ips": ("src_ip", "status", "method"),
    "apache_suspicious_activity": ("src_ip", "status", "method", "uri", "user_agent"),
    "apache_404_spike": ("src_ip", "status", "uri"),
    "apache_404_scanning": ("src_ip", "status", "method", "uri", "user_agent"),
    "apache_suspicious_user_agents": ("src_ip", "user_agent"),
    "apache_sensitive_path_probing": ("src_ip", "status", "method", "uri", "user_agent"),
    "linux_privilege_escalation": ("user", "host", "process_name"),
    "linux_privilege_escalation_activity": ("user", "host", "process_name"),
    "aws_cloudtrail_activity": ("user", "action", "src_ip"),
    "windows_sysmon_process_creation": ("process_name", "user", "host"),
    "windows_process_activity": ("process_name", "user", "host"),
    "windows_process_audit_activity": ("process_name", "user", "host"),
    "internal_auth_failures": ("user", "src_ip", "host"),
    "splunk_admin_activity": ("user", "action", "src_ip"),
    "stream_http_activity": ("method", "status", "src_ip"),
    "osquery_process_activity": ("host", "process_name"),
    "aws_vpc_flow_activity": ("src_ip", "dest_ip", "dest_port", "protocol", "action"),
    "aad_signin_activity": ("user", "src_ip", "status"),
    "stream_dns_activity": ("src_ip", "dest_ip"),
    "o365_management_activity": ("user", "action", "src_ip"),
}

STRUCTURED_JSON_INTENTS = frozenset(
    {
        "aws_cloudtrail_activity",
        "stream_http_activity",
        "osquery_process_activity",
        "aad_signin_activity",
        "stream_dns_activity",
        "o365_management_activity",
        "windows_credential_access_activity",
        "windows_sysmon_network_activity",
    }
)

# These intents describe positional/raw records. Their canonical rex is evidence,
# not an optimization that can be removed based on similarly named fields.
RAW_PARSE_REQUIRED_INTENTS = frozenset(
    template.intent for template in TEMPLATES if template.raw_parse_required
)

_LIVE_FIELD_CACHE: dict[tuple, tuple[float, set[str], str]] = {}
_SEMANTIC_VALUE_CACHE: dict[
    tuple,
    tuple[float, dict[str, Any], str],
] = {}
_RECENT_AUTHENTICATION_CACHE: dict[tuple[str, ...], dict[str, Any]] = {}
_RECENT_AUTHENTICATION_LOCK = threading.RLock()


def _verification_connection_identity() -> str:
    """Scope evidence to the effective endpoint/principal without retaining secrets."""
    from minimal_question_to_answer import _mcp_headers
    from runtime_config import get_splunk_mcp_url
    from investigation_checkpoint import _REQUEST
    scope = _REQUEST.get() or {}
    identity = [get_splunk_mcp_url(), _mcp_headers().get('Authorization', ''),
                scope.get('authorization_context', 'backend-unbound')]
    return hashlib.sha256(json.dumps(identity, separators=(',', ':')).encode()).hexdigest()


def _authentication_cache_key(dataset, profile, definition_fingerprint):
    if (not isinstance(dataset, dict) or not isinstance(profile, dict)
            or not isinstance(definition_fingerprint, str) or not definition_fingerprint
            or any(not isinstance(dataset.get(k), str) or not dataset[k] for k in ('index', 'sourcetype'))):
        raise ValueError('authentication_cache_identity_invalid')
    if not any(row.get('index') == dataset['index'] and isinstance(row.get('sourcetypes'), list)
               and dataset['sourcetype'] in row['sourcetypes']
               for row in profile.get('indexes', []) if isinstance(row, dict)):
        raise ValueError('authentication_cache_dataset_unavailable')
    # Observation counts/timestamps do not change source meaning. Exact schema,
    # extraction aliases and registered definitions do; unrelated sources do not.
    st = dataset['sourcetype']
    inventory = ((profile.get('index_sourcetype_field_inventory') or {}).get(dataset['index'], {}).get(st)
                 or (profile.get('sourcetype_field_inventory') or {}).get(st) or {})
    fields = inventory.get('fields', [])
    schema = sorted([({'field': item} if isinstance(item, str) else
        {k: item[k] for k in ('field','name','type','category','expression','extraction') if k in item})
        for item in fields if isinstance(item, (str, dict))], key=lambda item: json.dumps(item, sort_keys=True))
    semantics = (profile.get('sourcetype_semantics') or {}).get(st) or KNOWN_SOURCETYPE_SEMANTICS.get(st, {})
    metadata = {'fields': schema, 'aliases': profile.get('aliases', {}),
        'field_aliases': semantics.get('field_aliases', {}),
        'semantic_mappings': semantics.get('semantic_mappings', {}),
        'extraction': inventory.get('extraction', {}), 'schema_version': inventory.get('schema_version'),
        'producer_identity': _semantic_producer_identity()}
    fingerprint = hashlib.sha256(json.dumps(metadata, sort_keys=True, allow_nan=False).encode()).hexdigest()
    return (_verification_connection_identity(), fingerprint,
            dataset['index'], dataset['sourcetype'], definition_fingerprint)


@lru_cache(maxsize=1)
def _semantic_producer_identity():
    return hashlib.sha256(b''.join(path.read_bytes() for path in
        (Path(__file__), Path(__file__).with_name('authentication_sample_evidence.py')))).hexdigest()


def _semantic_ttl():
    from runtime_config import get_runtime_setting
    try:
        value = int(get_runtime_setting('AGTSMITH_AUTHENTICATION_SEMANTIC_TTL_SECONDS',
                                       str(SEMANTIC_OBSERVATION_TTL_SECONDS)))
        return value if 0 <= value <= 86400 else 0
    except (ValueError, TypeError):
        return 0


def _semantic_ttl_explicit():
    from runtime_config import get_runtime_setting
    return bool(get_runtime_setting('AGTSMITH_AUTHENTICATION_SEMANTIC_TTL_SECONDS', ''))


def _strong_documented_authentication_source(source):
    binding = source.get('binding', {}) if isinstance(source, dict) else {}
    support = binding.get('semantic_support', {})
    if (binding.get('binding_kind') != 'documented_value_map'
            or support.get('kind') != 'documented_event_format'
            or support.get('positive_failure_example_required') is not False):
        return False
    from coverage_runtime import verified_source_authentication_bindings
    try:
        verified_source_authentication_bindings({'source_bindings': [source]})
        return True
    except (KeyError, TypeError, ValueError):
        return False


def _semantic_entry_fresh(entry, now):
    created, expires = entry.get('created'), entry.get('expires')
    if type(created) not in (int, float) or not math.isfinite(created) or not math.isfinite(now) or now < created:
        return False
    policy = entry.get('policy')
    if policy == 'documented_identity_bound_v2':
        return expires is None and not _semantic_ttl_explicit() and _strong_documented_authentication_source(entry.get('source'))
    return (policy == 'finite_observation_v2' and type(expires) in (int, float)
        and math.isfinite(expires) and 0 < expires-created <= 86400
        and now-created < min(expires-created, _semantic_ttl()))


def _semantic_cache_path():
    from environment_profile import PROFILE_PATH_DEFAULT
    return Path(os.getenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH',
        str(Path(PROFILE_PATH_DEFAULT).parent / 'authentication_semantic_observations.json'))).expanduser()


def _semantic_now(now_monotonic=None):
    # Retain the existing injected monotonic-clock test/API boundary while
    # storing restart-safe wall-clock observation/expiry timestamps.
    return time.time() + (float(now_monotonic) - time.monotonic() if now_monotonic is not None else 0)


def _semantic_receipt(key, entry, *, version=SEMANTIC_OBSERVATION_VERSION):
    values = [version, key, entry['source'], entry['created'], entry['expires']]
    if version != '1.0':values.append(entry['policy'])
    return hashlib.sha256(json.dumps(values, sort_keys=True, allow_nan=False).encode()).hexdigest()


def _semantic_observation_id(key, entry):
    # Policy tightening is not a newly verified producer observation.
    return hashlib.sha256(json.dumps([key, entry['source'], entry['created']],
        sort_keys=True, allow_nan=False).encode()).hexdigest()


@contextmanager
def _semantic_disk_lock(path):
    import fcntl
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path.parent / (path.name + '.lock'), os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'a') as lock:
        if os.fstat(lock.fileno()).st_uid != os.geteuid():raise OSError('semantic_cache_owner_mismatch')
        os.fchmod(lock.fileno(), 0o600)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:yield
        finally:fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def _read_semantic_cache(path, now, policy_changes=None):
    from coverage_runtime import verified_source_authentication_bindings
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_size > 2 * 1024 * 1024):
            return {}
        payload = json.loads(path.read_text())
        if payload.get('version') not in {'1.0', SEMANTIC_OBSERVATION_VERSION} or not isinstance(payload.get('entries'), list):
            return {}
        entries = {}
        for row in payload['entries'][:128]:
            try:
                key, entry = tuple(row['key']), row['entry']
                if len(key) != 5 or any(not isinstance(k, str) or not k for k in key):continue
                if (entry['receipt'] != _semantic_receipt(key, entry, version=payload['version'])
                        or entry['source']['binding'].get('evidence_level') != 'live_verified'):
                    continue
                if payload['version'] == '1.0':
                    entry['policy'] = 'finite_observation_v2'
                    entry['receipt'] = _semantic_receipt(key, entry)
                    if policy_changes is not None:policy_changes.append(True)
                # Operator limits may narrow a receipt, never elevate or re-age
                # it. Persist narrowing even when it has already expired.
                if entry.get('policy') == 'documented_identity_bound_v2' and _semantic_ttl_explicit():
                    entry['policy'] = 'finite_observation_v2'
                    entry['expires'] = entry['created'] + _semantic_ttl()
                    entry['receipt'] = _semantic_receipt(key, entry)
                    if policy_changes is not None:policy_changes.append(True)
                elif entry.get('policy') == 'finite_observation_v2' and type(entry.get('expires')) in (int, float) and type(entry.get('created')) in (int, float) and entry['expires']-entry['created'] > _semantic_ttl():
                    entry['expires'] = entry['created'] + _semantic_ttl()
                    entry['receipt'] = _semantic_receipt(key, entry)
                    if policy_changes is not None:policy_changes.append(True)
                if not _semantic_entry_fresh(entry, now):continue
                source = entry['source']
                if tuple(source['dataset'].get(k) for k in ('index', 'sourcetype')) != key[2:4]:continue
                binding = source['binding']
                observed = datetime.fromisoformat(binding['verified_at'].replace('Z', '+00:00'))
                if observed.tzinfo is None or observed.timestamp() != entry['created']:
                    continue
                if (binding.get('semantic_support', {}).get('definition_fingerprint')
                        or binding.get('mapping_fingerprint')) != key[-1]:continue
                verified_source_authentication_bindings({'source_bindings': [entry['source']]})
                entries[key] = entry
            except (KeyError, TypeError, ValueError):continue
        return entries
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def _write_semantic_cache(path, entries):
    payload = {'version': SEMANTIC_OBSERVATION_VERSION,
               'entries': [{'key': list(key), 'entry': entry} for key, entry in
                           sorted(entries.items(), key=lambda item: -item[1]['created'])[:128]]}
    wire = json.dumps(payload, sort_keys=True, allow_nan=False)
    if len(wire.encode()) > 2 * 1024 * 1024:raise ValueError('semantic_cache_size_limit')
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(wire)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):os.unlink(temporary)


def _update_semantic_cache(now, *, remember=None, remove=None, expected_receipts=None):
    """One existing verified-source cache, durable across workers/restarts."""
    try:
        path = _semantic_cache_path()
        with _semantic_disk_lock(path):
            policy_changes = []
            entries = _read_semantic_cache(path, now, policy_changes)
            if remove is not None:
                entries = {key: entry for key, entry in entries.items()
                           if not (key[0] == remove[0] and key[2:4] == remove[2:4]
                                   and (expected_receipts is None or _semantic_observation_id(key, entry) in expected_receipts))}
            if remember is not None:
                prior = entries.get(remember[0])
                if prior is None or remember[1]['created'] > prior['created']:
                    entries[remember[0]] = remember[1]
            if remember is not None or remove is not None or policy_changes:_write_semantic_cache(path, entries)
            return entries
    except (OSError, ValueError, ImportError):
        return None


def _prune_authentication_cache(now):
    for key, entry in list(_RECENT_AUTHENTICATION_CACHE.items()):
        if not _semantic_entry_fresh(entry, now):
            del _RECENT_AUTHENTICATION_CACHE[key]


def _authentication_receipt_token(key, entries):
    return {'identity': list(key[:4]), 'receipts': [_semantic_observation_id(prior, entry) for prior, entry in entries.items()
        if prior[0] == key[0] and prior[2:4] == key[2:4]]}


def capture_authentication_observation_token(dataset, *, profile, definition_fingerprint):
    """Snapshot only the source receipts predating a trusted native probe."""
    try:key = _authentication_cache_key(dataset, profile, definition_fingerprint)
    except (TypeError, ValueError, AttributeError, OSError):return {'identity': [], 'receipts': []}
    with _RECENT_AUTHENTICATION_LOCK:
        entries = _update_semantic_cache(_semantic_now())
        return _authentication_receipt_token(key, entries or {})


def _revoke_authentication_observations(key, now, token):
    if not isinstance(token, dict) or token.get('identity') != list(key[:4]):return
    receipts = token.get('receipts')
    if not isinstance(receipts, list) or any(not isinstance(value, str) or re.fullmatch('[0-9a-f]{64}', value) is None for value in receipts):return
    entries = _update_semantic_cache(now, remove=key, expected_receipts=set(receipts))
    if entries is not None:
        _RECENT_AUTHENTICATION_CACHE.clear()
        _RECENT_AUTHENTICATION_CACHE.update(entries)


def remember_verified_authentication_source(source_binding, *, profile, definition_fingerprint,
                                          now_monotonic=None) -> bool:
    """Remember a real live verifier receipt, never extend a reused receipt's life."""
    from coverage_runtime import verified_source_authentication_bindings
    try:
        source = deepcopy(source_binding)
        binding = source['binding']
        if (binding.get('evidence_level') != 'live_verified'
                or binding.get('binding_kind') not in {'event_predicate','value_map','request_local_value_map','documented_value_map'}
                or not isinstance(binding.get('semantic_support', {}), dict)
                or binding.get('semantic_support', {}).get('applicability_basis') == 'shared_native_schema'
                or binding.get('semantic_support', {}).get('reuse')):
            return False
        verified_source_authentication_bindings({'source_bindings': [source]})
        key = _authentication_cache_key(source['dataset'], profile, definition_fingerprint)
        support = binding.get('semantic_support') or {}
        if support.get('definition_fingerprint', definition_fingerprint) != definition_fingerprint:
            return False
        now = _semantic_now(now_monotonic)
        ttl = _semantic_ttl()
        if not math.isfinite(now) or not ttl:return False
        if not isinstance(binding.get('verified_at'), str):return False
        observed = datetime.fromisoformat(binding['verified_at'].replace('Z', '+00:00'))
        if observed.tzinfo is None:return False
        created = observed.timestamp()
        if not 0 <= now - created < ttl:return False
        # Store proof/provenance, not arbitrary event rows attached to evidence.
        source = {k: source[k] for k in ('dataset','binding','context_predicates')}
        source['binding'] = {k: v for k, v in source['binding'].items()
                             if k in SemanticFieldBinding.__dataclass_fields__}
        binding = source['binding']
        binding['observed_values'] = []
        binding['semantic_support'] = {k: v for k, v in binding.get('semantic_support', {}).items() if k in {
            'kind','format_identified','authentication_meaning_supported','failure_predicate_supported',
            'definition_fingerprint','applicability_fingerprint','positive_failure_example_required','applicability_basis'}}
        for name in ('sample_stats','occurrence_evidence'):
            binding[name] = {k: v for k, v in binding.get(name, {}).items()
                             if type(v) in (int, float, bool) and isinstance(k, str)}
        source['binding']['evidence'] = [{k: v for k, v in item.items() if k in {
            'kind','definition_id','definition_version','definition_fingerprint','applicability_fingerprint',
            'provenance','meaning','receipt_sha256','source','field','mapping_version','applicability_basis'}}
            for item in binding.get('evidence', []) if isinstance(item, dict)]
        identity_bound = not _semantic_ttl_explicit() and _strong_documented_authentication_source(source)
        entry = {'created': created, 'expires': None if identity_bound else created + ttl, 'source': source,
                 'policy': 'documented_identity_bound_v2' if identity_bound else 'finite_observation_v2'}
        entry['receipt'] = _semantic_receipt(key, entry)
    except (KeyError, TypeError, ValueError, AttributeError, OSError):
        return False
    with _RECENT_AUTHENTICATION_LOCK:
        _prune_authentication_cache(now)
        if len(_RECENT_AUTHENTICATION_CACHE) >= 128 and key not in _RECENT_AUTHENTICATION_CACHE:
            oldest = min(_RECENT_AUTHENTICATION_CACHE, key=lambda k: _RECENT_AUTHENTICATION_CACHE[k]['created'])
            del _RECENT_AUTHENTICATION_CACHE[oldest]
        _RECENT_AUTHENTICATION_CACHE[key] = entry
        if _update_semantic_cache(now, remember=(key, entry)) is None:
            _RECENT_AUTHENTICATION_CACHE.pop(key, None)
            return False
    return True


def _reused_authentication_source(entry, *, earliest, latest, probe=None, reused_at=None):
    source = deepcopy(entry['source'])
    binding = source['binding']
    prior_scope = deepcopy(binding['scope'])
    binding['scope'] = {**prior_scope, 'earliest': earliest, 'latest': latest}
    binding['evidence_level'] = 'recent_verified'
    binding['value_evidence_source'] = 'recent_verified'
    reused_at = _semantic_now() if reused_at is None else reused_at
    binding['semantic_support'] = {**binding.get('semantic_support', {}), 'reuse': {
        'receipt_sha256': entry['receipt'], 'prior_verified_scope': prior_scope,
        'prior_verified_at': binding.get('verified_at', ''),
        'observation_created_at': datetime.fromtimestamp(entry['created'], timezone.utc).isoformat(),
        'observation_expires_at': datetime.fromtimestamp(entry['expires'], timezone.utc).isoformat() if entry['expires'] is not None else None,
        'ttl_seconds': entry['expires'] - entry['created'] if entry['expires'] is not None else None,
        'freshness_policy': entry['policy'], 'policy_version': SEMANTIC_OBSERVATION_VERSION,
        'reused_at': reused_at, 'observation_age_seconds': max(0, reused_at-entry['created'])}}
    # Earlier observations remain explicitly prior, not observations in the new window.
    binding['observed_values'] = []
    binding['sample_stats'] = {'sampled_records': 0, 'current_window_empty': True}
    binding['occurrence_evidence'] = {'sampled_records': 0, 'failure_observed': False,
                                    'current_window_empty': True,
                                    'source': 'complete_empty_current_window_probe'}
    if probe is not None:
        binding['semantic_support']['reuse']['current_probe_receipt_sha256'] = probe['receipt']
        binding['sample_stats'] = {'sampled_records': probe['evidence']['sampled_records'],
                                  'current_window_empty': False, 'applicable_records': 0}
        binding['occurrence_evidence'] = {key: value for key, value in probe['evidence'].items()
            if key not in {'sample_row_sha256', 'definition_fingerprint'}}
        binding['occurrence_evidence']['source'] = 'complete_compatible_nonmatching_current_window_probe'
    return source


def reuse_verified_authentication_source(dataset, *, earliest, latest, profile, definition_fingerprint,
                                       current_window_empty, contradiction=False, now_monotonic=None,
                                       current_sample=None, revocation_token=None):
    """Reuse meaning with an empty or verified compatible nonmatching sample."""
    try:
        key = _authentication_cache_key(dataset, profile, definition_fingerprint)
    except (TypeError, ValueError, AttributeError, OSError):
        return None
    now = _semantic_now(now_monotonic)
    if not math.isfinite(now):return None
    with _RECENT_AUTHENTICATION_LOCK:
        _prune_authentication_cache(now)
        stored = _update_semantic_cache(now)
        if stored is None:return None
        _RECENT_AUTHENTICATION_CACHE.clear()
        _RECENT_AUTHENTICATION_CACHE.update(stored)
        if contradiction is not False:
            _revoke_authentication_observations(key, now,
                revocation_token if revocation_token is not None else _authentication_receipt_token(key, stored))
            return None
        entry = _RECENT_AUTHENTICATION_CACHE.get(key)
        if not entry or not earliest or not latest:
            return None
        if current_window_empty is True and current_sample is None:
            return _reused_authentication_source(entry, earliest=earliest, latest=latest, reused_at=now)
        if current_window_empty is not False or current_sample is None:return None
        from authentication_sample_evidence import assess_nonmatching_authentication_sample
        evidence, reason = assess_nonmatching_authentication_sample(current_sample, entry['source'])
        if not evidence:
            if reason == 'authentication_format_contradictory_extraction':
                _revoke_authentication_observations(key, now,
                    revocation_token if revocation_token is not None else
                    {'identity': list(key[:4]), 'receipts': [_semantic_observation_id(key, entry)]})
            return None
        from scripts.inference_tasks import current_investigation_id
        probe = {'identity': list(key), 'source_receipt': entry['receipt'],
                 'earliest': earliest, 'latest': latest, 'evidence': evidence,
                 'investigation_id': current_investigation_id()}
        probe['receipt'] = hashlib.sha256(json.dumps(probe, sort_keys=True).encode()).hexdigest()
        probe_key = ('authentication_current_format', probe['receipt'])
        now_probe = time.monotonic()
        for prior in list(_SEMANTIC_VALUE_CACHE):
            if prior[0] == 'authentication_current_format' and not 0 <= now_probe - _SEMANTIC_VALUE_CACHE[prior][0] < LIVE_CACHE_TTL_SECONDS:
                _SEMANTIC_VALUE_CACHE.pop(prior, None)
        active = [key for key in _SEMANTIC_VALUE_CACHE if key[0] == 'authentication_current_format']
        if len(active) >= 128 and probe_key not in _SEMANTIC_VALUE_CACHE:
            _SEMANTIC_VALUE_CACHE.pop(min(active, key=lambda key: _SEMANTIC_VALUE_CACHE[key][0]))
        _SEMANTIC_VALUE_CACHE.setdefault(probe_key, (time.monotonic(), probe, ''))
        return _reused_authentication_source(entry, earliest=earliest, latest=latest, probe=probe, reused_at=now)


def validate_recent_authentication_source(source, *, profile=None, now_monotonic=None) -> bool:
    """Authenticate a reuse receipt against its original cache entry and current identity."""
    try:
        binding = source['binding']
        scope = binding['scope']
        receipt = binding['semantic_support']['reuse']['receipt_sha256']
        now = _semantic_now(now_monotonic)
        if not math.isfinite(now):return False
        actual_profile = load_environment_profile() if profile is None else profile
        with _RECENT_AUTHENTICATION_LOCK:
            stored = _update_semantic_cache(now)
            if stored is None:return False
            _RECENT_AUTHENTICATION_CACHE.clear()
            _RECENT_AUTHENTICATION_CACHE.update(stored)
            _prune_authentication_cache(now)
            for key, entry in _RECENT_AUTHENTICATION_CACHE.items():
                if entry['receipt'] != receipt:
                    continue
                if key != _authentication_cache_key(source['dataset'], actual_profile, key[-1]):
                    return False
                probe = None
                probe_receipt = binding['semantic_support']['reuse'].get('current_probe_receipt_sha256')
                if probe_receipt:
                    cached = _SEMANTIC_VALUE_CACHE.get(('authentication_current_format', probe_receipt))
                    if not cached or not 0 <= time.monotonic() - cached[0] < LIVE_CACHE_TTL_SECONDS:return False
                    probe = cached[1]
                    from scripts.inference_tasks import current_investigation_id
                    if (probe.get('identity') != list(key) or probe.get('source_receipt') != entry['receipt']
                            or probe.get('earliest') != scope['earliest'] or probe.get('latest') != scope['latest']
                            or probe.get('investigation_id') != current_investigation_id()):return False
                reused_at = binding['semantic_support']['reuse'].get('reused_at')
                if type(reused_at) not in (int, float) or not math.isfinite(reused_at) or not entry['created'] <= reused_at <= now:return False
                return source == _reused_authentication_source(entry, earliest=scope['earliest'], latest=scope['latest'], probe=probe, reused_at=reused_at)
    except (KeyError, TypeError, ValueError, AttributeError, OSError):
        return False
    return False


def clear_field_verification_cache() -> None:
    """Explicitly clear probe and semantic observations (primarily for tests)."""
    _LIVE_FIELD_CACHE.clear()
    _SEMANTIC_VALUE_CACHE.clear()
    with _RECENT_AUTHENTICATION_LOCK:
        _RECENT_AUTHENTICATION_CACHE.clear()
        try:
            path = _semantic_cache_path()
            with _semantic_disk_lock(path):
                if path.exists():path.unlink()
        except (OSError, ImportError):pass


def _iso_datetime(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _profile_domain_block(profile: dict[str, Any], index: str, sourcetype: str) -> dict[str, Any]:
    """Return only exact index+sourcetype inventory; never widen across indexes."""
    inventory = profile.get("index_sourcetype_field_inventory", {}) if isinstance(profile, dict) else {}
    if not isinstance(inventory, dict):
        return {}
    index_block = inventory.get(index, {})
    if not isinstance(index_block, dict):
        return {}
    direct = index_block.get(sourcetype, {})
    if isinstance(direct, dict):
        return direct
    sourcetype_l = sourcetype.lower()
    for name, block in index_block.items():
        if str(name).lower() == sourcetype_l and isinstance(block, dict):
            return block
    return {}


def _profile_field_row(block: dict[str, Any], field: str) -> dict[str, Any]:
    field_l = field.lower()
    rows = block.get("fields", []) if isinstance(block, dict) else []
    if not isinstance(rows, list):
        return {}
    for row in rows:
        if isinstance(row, dict) and str(row.get("field", "")).strip().lower() == field_l:
            return row
    return {}


def field_exists(
    index: str,
    sourcetype: str,
    field: str,
    *,
    profile: dict[str, Any] | None = None,
    live_fields: Iterable[str] | None = None,
    now: datetime | None = None,
    freshness_seconds: int = PROFILE_FRESHNESS_SECONDS,
) -> dict[str, Any]:
    """Return scoped field evidence; ``exists`` is true only for live evidence."""
    profile = profile if isinstance(profile, dict) else {}
    now = now or datetime.now(timezone.utc)
    block = _profile_domain_block(profile, index, sourcetype)
    row = _profile_field_row(block, field)
    timestamp = _iso_datetime(block.get("timestamp_utc"))
    age_seconds = (now - timestamp).total_seconds() if timestamp else None
    fresh = age_seconds is not None and 0 <= age_seconds <= max(0, freshness_seconds)
    try:
        count = int(row.get("count", 0) or 0)
    except (TypeError, ValueError):
        count = 0
    samples = row.get("sample_values", []) if isinstance(row, dict) else []
    populated = count > 0 and isinstance(samples, list) and any(str(item).strip() for item in samples)
    candidate = bool(row) and fresh and populated

    live_lookup = {str(item).strip().lower() for item in live_fields or [] if str(item).strip()}
    trusted = field.lower() in live_lookup if live_fields is not None else False
    if trusted:
        level = "trusted"
        source = "live_index_sourcetype_probe"
    elif candidate:
        level = "candidate"
        source = "fresh_index_sourcetype_profile"
    elif row:
        level = "hint"
        source = "stale_or_sparse_index_sourcetype_profile"
    else:
        level = "absent"
        source = "none"
    return {
        "index": index,
        "sourcetype": sourcetype,
        "field": field,
        "exists": trusted,
        "trusted": trusted,
        "candidate": candidate,
        "evidence_level": level,
        "source": source,
        "profile_fresh": fresh,
        "profile_populated": populated,
        "profile_age_seconds": int(age_seconds) if age_seconds is not None else None,
        "sample_values": [str(item) for item in samples[:5]] if isinstance(samples, list) else [],
    }


def _safe_spl_literal(value: str) -> str:
    return str(value or "").replace("\\", "\\\\").replace('"', '\\"')


def _safe_field_identifier(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.:-]*", str(value or "").strip()))


def _profile_fingerprint(
    profile: dict[str, Any],
    index: str,
    sourcetype: str,
    candidates: Iterable[str],
) -> str:
    block = _profile_domain_block(profile, index, sourcetype)
    rows = [
        _profile_field_row(block, candidate)
        for candidate in candidates
        if _safe_field_identifier(candidate)
    ]
    payload = {
        "profile_timestamp": str(profile.get("timestamp_utc", "")),
        "domain_timestamp": str(block.get("timestamp_utc", "")),
        "rows": rows,
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()[:20]


def _semantic_probe_row(data: Any) -> dict[str, Any]:
    if isinstance(data, dict) and any(
        key in data
        for key in (
            "sampled_events", "populated_events", "recognized_events", "recognized_distinct"
        )
    ):
        return dict(data)
    rows = (
        (data.get("structured", {}) or {}).get("results", [])
        if isinstance(data, dict)
        else []
    )
    return dict(rows[0]) if isinstance(rows, list) and rows and isinstance(rows[0], dict) else {}


def _int_value(row: dict[str, Any], key: str) -> int:
    try:
        return max(0, int(float(row.get(key, 0) or 0)))
    except (TypeError, ValueError):
        return 0


def _list_value(row: dict[str, Any], key: str) -> list[str]:
    value = row.get(key, [])
    if isinstance(value, list):
        values = value
    elif isinstance(value, str):
        text = value.strip()
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError, json.JSONDecodeError):
            parsed = None
        values = parsed if isinstance(parsed, list) else [item for item in text.split() if item]
    else:
        values = []
    return list(
        dict.fromkeys(
            str(item).strip().upper()
            for item in values
            if str(item).strip().upper() in HTTP_METHODS
        )
    )


def _status_list_value(row: dict[str, Any], key: str) -> list[str]:
    """Normalize only valid HTTP response-code values from bounded evidence."""
    value = row.get(key, [])
    if isinstance(value, list):
        values = value
    elif isinstance(value, str):
        text = value.strip()
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError, json.JSONDecodeError):
            parsed = None
        values = parsed if isinstance(parsed, list) else [item for item in text.split() if item]
    else:
        values = []
    normalized: list[str] = []
    for item in values:
        text = str(item).strip()
        if not re.fullmatch(r"[1-5]\d{2}", text):
            continue
        numeric = int(text)
        if HTTP_STATUS_MIN <= numeric <= HTTP_STATUS_MAX and str(numeric) not in normalized:
            normalized.append(str(numeric))
    return normalized


def evaluate_http_method_evidence(
    data: Any,
    *,
    independent_corroboration: Iterable[str] = (),
) -> dict[str, Any]:
    """Return a deterministic value-domain verdict for one bounded probe."""
    row = _semantic_probe_row(data)
    sampled = _int_value(row, "sampled_events")
    populated = _int_value(row, "populated_events")
    recognized = _int_value(row, "recognized_events")
    distinct = _int_value(row, "recognized_distinct")
    literal_hits = _int_value(row, "required_literal_hits")
    coverage = populated / sampled if sampled else 0.0
    purity = recognized / populated if populated else 0.0
    corroboration = tuple(
        dict.fromkeys(str(item).strip() for item in independent_corroboration if str(item).strip())
    )
    reasons: list[str] = []
    if sampled < 3:
        reasons.append("SEMANTIC_BINDING_INSUFFICIENT_SAMPLE")
    if coverage < 0.8:
        reasons.append("SEMANTIC_BINDING_LOW_COVERAGE")
    # Multiple recognized verbs are independent value-domain evidence. A single
    # verb is sufficient only when a separate, scoped repository-owned signal
    # establishes the expression's HTTP-method semantics.
    if distinct < 2 and not corroboration:
        reasons.append("SEMANTIC_BINDING_INSUFFICIENT_VALUE_DIVERSITY")
    required_purity = 1.0 if sampled < 10 else 0.8
    if purity < required_purity:
        reasons.append("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH")
    return {
        "verified": not reasons,
        "sampled_events": sampled,
        "populated_events": populated,
        "recognized_events": recognized,
        "recognized_distinct": distinct,
        "required_literal_hits": literal_hits,
        "coverage": round(coverage, 4),
        "recognized_ratio": round(purity, 4),
        "observed_values": _list_value(row, "observed_values"),
        "independent_corroboration": list(corroboration),
        "evidence_strength": (
            "multi_value_domain"
            if distinct >= 2
            else "single_value_corroborated"
            if corroboration
            else "single_value_uncorroborated"
        ),
        "reason_codes": reasons,
    }


def evaluate_http_status_evidence(
    data: Any,
    *,
    independent_corroboration: Iterable[str] = (),
) -> dict[str, Any]:
    """Verify scoped HTTP status evidence without trusting numeric values alone."""
    row = _semantic_probe_row(data)
    sampled = _int_value(row, "sampled_events")
    populated = _int_value(row, "populated_events")
    recognized = _int_value(row, "recognized_events")
    distinct = _int_value(row, "recognized_distinct")
    literal_hits = _int_value(row, "required_literal_hits")
    coverage = populated / sampled if sampled else 0.0
    purity = recognized / populated if populated else 0.0
    corroboration = tuple(
        dict.fromkeys(str(item).strip() for item in independent_corroboration if str(item).strip())
    )
    reasons: list[str] = []
    if sampled < 3:
        reasons.append("SEMANTIC_BINDING_INSUFFICIENT_SAMPLE")
    if coverage < 0.8:
        reasons.append("SEMANTIC_BINDING_LOW_COVERAGE")
    # Numeric range is weaker evidence than the HTTP verb vocabulary. A
    # status binding always needs a scoped repository-owned semantic signal;
    # a single compatible code additionally needs that same corroboration to
    # avoid treating `status=200` as proof on an arbitrary event type.
    if not corroboration:
        reasons.append("SEMANTIC_BINDING_STATUS_CONTEXT_UNPROVEN")
    if distinct < 2 and not corroboration:
        reasons.append("SEMANTIC_BINDING_INSUFFICIENT_VALUE_DIVERSITY")
    required_purity = 1.0 if sampled < 10 else 0.8
    if purity < required_purity:
        reasons.append("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH")
    return {
        "verified": not reasons,
        "sampled_events": sampled,
        "populated_events": populated,
        "recognized_events": recognized,
        "recognized_distinct": distinct,
        "required_literal_hits": literal_hits,
        "coverage": round(coverage, 4),
        "recognized_ratio": round(purity, 4),
        "observed_values": _status_list_value(row, "observed_values"),
        "independent_corroboration": list(corroboration),
        "evidence_strength": (
            "multi_value_domain_corroborated"
            if distinct >= 2 and corroboration
            else "single_value_corroborated"
            if corroboration
            else "numeric_domain_uncorroborated"
        ),
        "reason_codes": reasons,
    }


def evaluate_directional_ip_evidence(data: Any, *, independent_corroboration: Iterable[str] = ()) -> dict[str, Any]:
    """Verify IP value shape while requiring separate scoped direction evidence."""
    row = _semantic_probe_row(data)
    sampled, populated, recognized = (_int_value(row, key) for key in ("sampled_events", "populated_events", "recognized_events"))
    coverage = populated / sampled if sampled else 0.0
    purity = recognized / populated if populated else 0.0
    corroboration = tuple(dict.fromkeys(str(item).strip() for item in independent_corroboration if str(item).strip()))
    reasons: list[str] = []
    # Splunk supplies a bounded representative-value set.  Validate that set
    # here with the standard library rather than trusting an SPL regex: an
    # IP-shaped value is evidence only if it is a real IPv4/IPv6 literal.
    observed_values = [str(value).strip() for value in row.get("observed_values", []) if str(value).strip()]
    normalized_values: list[str] = []
    malformed_values: list[str] = []
    for value in observed_values:
        try:
            normalized_values.append(str(ipaddress.ip_address(value)))
        except ValueError:
            malformed_values.append(value)
    if sampled < 3: reasons.append("SEMANTIC_BINDING_INSUFFICIENT_SAMPLE")
    if coverage < .8: reasons.append("SEMANTIC_BINDING_LOW_COVERAGE")
    if purity < (1.0 if sampled < 10 else .8): reasons.append("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH")
    if malformed_values:
        reasons.append("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH")
    if not corroboration: reasons.append("SEMANTIC_BINDING_DIRECTION_UNPROVEN")
    return {"verified": not reasons, "sampled_events": sampled, "populated_events": populated,
            "recognized_events": recognized, "recognized_distinct": _int_value(row,"recognized_distinct"),
            "required_literal_hits": _int_value(row,"required_literal_hits"), "coverage": round(coverage,4),
            "recognized_ratio": round(purity,4), "observed_values": normalized_values,
            "malformed_values": malformed_values,
            "independent_corroboration": list(corroboration), "evidence_strength": "directionally_corroborated" if corroboration else "ip_only", "reason_codes": reasons}


def evaluate_directional_port_evidence(data: Any, *, independent_corroboration: Iterable[str] = ()) -> dict[str, Any]:
    """Verify numeric port shape while requiring separate scoped direction evidence.

    A value in the transport-port range is deliberately only usability
    evidence.  Exact-scope registered provenance remains the authority for
    both *port* meaning and source/destination direction.
    """
    row = _semantic_probe_row(data)
    sampled, populated, recognized = (
        _int_value(row, key)
        for key in ("sampled_events", "populated_events", "recognized_events")
    )
    coverage = populated / sampled if sampled else 0.0
    purity = recognized / populated if populated else 0.0
    corroboration = tuple(
        dict.fromkeys(str(item).strip() for item in independent_corroboration if str(item).strip())
    )
    normalized_values: list[int] = []
    malformed_values: list[str] = []
    for raw_value in row.get("observed_values", []):
        if isinstance(raw_value, bool):
            malformed_values.append(str(raw_value))
            continue
        text = str(raw_value).strip()
        if not re.fullmatch(r"[0-9]+", text):
            malformed_values.append(text)
            continue
        value = int(text)
        if 0 <= value <= 65535:
            normalized_values.append(value)
        else:
            malformed_values.append(text)
    reasons: list[str] = []
    if sampled < 3:
        reasons.append("SEMANTIC_BINDING_INSUFFICIENT_SAMPLE")
    if coverage < 0.8:
        reasons.append("SEMANTIC_BINDING_LOW_COVERAGE")
    if purity < (1.0 if sampled < 10 else 0.8) or malformed_values:
        reasons.append("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH")
    if not corroboration:
        reasons.append("SEMANTIC_BINDING_PORT_DIRECTION_UNPROVEN")
    return {
        "verified": not reasons,
        "sampled_events": sampled,
        "populated_events": populated,
        "recognized_events": recognized,
        "recognized_distinct": _int_value(row, "recognized_distinct"),
        "required_literal_hits": _int_value(row, "required_literal_hits"),
        "coverage": round(coverage, 4),
        "recognized_ratio": round(purity, 4),
        "observed_values": normalized_values,
        "malformed_values": malformed_values,
        "independent_corroboration": list(corroboration),
        "evidence_strength": "directional_port_corroborated" if corroboration else "port_numeric_unproven",
        "reason_codes": reasons,
    }


def evaluate_user_evidence(data: Any, *, independent_corroboration: Iterable[str] = ()) -> dict[str, Any]:
    """Check that a provenance-backed identity expression is live and populated.

    Identity-shaped values intentionally contribute no semantic proof: there is
    no safe universal username vocabulary.  Exact-scope corroboration is the
    authority; values merely establish field usability.
    """
    row = _semantic_probe_row(data)
    sampled, populated = (_int_value(row, key) for key in ("sampled_events", "populated_events"))
    coverage = populated / sampled if sampled else 0.0
    corroboration = tuple(dict.fromkeys(str(item).strip() for item in independent_corroboration if str(item).strip()))
    reasons: list[str] = []
    if sampled < 3:
        reasons.append("SEMANTIC_BINDING_INSUFFICIENT_SAMPLE")
    if coverage < 0.8:
        reasons.append("SEMANTIC_BINDING_LOW_COVERAGE")
    if not corroboration:
        reasons.append("SEMANTIC_BINDING_USER_CONTEXT_UNPROVEN")
    return {
        "verified": not reasons,
        "sampled_events": sampled,
        "populated_events": populated,
        "recognized_events": populated,
        "recognized_distinct": _int_value(row, "recognized_distinct"),
        "required_literal_hits": _int_value(row, "required_literal_hits"),
        "coverage": round(coverage, 4),
        "recognized_ratio": 1.0 if populated else 0.0,
        "observed_values": [str(value) for value in row.get("observed_values", []) if str(value)],
        "independent_corroboration": list(corroboration),
        "evidence_strength": "scoped_identity_corroborated" if corroboration else "identity_values_unproven",
        "reason_codes": reasons,
    }


def evaluate_registered_label_evidence(data: Any, *, independent_corroboration: Iterable[str] = ()) -> dict[str, Any]:
    """Check usability of an operation label with exact-scope semantic provenance."""
    verdict = evaluate_user_evidence(data, independent_corroboration=independent_corroboration)
    verdict["reason_codes"] = [code.replace("USER_CONTEXT", "LABEL_CONTEXT") for code in verdict["reason_codes"]]
    verdict["evidence_strength"] = "scoped_label_corroborated" if verdict["independent_corroboration"] else "label_values_unproven"
    return verdict


def evaluate_process_name_evidence(
    data: Any,
    *,
    independent_corroboration: Iterable[str] = (),
) -> dict[str, Any]:
    """Verify a registered process expression is populated and leaf-name usable.

    Executable-looking strings provide no process/parent/file semantic proof.
    Exact-scope repository corroboration is mandatory; values only confirm that
    the registered normalization produces usable canonical process names.
    """
    row = _semantic_probe_row(data)
    sampled = _int_value(row, "sampled_events")
    populated = _int_value(row, "populated_events")
    recognized = _int_value(row, "recognized_events")
    coverage = populated / sampled if sampled else 0.0
    purity = recognized / populated if populated else 0.0
    corroboration = tuple(
        dict.fromkeys(
            str(item).strip()
            for item in independent_corroboration
            if str(item).strip()
        )
    )
    reasons: list[str] = []
    if sampled < 3:
        reasons.append("SEMANTIC_BINDING_INSUFFICIENT_SAMPLE")
    if coverage < 0.8:
        reasons.append("SEMANTIC_BINDING_LOW_COVERAGE")
    if purity < (1.0 if sampled < 10 else 0.8):
        reasons.append("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH")
    if not corroboration:
        reasons.append("SEMANTIC_BINDING_PROCESS_CONTEXT_UNPROVEN")
    return {
        "verified": not reasons,
        "sampled_events": sampled,
        "populated_events": populated,
        "recognized_events": recognized,
        "recognized_distinct": _int_value(row, "recognized_distinct"),
        "required_literal_hits": _int_value(row, "required_literal_hits"),
        "coverage": round(coverage, 4),
        "recognized_ratio": round(purity, 4),
        "observed_values": [
            str(value) for value in row.get("observed_values", []) if str(value)
        ],
        "independent_corroboration": list(corroboration),
        "evidence_strength": (
            "scoped_process_mapping_live_verified"
            if corroboration
            else "executable_shape_unproven"
        ),
        "reason_codes": reasons,
    }


def evaluate_process_path_evidence(
    data: Any,
    *,
    independent_corroboration: Iterable[str] = (),
) -> dict[str, Any]:
    """Verify a registered canonical process-path expression is usable.

    Path syntax is value-shape evidence only. Exact-scope registered process
    provenance remains mandatory so parent and target-file paths cannot bind.
    """
    row = _semantic_probe_row(data)
    sampled = _int_value(row, "sampled_events")
    populated = _int_value(row, "populated_events")
    recognized = _int_value(row, "recognized_events")
    coverage = populated / sampled if sampled else 0.0
    purity = recognized / populated if populated else 0.0
    corroboration = tuple(
        dict.fromkeys(
            str(item).strip()
            for item in independent_corroboration
            if str(item).strip()
        )
    )
    reasons: list[str] = []
    if sampled < 3:
        reasons.append("SEMANTIC_BINDING_INSUFFICIENT_SAMPLE")
    if coverage < 0.8:
        reasons.append("SEMANTIC_BINDING_LOW_COVERAGE")
    if purity < (1.0 if sampled < 10 else 0.8):
        reasons.append("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH")
    if not corroboration:
        reasons.append("SEMANTIC_BINDING_PROCESS_PATH_CONTEXT_UNPROVEN")
    return {
        "verified": not reasons,
        "sampled_events": sampled,
        "populated_events": populated,
        "recognized_events": recognized,
        "recognized_distinct": _int_value(row, "recognized_distinct"),
        "required_literal_hits": _int_value(row, "required_literal_hits"),
        "coverage": round(coverage, 4),
        "recognized_ratio": round(purity, 4),
        "observed_values": [
            str(value) for value in row.get("observed_values", []) if str(value)
        ],
        "independent_corroboration": list(corroboration),
        "evidence_strength": (
            "scoped_process_path_mapping_live_verified"
            if corroboration
            else "path_shape_unproven"
        ),
        "reason_codes": reasons,
    }


def evaluate_authentication_outcome_evidence(
    data: Any,
    *,
    independent_corroboration: Iterable[str] = (),
) -> dict[str, Any]:
    """Verify mapped values are usable without treating their vocabulary as proof."""
    row = _semantic_probe_row(data)
    sampled = _int_value(row, "sampled_events")
    populated = _int_value(row, "populated_events")
    recognized = _int_value(row, "recognized_events")
    coverage = populated / sampled if sampled else 0.0
    purity = recognized / populated if populated else 0.0
    corroboration = tuple(
        dict.fromkeys(
            str(item).strip()
            for item in independent_corroboration
            if str(item).strip()
        )
    )
    reasons: list[str] = []
    if sampled < 3:
        reasons.append("SEMANTIC_BINDING_INSUFFICIENT_SAMPLE")
    if coverage < 0.8:
        reasons.append("SEMANTIC_BINDING_LOW_COVERAGE")
    if not corroboration:
        reasons.append("SEMANTIC_BINDING_AUTHENTICATION_CONTEXT_UNPROVEN")
    if purity < (1.0 if sampled < 10 else 0.8):
        reasons.append("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH")
    return {
        "verified": not reasons,
        "sampled_events": sampled,
        "populated_events": populated,
        "recognized_events": recognized,
        "recognized_distinct": _int_value(row, "recognized_distinct"),
        "required_literal_hits": _int_value(row, "required_literal_hits"),
        "coverage": round(coverage, 4),
        "recognized_ratio": round(purity, 4),
        "observed_values": [
            str(value) for value in row.get("observed_values", []) if str(value)
        ],
        "independent_corroboration": list(corroboration),
        "evidence_strength": (
            "scoped_authentication_mapping_live_verified"
            if corroboration
            else "outcome_vocabulary_unproven"
        ),
        "reason_codes": reasons,
    }


def _semantic_probe_literal(value: Any) -> str:
    if isinstance(value, bool):
        return "true()" if value else "false()"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    return f'"{_safe_spl_literal(str(value))}"'


def _default_semantic_value_verifier(request: dict[str, Any], *, runner=None) -> dict[str, Any]:
    from minimal_question_to_answer import run_splunk_query_args

    index = str(request.get("index", ""))
    sourcetype = str(request.get("sourcetype", ""))
    expression = str(request.get("expression", "")).strip()
    prelude = str(request.get("prelude", "")).strip().lstrip("|").strip()
    semantic_role = str(request.get("semantic_role", "")).strip().casefold()
    required_literals = [
        str(item).strip().upper()
        for item in request.get("required_literals", [])
        if semantic_role == "http_method" and str(item).strip().upper() in HTTP_METHODS
    ]
    if semantic_role == "http_status":
        required_literals = [
            str(int(item)).strip()
            for item in request.get("required_literals", [])
            if re.fullmatch(r"[1-5]\d{2}", str(item).strip())
        ]
    required_literal = required_literals[0] if required_literals else ""
    stages = [
        f'search index="{_safe_spl_literal(index)}" sourcetype="{_safe_spl_literal(sourcetype)}"',
    ]
    event_mapping = request.get("event_mapping", {}) or {}
    if event_mapping:
        stages[0] += f' {event_mapping["field"]}={_semantic_probe_literal(event_mapping["value"])}'
    authentication_mapping = (
        request.get("authentication_mapping", {})
        if isinstance(request.get("authentication_mapping"), dict)
        else {}
    )
    mapped_values = [
        item
        for outcome in ("success", "failure")
        for item in (
            authentication_mapping.get("values", {}).get(outcome, [])
            if isinstance(authentication_mapping.get("values"), dict)
            else []
        )
    ]
    if semantic_role == "authentication_outcome" and authentication_mapping.get("scope_to_values") and mapped_values:
        stages.append(
            "where "
            + "("
            + " OR ".join(
                f"{expression}={_semantic_probe_literal(item)}" for item in mapped_values
            )
            + ")"
        )
    stages.append(f"head {min(SEMANTIC_SAMPLE_SIZE, _bounded_probe_row_limit(request.get('max_row_limit', 200)))}")
    if prelude:
        stages.append(prelude)
    if semantic_role == "authentication_outcome":
        recognized_condition = " OR ".join(
            f"{expression}={_semantic_probe_literal(item)}" for item in mapped_values
        ) or "false()"
        requested_source_values = [
            item
            for outcome in request.get("required_literals", [])
            for item in (
                authentication_mapping.get("values", {}).get(str(outcome).casefold(), [])
                if isinstance(authentication_mapping.get("values"), dict)
                else []
            )
        ]
        requested_condition = " OR ".join(
            f"{expression}={_semantic_probe_literal(item)}"
            for item in requested_source_values
        ) or "false()"
        stages.extend(
            [
                f"eval __agtsmith_auth_outcome_source={expression}",
                "stats count as sampled_events "
                "sum(eval(if(isnotnull(__agtsmith_auth_outcome_source),1,0))) as populated_events "
                f"sum(eval(if({recognized_condition},1,0))) as recognized_events "
                f"dc(eval(if({recognized_condition},tostring(__agtsmith_auth_outcome_source),null()))) as recognized_distinct "
                f"values(eval(if({recognized_condition},tostring(__agtsmith_auth_outcome_source),null()))) as observed_values "
                f"sum(eval(if({requested_condition},1,0))) as required_literal_hits",
            ]
        )
    elif semantic_role in {"src_ip", "dest_ip", "user", "operation"}:
        # The representative values are authoritatively parsed by
        # `evaluate_directional_ip_evidence` with `ipaddress`; this bounded
        # probe deliberately avoids treating a permissive SPL regex as IP
        # validation (notably for malformed IPv4 octets).
        stages.extend([f"eval __agtsmith_ip=trim(tostring({expression}))", "stats count as sampled_events count(eval(if(len(__agtsmith_ip)>0,1,null()))) as populated_events sum(eval(if(len(__agtsmith_ip)>0,1,0))) as recognized_events dc(__agtsmith_ip) as recognized_distinct values(__agtsmith_ip) as observed_values sum(eval(if(false(),1,0))) as required_literal_hits"])
    elif semantic_role in {"src_port", "dest_port"}:
        stages.extend(
            [
                f"eval __agtsmith_port=trim(tostring({expression}))",
                "stats count as sampled_events "
                "sum(eval(if(len(__agtsmith_port)>0,1,0))) as populated_events "
                "sum(eval(if(match(__agtsmith_port,\"^[0-9]+$\") AND tonumber(__agtsmith_port)>=0 AND tonumber(__agtsmith_port)<=65535,1,0))) as recognized_events "
                "dc(eval(if(match(__agtsmith_port,\"^[0-9]+$\") AND tonumber(__agtsmith_port)>=0 AND tonumber(__agtsmith_port)<=65535,__agtsmith_port,null()))) as recognized_distinct "
                "values(__agtsmith_port) as observed_values "
                "sum(eval(if(false(),1,0))) as required_literal_hits",
            ]
        )
    elif semantic_role == "process_name":
        stages.extend(
            [
                f"eval __agtsmith_process_name=trim(tostring({expression}))",
                "stats count as sampled_events "
                "sum(eval(if(len(__agtsmith_process_name)>0,1,0))) as populated_events "
                "sum(eval(if(len(__agtsmith_process_name)>0 AND len(__agtsmith_process_name)<=255 "
                "AND NOT match(__agtsmith_process_name,\"[\\\\/]\"),1,0))) as recognized_events "
                "dc(__agtsmith_process_name) as recognized_distinct "
                "values(__agtsmith_process_name) as observed_values "
                "sum(eval(if(false(),1,0))) as required_literal_hits",
            ]
        )
    elif semantic_role == "process_path":
        stages.extend(
            [
                f"eval __agtsmith_process_path=trim(tostring({expression}))",
                "stats count as sampled_events "
                "sum(eval(if(len(__agtsmith_process_path)>0,1,0))) as populated_events "
                "sum(eval(if(match(__agtsmith_process_path,\"^(?:[A-Za-z]:[\\\\\\\\/]|\\\\\\\\\\\\|/)\"),1,0))) as recognized_events "
                "dc(__agtsmith_process_path) as recognized_distinct "
                "values(__agtsmith_process_path) as observed_values "
                "sum(eval(if(false(),1,0))) as required_literal_hits",
            ]
        )
    elif semantic_role == "http_status":
        stages.extend(
            [
                f"eval __agtsmith_http_status=tonumber(trim(tostring({expression})))",
                "stats count as sampled_events "
                "sum(eval(if(isnotnull(__agtsmith_http_status),1,0))) as populated_events "
                f"sum(eval(if(__agtsmith_http_status>={HTTP_STATUS_MIN} AND __agtsmith_http_status<={HTTP_STATUS_MAX},1,0))) as recognized_events "
                f"dc(eval(if(__agtsmith_http_status>={HTTP_STATUS_MIN} AND __agtsmith_http_status<={HTTP_STATUS_MAX},__agtsmith_http_status,null()))) as recognized_distinct "
                f"values(eval(if(__agtsmith_http_status>={HTTP_STATUS_MIN} AND __agtsmith_http_status<={HTTP_STATUS_MAX},tostring(__agtsmith_http_status),null()))) as observed_values "
                + (
                    f"sum(eval(if(__agtsmith_http_status={required_literal},1,0))) as required_literal_hits"
                    if required_literal
                    else "sum(eval(if(false(),1,0))) as required_literal_hits"
                ),
            ]
        )
    else:
        allowed = ",".join(f'"{item}"' for item in HTTP_METHODS)
        stages.extend(
            [
                f"eval __agtsmith_http_method=upper(trim(tostring({expression})))",
                "stats count as sampled_events "
                "sum(eval(if(len(__agtsmith_http_method)>0,1,0))) as populated_events "
                f"sum(eval(if(in(__agtsmith_http_method,{allowed}),1,0))) as recognized_events "
                f"dc(eval(if(in(__agtsmith_http_method,{allowed}),__agtsmith_http_method,null()))) as recognized_distinct "
                f"values(eval(if(in(__agtsmith_http_method,{allowed}),__agtsmith_http_method,null()))) as observed_values "
                + (
                    f'sum(eval(if(__agtsmith_http_method="{required_literal}",1,0))) as required_literal_hits'
                    if required_literal
                    else "sum(eval(if(false(),1,0))) as required_literal_hits"
                ),
            ]
        )
    if event_mapping:
        stages[-1] += (
            f' sum(eval(if(Channel={_semantic_probe_literal(event_mapping["channel"])},1,0)))'
            ' as mapped_channel_events'
        )
    return (runner or run_splunk_query_args)(
        {
            "query": " | ".join(stages),
            "earliest_time": str(request.get("earliest_time", "-7d")),
            "latest_time": str(request.get("latest_time", "now")),
            "row_limit": 1,
        },
        intent=f"semantic_binding_{semantic_role or 'http_method'}",
        summary_hint=f"bounded {semantic_role or 'http_method'} semantic verification",
    )


def _verify_semantic_value(
    request: dict[str, Any],
    *,
    verifier: SemanticValueVerifier | None,
    profile_fingerprint: str,
    cache_ttl_seconds: int,
) -> tuple[dict[str, Any], str, bool]:
    key = (
        _verification_connection_identity(),
        str(request.get("semantic_role", "")) + ":" + str(request.get("max_row_limit", 200)),
        str(request.get("index", "")),
        str(request.get("sourcetype", "")),
        str(request.get("earliest_time", "")),
        str(request.get("latest_time", "")),
        str(request.get("expression", ""))
        + "|"
        + str(request.get("prelude", ""))
        + "|"
        + ",".join(str(item) for item in request.get("required_literals", []))
        + "|"
        + ",".join(str(item) for item in request.get("independent_corroboration", [])),
        str(
            (
                request.get("authentication_mapping", {})
                if isinstance(request.get("authentication_mapping"), dict)
                else {}
            ).get("mapping_fingerprint", "")
        )
        + "|"
        + json.dumps(
            request.get("authentication_mapping", {}),
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        + "|"
        + json.dumps(
            request.get("process_mapping", {}),
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ) + "|" + json.dumps(request.get("event_mapping", {}), sort_keys=True),
        profile_fingerprint,
        verifier,
    )
    cached = _SEMANTIC_VALUE_CACHE.get(key)
    now_mono = time.monotonic()
    if cached and now_mono - cached[0] <= max(0, cache_ttl_seconds):
        return dict(cached[1]), cached[2], True
    try:
        raw = (verifier or _default_semantic_value_verifier)(dict(request))
        from spl_field_discovery import field_inventory_completeness_error
        completeness_error = field_inventory_completeness_error(raw)
        if completeness_error:
            raise ValueError('semantic_probe_' + completeness_error.removeprefix('field_inventory_'))
        rows = raw['structured']['results']
        if len(rows) != 1 or not isinstance(rows[0], dict):
            raise ValueError('semantic_probe_aggregate_malformed')
        role_name = str(request.get("semantic_role", "")).strip().casefold()
        evaluator = evaluate_authentication_outcome_evidence if role_name == "authentication_outcome" else evaluate_http_status_evidence if role_name == "http_status" else evaluate_directional_ip_evidence if role_name in {"src_ip", "dest_ip"} else evaluate_directional_port_evidence if role_name in {"src_port", "dest_port"} else evaluate_user_evidence if role_name == "user" else evaluate_registered_label_evidence if role_name == "operation" else evaluate_process_name_evidence if role_name == "process_name" else evaluate_process_path_evidence if role_name == "process_path" else evaluate_http_method_evidence
        verdict = evaluator(raw, independent_corroboration=request.get("independent_corroboration", ()))
        if request.get("event_mapping"):
            row = _semantic_probe_row(raw)
            sampled = _int_value(row, "sampled_events")
            if sampled < 1 or _int_value(row, "mapped_channel_events") != sampled:
                verdict["verified"] = False
                verdict["reason_codes"] = list(verdict.get("reason_codes", [])) + ["SEMANTIC_BINDING_EVENT_CHANNEL_UNPROVEN"]
        error = ""
    except Exception as exc:
        verdict = {
            "verified": False,
            "observed_values": [],
            "reason_codes": ["SEMANTIC_BINDING_PROBE_UNAVAILABLE"],
        }
        error = f"{type(exc).__name__}:{exc}"
    _SEMANTIC_VALUE_CACHE[key] = (now_mono, dict(verdict), error)
    return verdict, error, False


def _extract_live_field_names(data: Any) -> set[str]:
    if isinstance(data, (set, tuple, list)):
        rows = data
    elif isinstance(data, dict):
        rows = (data.get("structured", {}) or {}).get("results", [])
    else:
        rows = []
    names: set[str] = set()
    if isinstance(rows, (set, tuple, list)):
        for row in rows:
            if isinstance(row, dict):
                name = str(row.get("field", "")).strip()
            else:
                name = str(row).strip()
            if name:
                names.add(name)
    return names


def _bounded_probe_row_limit(value: Any = 200) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError("field_probe_row_limit_must_be_positive_integer")
    return min(200, value)


def _default_live_verifier(index: str, sourcetype: str, earliest_time: str, latest_time: str, *, max_row_limit: int = 200, runner=None) -> dict[str, Any]:
    from minimal_question_to_answer import run_splunk_query_args

    row_limit = _bounded_probe_row_limit(max_row_limit)
    source_clause=f' sourcetype="{_safe_spl_literal(sourcetype)}"' if sourcetype else ''
    query = (
        f'search index="{_safe_spl_literal(index)}"{source_clause} '
        f"| head {min(LIVE_SAMPLE_SIZE, row_limit)} | fields * | fieldsummary maxvals=1"
    )
    return (runner or run_splunk_query_args)(
        {
            "query": query,
            "earliest_time": earliest_time,
            "latest_time": latest_time,
            "row_limit": row_limit,
        },
        intent="field_strategy_verification",
        summary_hint="bounded field capability verification",
    )


def _verify_domain_fields(
    index: str,
    sourcetype: str,
    earliest_time: str,
    latest_time: str,
    *,
    verifier: FieldVerifier | None,
    cache_ttl_seconds: int,
    max_row_limit: int = 200,
) -> tuple[set[str], str, bool]:
    # Custom verifiers are isolated so deterministic benchmark/test evidence
    # cannot contaminate another case that happens to share the same domain/window.
    row_limit = _bounded_probe_row_limit(max_row_limit)
    key = (_verification_connection_identity(), index, sourcetype, earliest_time, latest_time, verifier, row_limit)
    cached = _LIVE_FIELD_CACHE.get(key)
    now_mono = time.monotonic()
    if cached and now_mono - cached[0] <= max(0, cache_ttl_seconds):
        return set(cached[1]), cached[2], True
    try:
        data = (verifier(index, sourcetype, earliest_time, latest_time) if verifier else
                _default_live_verifier(index, sourcetype, earliest_time, latest_time, max_row_limit=row_limit))
        fields = _extract_live_field_names(data)
        # A bounded backend inventory still proves the names it returned, but
        # must not masquerade as a complete inventory when later fields were cut.
        if verifier is None:
            from spl_field_discovery import field_inventory_completeness_error
            error = field_inventory_completeness_error(data)
        else:
            error = ""
    except Exception as exc:
        fields = set()
        error = f"{type(exc).__name__}:{exc}"
    _LIVE_FIELD_CACHE[key] = (now_mono, set(fields), error)
    return fields, error, False


def _indexes_from_bound(bound: dict[str, Any]) -> list[str]:
    explicit = bound.get("indexes", [])
    if isinstance(explicit, list):
        cleaned = [str(item).strip() for item in explicit if str(item).strip() and "*" not in str(item)]
        if cleaned:
            return list(dict.fromkeys(cleaned))
    expr = str(bound.get("index_expr", ""))
    found = [
        next(part for part in match if part).strip()
        for match in re.findall(
            r'index\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([^\s|()]+))',
            expr,
            flags=re.IGNORECASE,
        )
    ]
    return list(dict.fromkeys(name for name in found if name and "*" not in name and not name.startswith("_")))


def _strategy_domains(
    bound: dict[str, Any],
    analytical_plan: dict[str, Any],
    indexes: list[str],
    sourcetype: str,
) -> list[dict[str, str]]:
    """Return exact plan/binding domains without widening wildcard scope."""
    if bound.get('source')=='request_explicit_index_population':
        locks=bound.get('dataset_locks') or {}
        if not locks.get('sourcetypes'):
            return [{'index':index,'sourcetype':''} for index in indexes
                    if index in (locks.get('indexes') or []) and '*' not in index]
    raw_domains: list[dict[str, Any]] = []
    datasets = analytical_plan.get("datasets", []) if isinstance(analytical_plan, dict) else []
    candidates = bound.get("candidate_domains", [])
    candidate_rows = [item for item in candidates if isinstance(item, dict)] if isinstance(candidates, list) else []
    locks = bound.get("dataset_locks", {}) if isinstance(bound.get("dataset_locks"), dict) else {}
    locked_indexes = {
        str(item).strip().casefold()
        for item in locks.get("indexes", [])
        if str(item).strip()
    }
    locked_sourcetypes = {
        str(item).strip().casefold()
        for item in locks.get("sourcetypes", [])
        if str(item).strip()
    }
    has_explicit_locks = bool(locked_indexes or locked_sourcetypes)
    if candidate_rows and not has_explicit_locks:
        # Mirror bind_analytical_plan: profile/domain candidates replace model-
        # guessed branches instead of broadening verification to both.
        raw_domains.extend(candidate_rows)
    else:
        if isinstance(datasets, list):
            raw_domains.extend(item for item in datasets if isinstance(item, dict))
        raw_domains.extend(candidate_rows)
        raw_domains.extend({"index": index, "sourcetype": sourcetype} for index in indexes)
    domains: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in raw_domains:
        index = str(item.get("index", "")).strip()
        domain_sourcetype = str(item.get("sourcetype", sourcetype)).strip() or sourcetype
        if not index or not domain_sourcetype or "*" in index or "*" in domain_sourcetype:
            continue
        # Candidate/profile domains can refine an unlocked component, but can
        # never widen a component the analyst explicitly locked.
        if locked_indexes and index.casefold() not in locked_indexes:
            continue
        if locked_sourcetypes and domain_sourcetype.casefold() not in locked_sourcetypes:
            continue
        key = (index.casefold(), domain_sourcetype.casefold())
        if key not in seen:
            domains.append({"index": index, "sourcetype": domain_sourcetype})
            seen.add(key)
    return domains


def _semantic_aliases(sourcetype: str) -> dict[str, list[str]]:
    block: dict[str, Any] = {}
    for name, value in KNOWN_SOURCETYPE_SEMANTICS.items():
        if str(name).lower() == sourcetype.lower() and isinstance(value, dict):
            block = value
            break
    aliases = block.get("field_aliases", {}) if isinstance(block.get("field_aliases"), dict) else {}
    resolved = {
        str(role): [str(field).strip() for field in fields if str(field).strip()]
        for role, fields in aliases.items()
        if isinstance(fields, list)
    }
    # Historical sourcetype cards use `status_code`; the typed analyst contract
    # uses `http_status`.  This is candidate generation only, never proof.
    status_candidates: list[str] = []
    for key in ("status", "status_code", "http_status"):
        status_candidates.extend(resolved.get(key, []))
    if status_candidates:
        resolved["status"] = list(dict.fromkeys(status_candidates))
    user_candidates: list[str] = []
    for key in ("user", "username"):
        user_candidates.extend(resolved.get(key, []))
    if user_candidates:
        resolved["user"] = list(dict.fromkeys(user_candidates))
    process_candidates: list[str] = []
    for key in ("process_name", "process"):
        process_candidates.extend(resolved.get(key, []))
    if process_candidates:
        resolved["process_name"] = list(dict.fromkeys(process_candidates))
    process_path_candidates: list[str] = []
    for key in ("process_path",):
        process_path_candidates.extend(resolved.get(key, []))
    if process_path_candidates:
        resolved["process_path"] = list(dict.fromkeys(process_path_candidates))
    return resolved


def _registered_semantic_corroboration(
    semantic_role: str,
    candidate: str,
    domains: Iterable[dict[str, str]],
) -> tuple[str, ...]:
    """Return repository-owned, exact-scope semantic corroboration only."""
    role = str(semantic_role).strip().casefold()
    candidate_l = str(candidate).strip().casefold()
    if role == "authentication_outcome":
        mapping = _registered_authentication_mapping(candidate, domains)
        return tuple(mapping.get("corroboration", ())) if mapping else ()
    if role in {"process_name", "process_path"}:
        mapping = _registered_process_mapping(candidate, domains, semantic_role=role)
        return tuple(mapping.get("corroboration", ())) if mapping else ()
    if role == "http_method":
        mapping_keys = ("method",)
        # Generic method/verb aliases remain names, not independent proof.
        if candidate_l != "http_method":
            return ()
    elif role == "http_status":
        mapping_keys = ("http_status", "status_code", "status")
    elif role in {"src_ip", "dest_ip", "src_port", "dest_port"}:
        mapping_keys = (role,)
    elif role == "user":
        mapping_keys = ("user", "username")
    elif role == "operation":
        mapping_keys = ("operation",)
    else:
        return ()
    sources: list[str] = []
    for domain in domains:
        sourcetype = str(domain.get("sourcetype", "")).strip()
        block = next(
            (
                value
                for name, value in KNOWN_SOURCETYPE_SEMANTICS.items()
                if str(name).casefold() == sourcetype.casefold() and isinstance(value, dict)
            ),
            {},
        )
        aliases = block.get("field_aliases", {}) if isinstance(block.get("field_aliases"), dict) else {}
        mapped: list[Any] = []
        for key in mapping_keys:
            values = aliases.get(key, [])
            if isinstance(values, list):
                mapped.extend(values)
        has_canonical_field = any(str(item).strip().casefold() == candidate_l for item in mapped)
        # The XML Windows registry record currently lists both Subject and
        # Target identity fields under one historical `username` hint.  That
        # does not establish either as canonical user semantics, so neither is
        # eligible until a narrower registered mapping exists.
        mapped_lower = {str(item).strip().casefold() for item in mapped}
        if role == "user" and {"subjectusername", "targetusername"} <= mapped_lower:
            has_canonical_field = False
        # `http_status` is the canonical semantic expression.  On a
        # repository-registered web-access sourcetype, a live populated field
        # of that exact name plus value-domain verification is CIM-style
        # evidence even when the source's native alias catalog lists `status`
        # or `status_code` instead of repeating the canonical spelling.
        if role == "http_status" and candidate_l == "http_status" and mapped:
            has_canonical_field = True
        if role in {"src_ip", "dest_ip", "src_port", "dest_port", "user"} and candidate_l == role and mapped:
            has_canonical_field = True
        confidence = str(block.get("confidence", "")).strip().casefold()
        evidence_sources = block.get("sources", []) if isinstance(block.get("sources"), list) else []
        if not (has_canonical_field and confidence == "high" and evidence_sources):
            return ()
        source = (
            f"registered_cim_semantic_mapping:{sourcetype}"
            if role == "http_method"
            else f"registered_cim_semantic_mapping:{role}:{sourcetype}"
        )
        sources.append(source)
    return tuple(dict.fromkeys(sources))


def _registered_authentication_mapping(
    candidate: str,
    domains: Iterable[dict[str, str]],
) -> dict[str, Any]:
    """Return one identical exact-scope authentication mapping for all domains."""
    domain_rows = [dict(item) for item in domains]
    candidate_l = str(candidate or "").strip().casefold()
    if not candidate_l:
        return {}
    resolved: list[dict[str, Any]] = []
    sources: list[str] = []
    for domain in domain_rows:
        sourcetype = str(domain.get("sourcetype", "")).strip()
        block = next(
            (
                value
                for name, value in KNOWN_SOURCETYPE_SEMANTICS.items()
                if str(name).casefold() == sourcetype.casefold() and isinstance(value, dict)
            ),
            {},
        )
        semantic_mappings = (
            block.get("semantic_mappings", {})
            if isinstance(block.get("semantic_mappings"), dict)
            else {}
        )
        raw = semantic_mappings.get("authentication_outcome", {})
        fields = [str(item).strip() for item in raw.get("fields", []) if str(item).strip()] if isinstance(raw, dict) else []
        values = raw.get("values", {}) if isinstance(raw, dict) and isinstance(raw.get("values"), dict) else {}
        canonical_values = {
            outcome: list(values.get(outcome, []))
            for outcome in ("success", "failure")
            if isinstance(values.get(outcome), list) and values.get(outcome)
        }
        evidence_sources = block.get("sources", []) if isinstance(block.get("sources"), list) else []
        if (
            candidate_l not in {item.casefold() for item in fields}
            or set(canonical_values) != {"success", "failure"}
            or str(block.get("confidence", "")).strip().casefold() != "high"
            or not evidence_sources
        ):
            return {}
        normalized = {
            "kind": str(raw.get("kind", "value_map")).strip().casefold() or "value_map",
            "field": next(item for item in fields if item.casefold() == candidate_l),
            "values": canonical_values,
            "scope_to_values": bool(raw.get("scope_to_values", False)),
            "complete_attempt_universe": bool(raw.get("complete_attempt_universe", False)),
            "mapping_version": str(raw.get("mapping_version", "1")).strip() or "1",
        }
        resolved.append(normalized)
        sources.append(
            f"registered_authentication_mapping:{sourcetype}:{normalized['mapping_version']}"
        )
    if not resolved:
        return {}
    comparable = [
        {key: value for key, value in item.items() if key != "field"}
        for item in resolved
    ]
    if any(item != comparable[0] for item in comparable[1:]):
        return {}
    selected = dict(resolved[0])
    projection: dict[str, dict[str, Any]] = {}
    for outcome in ("success", "failure"):
        source_values = list(selected["values"][outcome])
        projection[outcome] = {
            "field": selected["field"],
            "operator": "eq" if len(source_values) == 1 else "in",
            "value": source_values[0] if len(source_values) == 1 else source_values,
        }
    attempt_values = [
        item
        for outcome in ("success", "failure")
        for item in selected["values"][outcome]
    ]
    selected["predicate_projection"] = projection
    selected["attempt_scope_predicate"] = (
        {
            "field": selected["field"],
            "operator": "eq" if len(attempt_values) == 1 else "in",
            "value": attempt_values[0] if len(attempt_values) == 1 else attempt_values,
        }
        if selected["complete_attempt_universe"]
        else {}
    )
    selected["corroboration"] = tuple(dict.fromkeys(sources))
    selected["mapping_fingerprint"] = hashlib.sha256(
        json.dumps(
            {
                "mapping": comparable[0],
                "domains": [
                    {
                        "index": str(item.get("index", "")),
                        "sourcetype": str(item.get("sourcetype", "")),
                    }
                    for item in domain_rows
                ],
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
    ).hexdigest()[:20]
    return selected


def _registered_authentication_candidates(
    domains: Iterable[dict[str, str]],
) -> list[str]:
    candidates: list[str] = []
    for domain in domains:
        sourcetype = str(domain.get("sourcetype", "")).strip()
        block = next(
            (
                value
                for name, value in KNOWN_SOURCETYPE_SEMANTICS.items()
                if str(name).casefold() == sourcetype.casefold() and isinstance(value, dict)
            ),
            {},
        )
        mappings = block.get("semantic_mappings", {}) if isinstance(block.get("semantic_mappings"), dict) else {}
        mapping = mappings.get("authentication_outcome", {}) if isinstance(mappings.get("authentication_outcome"), dict) else {}
        candidates.extend(
            str(item).strip()
            for item in mapping.get("fields", [])
            if str(item).strip()
        )
    return list(dict.fromkeys(candidates))


def _registered_process_mapping(
    candidate: str,
    domains: Iterable[dict[str, str]],
    *,
    semantic_role: str = "process_name",
) -> dict[str, Any]:
    """Return one compatible exact-scope mapping for a canonical process role."""
    domain_rows = [dict(item) for item in domains]
    candidate_l = str(candidate or "").strip().casefold()
    role = str(semantic_role or "").strip().casefold()
    if role not in {"process_name", "process_path"}:
        return {}
    if not candidate_l:
        return {}
    resolved: list[dict[str, Any]] = []
    sources: list[str] = []
    for domain in domain_rows:
        sourcetype = str(domain.get("sourcetype", "")).strip()
        block = next(
            (
                value
                for name, value in KNOWN_SOURCETYPE_SEMANTICS.items()
                if str(name).casefold() == sourcetype.casefold() and isinstance(value, dict)
            ),
            {},
        )
        mappings = block.get("semantic_mappings", {}) if isinstance(block.get("semantic_mappings"), dict) else {}
        raw = mappings.get(role, {}) if isinstance(mappings.get(role), dict) else {}
        fields = [str(item).strip() for item in raw.get("fields", []) if str(item).strip()]
        normalization = str(raw.get("kind", "native")).strip().casefold() or "native"
        evidence_sources = block.get("sources", []) if isinstance(block.get("sources"), list) else []
        if (
            candidate_l not in {item.casefold() for item in fields}
            or normalization not in ({"native", "basename"} if role == "process_name" else {"native"})
            or str(block.get("confidence", "")).strip().casefold() != "high"
            or not evidence_sources
        ):
            return {}
        resolved.append(
            {
                "field": next(item for item in fields if item.casefold() == candidate_l),
                "normalization": normalization,
                "binding_kind": str(raw.get("binding_kind", "registered_native")).strip() or "registered_native",
                "mapping_version": str(raw.get("mapping_version", "1")).strip() or "1",
            }
        )
        sources.append(
            f"registered_{role}_mapping:{sourcetype}:"
            f"{resolved[-1]['mapping_version']}:{normalization}"
        )
    if not resolved:
        return {}
    comparable = [{key: value for key, value in item.items() if key != "field"} for item in resolved]
    if any(item != comparable[0] for item in comparable[1:]):
        return {}
    selected = dict(resolved[0])
    selected["corroboration"] = tuple(dict.fromkeys(sources))
    selected["mapping_fingerprint"] = hashlib.sha256(
        json.dumps(
            {
                "mapping": comparable[0],
                "domains": [
                    {
                        "index": str(item.get("index", "")),
                        "sourcetype": str(item.get("sourcetype", "")),
                    }
                    for item in domain_rows
                ],
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
    ).hexdigest()[:20]
    return selected


def _registered_process_candidates(
    domains: Iterable[dict[str, str]],
    *,
    semantic_role: str = "process_name",
) -> list[str]:
    candidates: list[str] = []
    for domain in domains:
        sourcetype = str(domain.get("sourcetype", "")).strip()
        block = next(
            (
                value
                for name, value in KNOWN_SOURCETYPE_SEMANTICS.items()
                if str(name).casefold() == sourcetype.casefold() and isinstance(value, dict)
            ),
            {},
        )
        mappings = block.get("semantic_mappings", {}) if isinstance(block.get("semantic_mappings"), dict) else {}
        mapping = mappings.get(semantic_role, {}) if isinstance(mappings.get(semantic_role), dict) else {}
        candidates.extend(
            str(item).strip()
            for item in mapping.get("fields", [])
            if str(item).strip()
        )
    return list(dict.fromkeys(candidates))


def _registered_coalesce_corroboration(
    semantic_role: str,
    fields: Iterable[str],
    domains: Iterable[dict[str, str]],
) -> tuple[str, ...]:
    """Require every coalesced alias to have scoped registered provenance."""
    sources: list[str] = []
    for field_name in fields:
        evidence = _registered_semantic_corroboration(semantic_role, field_name, domains)
        if not evidence:
            return ()
        sources.extend(evidence)
    return tuple(dict.fromkeys(sources))


def _role_for_field(field: str) -> str | None:
    field_l = str(field or "").strip().lower()
    if not field_l or field_l.startswith("_"):
        return None
    for role, names in ROLE_FIELDS.items():
        if field_l in {name.lower() for name in names}:
            return role
    return None


def _canonical_query(question: str, planner_output: dict[str, Any]) -> str:
    explicit = str(planner_output.get("canonical_template_query", "")).strip()
    if explicit:
        return explicit
    mapped = map_question_to_template(question)
    return str(template_to_query_args(mapped, question).get("query", ""))


def _extraction_segments(query: str) -> list[str]:
    _native, fallbacks = split_field_extractions(query)
    return list(fallbacks)


def _registered_extraction_segments(intent: str, question: str) -> list[str]:
    """Return only repository-owned extraction stages, never model-supplied SPL."""
    queries: list[str] = []
    mapped = map_question_to_template(question)
    # A question-template fallback is applicable only when it agrees with the
    # already selected intent. Do not let an Apache phrase authorize its raw
    # parser for a differently scoped/sourcetyped analytical plan.
    if mapped.intent == intent:
        queries.append(str(template_to_query_args(mapped, question).get("query", "")))
    for template in TEMPLATES:
        if template.intent == intent:
            queries.append(str(template.query))
            queries.append(str(template.native_query))
            queries.extend(str(item) for item in template.fallback_extractions)
    segments: list[str] = []
    for query in queries:
        if re.match(r"^(?:rex|spath)\b", query.strip(), flags=re.IGNORECASE):
            candidates = [query.strip()]
        else:
            candidates = _extraction_segments(query)
        for segment in candidates:
            clean = str(segment).strip().lstrip("|").strip()
            if clean and clean not in segments:
                segments.append(clean)
    return segments


def _registered_extraction_is_in_scope(
    normalization: dict[str, Any],
    domains: Iterable[dict[str, str]],
) -> bool:
    """Keep registered raw parsing tied to its registered sourcetype scope."""
    if str(normalization.get("kind", "")).strip().casefold() != "rex":
        return True
    return all(
        str(domain.get("sourcetype", "")).strip().casefold()
        in REGISTERED_APACHE_RAW_SOURCETYPES
        for domain in domains
    )


def _rex_capture_names(segment: str) -> list[str]:
    return list(dict.fromkeys(re.findall(r"\?<([A-Za-z_][A-Za-z0-9_.]*)>", str(segment or ""))))


def _looks_structured_json(intent: str, sourcetype: str, raw_sample: str) -> bool:
    sample = str(raw_sample or "").lstrip()
    return (
        intent in STRUCTURED_JSON_INTENTS
        or sample.startswith("{")
        or sample.startswith("[{")
        or any(token in sourcetype.lower() for token in ("json", "cloudtrail", "o365", "aad", "stream:"))
    )


def _normalization_from_extraction(
    segment: str,
    output: str,
    semantic_role: str,
) -> dict[str, Any] | None:
    text = str(segment or "").strip().lstrip("|").strip()
    spath = re.match(
        r"^spath\b.*?\bpath\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s]+)).*?"
        r"\boutput\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s]+))",
        text,
        flags=re.IGNORECASE,
    )
    if spath:
        path = next((item for item in spath.groups()[:3] if item), "")
        emitted = next((item for item in spath.groups()[3:] if item), "")
        accepted = (
            {"method", "http_method", "verb"}
            if semantic_role == "http_method"
            else {"status", "status_code", "sc_status", "http_status", "response_code"}
            if semantic_role == "http_status"
            else set()
        )
        if emitted.casefold() in accepted:
            return {
                "output": output,
                "kind": "spath",
                "fields": ["_raw"],
                "source_field": "_raw",
                "pattern": "",
                "path": path,
            }
    rex = re.match(
        r"^rex\s+field=([A-Za-z_][A-Za-z0-9_.:-]*)\s+\"(.*)\"$",
        text,
        flags=re.IGNORECASE,
    )
    accepted = (
        {"method", "http_method", "verb"}
        if semantic_role == "http_method"
        else {"status", "status_code", "sc_status", "http_status", "response_code"}
        if semantic_role == "http_status"
        else set()
    )
    capture_names = _rex_capture_names(text)
    if rex and any(name.casefold() in accepted for name in capture_names):
        pattern = rex.group(2)
        # This is a transformation of a registered repository extraction,
        # never a model-generated pattern. The schema requires a rex capture
        # matching the normalized output name.
        if f"?<{output}>" not in pattern:
            for name in capture_names:
                if name.casefold() in accepted:
                    pattern = re.sub(rf"\?<({re.escape(name)})>", f"?<{output}>", pattern, count=1)
                    break
        return {
            "output": output,
            "kind": "rex",
            "fields": [rex.group(1)],
            "source_field": rex.group(1),
            "pattern": pattern,
            "path": "",
        }
    return None


def _normalization_prelude(normalization: dict[str, Any]) -> str:
    kind = str(normalization.get("kind", ""))
    output = str(normalization.get("output", ""))
    source = str(normalization.get("source_field", "_raw"))
    if kind == "spath":
        path = _safe_spl_literal(str(normalization.get("path", "")))
        return f'spath input={source} path="{path}" output={output}'
    if kind == "rex":
        pattern = _safe_spl_literal(str(normalization.get("pattern", "")))
        return f'rex field={source} "{pattern}"'
    if kind == "basename":
        fields = [
            str(item).strip()
            for item in normalization.get("fields", [])
            if str(item).strip()
        ]
        if not fields:
            return ""
        expression = coalesce_expression(fields)
        return f'eval {output}=replace({expression},"^.*[\\\\/]","")'
    return ""


def _semantic_role_literals(contract: dict[str, Any], semantic_role: str) -> tuple[str, ...]:
    role = str(semantic_role).strip().casefold()
    predicates = [
        item
        for item in contract.get("predicates", [])
        if isinstance(item, dict)
    ]
    predicates.extend(
        member
        for group in contract.get("predicate_groups", [])
        if isinstance(group, dict) and bool(group.get("required", True))
        for member in group.get("members", [])
        if isinstance(member, dict)
    )
    values: list[str] = []
    for item in predicates:
        if (
            not bool(item.get("required", True))
            or str(item.get("semantic_role", "")).strip().casefold() != role
        ):
            continue
        raw_values = item.get("value", [])
        raw_values = raw_values if isinstance(raw_values, list) else [raw_values]
        for raw_value in raw_values:
            value = str(raw_value).strip().upper() if role == "http_method" else str(raw_value).strip()
            if not value:
                continue
            if role == "http_method" and value not in HTTP_METHODS:
                continue
            if role == "http_status" and not re.fullmatch(r"[1-5]\d{2}", value):
                continue
            values.append(value)
    return tuple(dict.fromkeys(values))


def _requested_literal_source_fields(contract: dict[str, Any]) -> set[str]:
    """Source identifiers explicitly requested by the analyst, never aliases."""
    fields = {str(item["value"]) for item in contract.get("required_literals", [])
              if isinstance(item, dict) and item.get("kind") == "literal_dimension" and item.get("required", True)}
    fields.update(str(item["field"]) for item in contract.get("measures", [])
                  if isinstance(item, dict) and item.get("field_is_literal") and item.get("field") and item.get("required", True))
    derivations = [item for item in contract.get("derivations", []) if isinstance(item, dict)]
    # Grouping by a derived output does not require that alias to exist in the
    # source inventory. JSON paths are paths inside _raw, not proof of native
    # dotted-field existence. Other derivations retain their actual input field.
    fields.difference_update(str(item["output"]) for item in derivations if item.get("output"))
    fields.update(str(item["source"]) for item in derivations
                  if item.get("source") and item.get("kind") != "json_path")
    # An original population predicate still needs its source field even if a
    # later derivation deliberately reuses that name as an output alias.
    fields.update(str(item["field"]) for item in (contract.get("population_authority") or {}).get("predicates", [])
                  if isinstance(item, dict) and item.get("authority") == "USER_EXPLICIT" and item.get("field") not in {"index", "sourcetype"})
    return fields


def _literal_dimension_roles(contract: dict[str, Any]) -> set[str]:
    from question_intelligence import canonical_semantic_role
    return {canonical_semantic_role(item.get("value")) for item in contract.get("required_literals", [])
            if isinstance(item, dict) and item.get("kind") == "literal_dimension" and item.get("required", True)}


def _contract_requires_semantic_role(contract: dict[str, Any], semantic_role: str) -> bool:
    wanted = str(semantic_role).strip().casefold()
    predicates = [
        item
        for item in contract.get("predicates", [])
        if isinstance(item, dict)
    ]
    predicates.extend(
        member
        for group in contract.get("predicate_groups", [])
        if isinstance(group, dict) and bool(group.get("required", True))
        for member in group.get("members", [])
        if isinstance(member, dict)
    )
    return any(
        isinstance(item, dict)
        and bool(item.get("required", True))
        and str(item.get("semantic_role", "")).strip().casefold() == wanted
        for item in predicates
    ) or any(
        isinstance(item, dict) and bool(item.get("required", True))
        and not item.get("field_is_literal", False)
        and str(item.get("semantic_role", item.get("field", ""))).casefold() == wanted
        for item in contract.get("measures", [])
    ) or (wanted in contract.get("dimensions", []) and wanted not in _literal_dimension_roles(contract))


def _catalog_event_field_mapping(contract, role, candidate, domains):
    """Use shipped event semantics only with explicit event and live channel proof."""
    from windows_event_code_catalog import lookup_by_event_code, catalog_provenance

    if not domains or any(not str(d.get("sourcetype", "")).casefold().startswith("xmlwineventlog") for d in domains):
        return {}
    codes = [p for p in (contract.get("population_authority", {}) or {}).get("predicates", [])
             if isinstance(p, dict) and p.get("field") in {"EventCode", "EventID"}
             and p.get("operator") == "=" and p.get("authority") == "USER_EXPLICIT"]
    if len(codes) != 1:
        return {}
    predicate = codes[0]
    entry = lookup_by_event_code(str(predicate.get("value", ""))) or {}
    expression = (entry.get("coalesce_fields", {}) or {}).get(role, "")
    match = re.fullmatch(r"coalesce\(([A-Za-z_][A-Za-z_0-9]*(?:,[A-Za-z_][A-Za-z_0-9]*)*)\)", expression)
    fields = match.group(1).split(",") if match else []
    # Catalog aliases can be suggestive; only the documented event's native
    # key fields establish direction, and the live probe must confirm channel.
    if candidate not in fields or candidate not in entry.get("key_fields", []) or not entry.get("channel"):
        return {}
    return {"field": predicate["field"], "value": str(predicate["value"]),
            "channel": str(entry["channel"]), "native_field": candidate,
            "source": catalog_provenance().get("selected_path", ""),
            "catalog_provenance": catalog_provenance()}


def _aggregate_semantic_verdicts(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "domains": [
            {
                key: value
                for key, value in row.items()
                if key not in {"verified", "reason_codes"}
            }
            for row in rows
        ],
        "sampled_events": sum(int(row.get("sampled_events", 0) or 0) for row in rows),
        "populated_events": sum(int(row.get("populated_events", 0) or 0) for row in rows),
        "recognized_events": sum(int(row.get("recognized_events", 0) or 0) for row in rows),
        "required_literal_hits": sum(int(row.get("required_literal_hits", 0) or 0) for row in rows),
    }


def _resolve_semantic_binding(
    *,
    semantic_role: str,
    canonical_candidate: str,
    normalization_output: str,
    domains: list[dict[str, str]],
    candidates: list[str],
    domain_field_sets: dict[tuple[str, str], set[str]],
    profile: dict[str, Any],
    earliest_time: str,
    latest_time: str,
    required_literals: tuple[str, ...],
    extraction_segments: list[str],
    structured_json: bool,
    semantic_value_verifier: SemanticValueVerifier | None,
    cache_ttl_seconds: int,
    candidate_fields: list[str],
    hint_fields: list[str],
    evidence: list[dict[str, Any]],
    max_row_limit: int = 200,
    analyst_contract: dict[str, Any] | None = None,
) -> SemanticFieldBinding:
    scope = {
        "domains": [dict(item) for item in domains],
        "earliest": earliest_time,
        "latest": latest_time,
    }
    if not domains:
        return SemanticFieldBinding(
            semantic_role=semantic_role,
            scope=scope,
            reason_codes=("SEMANTIC_BINDING_SCOPE_UNRESOLVED",),
            candidate_fields=tuple(candidate_fields),
            hint_fields=tuple(hint_fields),
            evidence=tuple(evidence),
        )
    if len(domains) > 4:
        return SemanticFieldBinding(
            semantic_role=semantic_role,
            scope=scope,
            reason_codes=("SEMANTIC_BINDING_SCOPE_TOO_BROAD",),
            candidate_fields=tuple(candidate_fields),
            hint_fields=tuple(hint_fields),
            evidence=tuple(evidence),
        )
    if semantic_role == "process_name" and any(
        "/" in literal or "\\" in literal for literal in required_literals
    ):
        return SemanticFieldBinding(
            semantic_role=semantic_role,
            scope=scope,
            reason_codes=("EXPLICIT_PROCESS_PATH_REQUIRES_PROCESS_PATH_ROLE",),
            candidate_fields=tuple(candidate_fields),
            hint_fields=tuple(hint_fields),
            evidence=tuple(evidence),
        )
    if semantic_role == "process_path" and any(
        str(literal).strip().startswith(("./", "../")) for literal in required_literals
    ):
        return SemanticFieldBinding(
            semantic_role=semantic_role,
            scope=scope,
            reason_codes=("RELATIVE_PROCESS_PATH_UNSUPPORTED",),
            candidate_fields=tuple(candidate_fields),
            hint_fields=tuple(hint_fields),
            evidence=tuple(evidence),
        )

    candidate_order = list(dict.fromkeys([canonical_candidate, *candidates]))
    common_fields = set.intersection(*(domain_field_sets.get((d["index"], d["sourcetype"]), set()) for d in domains))
    # Candidate aliases are lookup hints. SPL identifiers must use the actual
    # observed spelling; ambiguous case collisions do not authorize a guess.
    def native_spelling(name):
        matches = [field for field in common_fields if field.casefold() == name.casefold()]
        return name if name in matches else matches[0] if len(matches) == 1 else name
    candidate_order = list(dict.fromkeys(native_spelling(name) for name in candidate_order))
    present_everywhere = [
        candidate
        for candidate in candidate_order
        if _safe_field_identifier(candidate)
        and all(
            candidate.casefold()
            in {
                name.casefold()
                for name in domain_field_sets.get(
                    (domain["index"], domain["sourcetype"]), set()
                )
            }
            for domain in domains
        )
    ]
    ordered = list(
        dict.fromkeys([*present_everywhere, *candidate_order])
    )[:MAX_SEMANTIC_CANDIDATES]
    profile_fingerprints = {
        (domain["index"], domain["sourcetype"]): _profile_fingerprint(
            profile, domain["index"], domain["sourcetype"], ordered
        )
        for domain in domains
    }
    combined_fingerprint = hashlib.sha256(
        json.dumps(
            {
                f"{index}\0{sourcetype}": fingerprint
                for (index, sourcetype), fingerprint in profile_fingerprints.items()
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()[:20]
    probe_count = 0
    rejection_codes: list[str] = []

    def probe(
        expression: str,
        *,
        prelude: str = "",
        independent_corroboration: tuple[str, ...] = (),
        authentication_mapping: dict[str, Any] | None = None,
        process_mapping: dict[str, Any] | None = None,
        event_mapping: dict[str, Any] | None = None,
    ) -> tuple[bool, list[dict[str, Any]]]:
        nonlocal probe_count
        verdicts: list[dict[str, Any]] = []
        for domain in domains:
            if probe_count >= MAX_SEMANTIC_PROBES:
                rejection_codes.append("SEMANTIC_BINDING_PROBE_BUDGET_EXHAUSTED")
                return False, verdicts
            request = {
                "semantic_role": semantic_role,
                "max_row_limit": max_row_limit,
                "index": domain["index"],
                "sourcetype": domain["sourcetype"],
                "earliest_time": earliest_time,
                "latest_time": latest_time,
                "expression": expression,
                "prelude": prelude,
                "required_literals": list(required_literals),
                "independent_corroboration": list(independent_corroboration),
                "authentication_mapping": dict(authentication_mapping or {}),
                "process_mapping": dict(process_mapping or {}),
                "event_mapping": dict(event_mapping or {}),
            }
            verdict, error, cache_hit = _verify_semantic_value(
                request,
                verifier=semantic_value_verifier,
                profile_fingerprint=profile_fingerprints[(domain["index"], domain["sourcetype"])],
                cache_ttl_seconds=cache_ttl_seconds,
            )
            probe_count += 1
            verdict = {
                **verdict,
                "index": domain["index"],
                "sourcetype": domain["sourcetype"],
                "cache_hit": cache_hit,
                "probe_error": error,
            }
            verdicts.append(verdict)
            rejection_codes.extend(str(item) for item in verdict.get("reason_codes", []))
            if not verdict.get("verified", False):
                return False, verdicts
        return True, verdicts

    # A plausible name first has to exist in every exact domain, then its value
    # domain must pass the role-specific live verifier.
    for candidate in ordered:
        if not _safe_field_identifier(candidate):
            continue
        if not all(
            candidate.casefold()
            in {
                name.casefold()
                for name in domain_field_sets.get((domain["index"], domain["sourcetype"]), set())
            }
            for domain in domains
        ):
            continue
        authentication_mapping = (
            _registered_authentication_mapping(candidate, domains)
            if semantic_role == "authentication_outcome"
            else {}
        )
        process_mapping = (
            _registered_process_mapping(candidate, domains, semantic_role=semantic_role)
            if semantic_role in {"process_name", "process_path"}
            else {}
        )
        bound_candidate = str(
            authentication_mapping.get("field", process_mapping.get("field", candidate))
        ).strip() or candidate
        process_normalization = (
            {
                "output": normalization_output,
                "kind": "basename",
                "fields": [bound_candidate],
                "source_field": "_raw",
                "pattern": "",
                "path": "",
            }
            if semantic_role == "process_name" and process_mapping.get("normalization") == "basename"
            else {
                "output": normalization_output,
                "kind": "native",
                "fields": [bound_candidate],
                "source_field": "_raw",
                "pattern": "",
                "path": "",
            }
        )
        probe_expression = (
            normalization_output
            if semantic_role == "process_name"
            and process_normalization.get("kind") == "basename"
            else bound_candidate
        )
        event_mapping = _catalog_event_field_mapping(analyst_contract or {}, semantic_role, candidate, domains)
        corroboration = _registered_semantic_corroboration(semantic_role, candidate, domains)
        if event_mapping:
            corroboration = (*corroboration, "registered_event_mapping:" + event_mapping["source"])
        verified, verdicts = probe(
            probe_expression,
            prelude=(
                _normalization_prelude(process_normalization)
                if semantic_role in {"process_name", "process_path"}
                else ""
            ),
            independent_corroboration=corroboration,
            authentication_mapping=authentication_mapping,
            process_mapping=process_mapping,
            event_mapping=event_mapping,
        )
        if verified:
            observed = list(
                dict.fromkeys(
                    value
                    for verdict in verdicts
                    for value in verdict.get("observed_values", [])
                )
            )
            kind = (
                "event_predicate"
                if semantic_role == "authentication_outcome"
                and authentication_mapping.get("kind") == "event_code"
                else "value_map"
                if semantic_role == "authentication_outcome"
                else str(process_mapping.get("binding_kind", "registered_native"))
                if semantic_role in {"process_name", "process_path"}
                else "cim"
                if candidate.casefold() == canonical_candidate.casefold()
                else "native"
            )
            return SemanticFieldBinding(
                semantic_role=semantic_role,
                binding_status="verified",
                binding_kind=kind,
                normalization=(
                    {}
                    if semantic_role == "authentication_outcome"
                    else process_normalization
                    if semantic_role in {"process_name", "process_path"}
                    else {
                        "output": normalization_output,
                        "kind": "native",
                        "fields": [candidate],
                        "source_field": "_raw",
                        "pattern": "",
                        "path": "",
                    }
                ),
                scope=scope,
                evidence_level="live_verified",
                observed_values=tuple(observed),
                sample_stats=_aggregate_semantic_verdicts(verdicts),
                verified_at=datetime.now(timezone.utc).isoformat(),
                profile_fingerprint=combined_fingerprint,
                trusted_fields=(bound_candidate,),
                candidate_fields=tuple(candidate_fields),
                hint_fields=tuple(hint_fields),
                evidence=tuple(evidence),
                predicate_projection=dict(
                    authentication_mapping.get("predicate_projection", {})
                ),
                attempt_scope_predicate=dict(
                    authentication_mapping.get("attempt_scope_predicate", {})
                ),
                mapping_fingerprint=str(
                    authentication_mapping.get(
                        "mapping_fingerprint",
                        process_mapping.get("mapping_fingerprint", ""),
                    )
                ),
                semantic_support=({
                    'kind': 'registered_semantic_mapping',
                    'authentication_meaning_supported': True,
                    'failure_predicate_supported': True,
                    'definition_fingerprint': authentication_mapping.get('mapping_fingerprint', ''),
                    'applicability_fingerprint': authentication_mapping.get('mapping_fingerprint', ''),
                    'positive_failure_example_required': False,
                } if semantic_role == 'authentication_outcome' else {}),
                occurrence_evidence=({
                    'sampled_records': sum(int(row.get('sampled_events', 0)) for row in verdicts),
                    'failure_observed': bool(set(map(str, observed)) & set(map(str, authentication_mapping.get('values', {}).get('failure', [])))),
                    'source': 'live_semantic_value_probe',
                } if semantic_role == 'authentication_outcome' else {}),
            )

    # Coalesce is only authoritative when no single alias works everywhere and
    # the combined expression passes in every domain.
    coalesce_fields = [
        candidate
        for candidate in ordered
        if _safe_field_identifier(candidate)
        and any(
            candidate.casefold() in {name.casefold() for name in fields}
            for fields in domain_field_sets.values()
        )
    ]
    if len(coalesce_fields) > 1:
        process_mappings = [
            _registered_process_mapping(field_name, domains, semantic_role=semantic_role)
            for field_name in coalesce_fields
        ] if semantic_role in {"process_name", "process_path"} else []
        process_kind = (
            str(process_mappings[0].get("normalization", ""))
            if process_mappings
            and all(process_mappings)
            and len({item.get("normalization") for item in process_mappings}) == 1
            else ""
        )
        if semantic_role in {"process_name", "process_path"} and not process_kind:
            coalesce_fields = []
        normalization = {
            "output": normalization_output,
            "kind": "basename" if process_kind == "basename" else "coalesce",
            "fields": coalesce_fields,
            "source_field": "_raw",
            "pattern": "",
            "path": "",
        }
        expression = (
            normalization_output
            if normalization.get("kind") == "basename"
            else coalesce_expression(coalesce_fields, always_coalesce=True)
        )
        if not coalesce_fields:
            expression = ""
        if expression:
            verified, verdicts = probe(
                expression,
                prelude=_normalization_prelude(normalization),
                independent_corroboration=_registered_coalesce_corroboration(
                    semantic_role,
                    coalesce_fields,
                    domains,
                ),
            )
        else:
            verified, verdicts = False, []
        if expression and verified:
            observed = list(
                dict.fromkeys(
                    value
                    for verdict in verdicts
                    for value in verdict.get("observed_values", [])
                )
            )
            return SemanticFieldBinding(
                semantic_role=semantic_role,
                binding_status="verified",
                binding_kind="coalesce",
                normalization=normalization,
                scope=scope,
                evidence_level="live_verified",
                observed_values=tuple(observed),
                sample_stats=_aggregate_semantic_verdicts(verdicts),
                verified_at=datetime.now(timezone.utc).isoformat(),
                profile_fingerprint=combined_fingerprint,
                trusted_fields=tuple(coalesce_fields),
                candidate_fields=tuple(candidate_fields),
                hint_fields=tuple(hint_fields),
                evidence=tuple(evidence),
                mapping_fingerprint=(
                    hashlib.sha256(
                        "|".join(
                            str(item.get("mapping_fingerprint", ""))
                            for item in process_mappings
                        ).encode("utf-8")
                    ).hexdigest()[:20]
                    if process_mappings
                    else ""
                ),
            )

    configured = [
        (segment, _normalization_from_extraction(segment, normalization_output, semantic_role))
        for segment in extraction_segments
    ]
    configured = [(segment, item) for segment, item in configured if item]
    for segment, normalization in configured:
        assert normalization is not None
        kind = str(normalization.get("kind", ""))
        if not _registered_extraction_is_in_scope(normalization, domains):
            rejection_codes.append("SEMANTIC_BINDING_REGISTERED_EXTRACTION_SCOPE_MISMATCH")
            continue
        if kind == "spath" and not structured_json:
            continue
        binding_kind = "structured" if kind == "spath" else "deterministic_raw"
        verified, verdicts = probe(
            normalization_output,
            prelude=_normalization_prelude(normalization),
            independent_corroboration=(f"registered_{binding_kind}_extraction",),
        )
        if verified:
            observed = list(
                dict.fromkeys(
                    value
                    for verdict in verdicts
                    for value in verdict.get("observed_values", [])
                )
            )
            return SemanticFieldBinding(
                semantic_role=semantic_role,
                binding_status="verified",
                binding_kind=binding_kind,
                normalization=normalization,
                scope=scope,
                evidence_level=(
                    "live_verified" if binding_kind == "structured" else "live_verified_extraction"
                ),
                observed_values=tuple(observed),
                sample_stats=_aggregate_semantic_verdicts(verdicts),
                verified_at=datetime.now(timezone.utc).isoformat(),
                profile_fingerprint=combined_fingerprint,
                trusted_fields=(normalization_output,),
                candidate_fields=tuple(candidate_fields),
                hint_fields=tuple(hint_fields),
                evidence=tuple(evidence),
            )

    return SemanticFieldBinding(
        semantic_role=semantic_role,
        scope=scope,
        evidence_level=("contradicted" if rejection_codes else "name_hint"),
        profile_fingerprint=combined_fingerprint,
        reason_codes=tuple(dict.fromkeys(rejection_codes or ["SEMANTIC_BINDING_NO_VERIFIED_CANDIDATE"])),
        candidate_fields=tuple(candidate_fields),
        hint_fields=tuple(hint_fields),
        evidence=tuple(evidence),
    )


def resolve_field_strategy(
    question: str,
    planner_output: dict[str, Any],
    *,
    field_bind_output: dict[str, Any] | None = None,
    field_discovery_output: dict[str, Any] | None = None,
    profile: dict[str, Any] | None = None,
    verifier: FieldVerifier | None = None,
    semantic_value_verifier: SemanticValueVerifier | None = None,
    cache_ttl_seconds: int = LIVE_CACHE_TTL_SECONDS,
    now: datetime | None = None,
    analyst_requirement_contract: dict[str, Any] | None = None,
    max_row_limit: int | None = None,
) -> dict[str, Any]:
    """Resolve each required role using exact-domain provenance and one live probe per domain."""
    started = time.monotonic()
    bound = dict(field_bind_output or {})
    discovery = dict(field_discovery_output or {})
    profile = profile if isinstance(profile, dict) else load_environment_profile()
    intent = str(bound.get("intent") or planner_output.get("intent") or map_question_to_template(question).intent).strip()
    sourcetype = str(bound.get("sourcetype", "")).strip()
    indexes = _indexes_from_bound(bound)
    analytical_plan = (
        planner_output.get("analytical_plan", {})
        if isinstance(planner_output.get("analytical_plan"), dict)
        else {}
    )
    row_caps = [200]
    if max_row_limit is not None:
        row_caps.append(_bounded_probe_row_limit(max_row_limit))
    # Planner analytical limits have no authority over field inventory rows.
    # Only original request/controller resource ceilings constrain metadata.
    for match in re.finditer(r"\brow(?:_|\s+)limit\s*[:=]\s*(-?\d+)", question, re.IGNORECASE):
        row_caps.append(_bounded_probe_row_limit(int(match.group(1))))
    probe_row_limit = min(row_caps)
    domains = _strategy_domains(bound, analytical_plan, indexes, sourcetype)
    if domains:
        indexes = list(dict.fromkeys(item["index"] for item in domains))
        if not sourcetype and len(domains) == 1:
            sourcetype = domains[0]["sourcetype"]
    # Field verification must inspect the same time slice that the question
    # contract gives the eventual query. This also prevents stale 24-hour
    # planner fallbacks from hiding fields that only appear in the 7-day probe.
    earliest_time, latest_time = infer_time_window(question)
    canonical_query = _canonical_query(question, planner_output)
    extraction_segments = _extraction_segments(canonical_query)
    registered_extraction_segments = _registered_extraction_segments(intent, question)
    rex_segments = [
        segment for segment in extraction_segments if re.match(r"^rex\b", segment, flags=re.IGNORECASE)
    ]
    capture_names = [name for segment in rex_segments for name in _rex_capture_names(segment)]

    needs = list(INTENT_ROLE_NEEDS.get(intent, ()))
    contract = analyst_requirement_contract if isinstance(analyst_requirement_contract, dict) else {}
    for predicate in contract.get("predicates", []):
        if not isinstance(predicate, dict) or not bool(predicate.get("required", True)):
            continue
        contract_role = str(predicate.get("semantic_role", "")).strip().casefold()
        role = {"http_method": "method", "http_status": "status"}.get(contract_role, contract_role)
        if role in ROLE_FIELDS and role not in needs:
            needs.append(role)
    # Request measures and grouping remain authoritative even when the model
    # returns no usable analytical plan. They need the same verified roles.
    for role in ROLE_FIELDS:
        semantic_role = {"method": "http_method", "status": "http_status"}.get(role, role)
        if _contract_requires_semantic_role(contract, semantic_role) and role not in needs:
            needs.append(role)
    for role in analytical_plan_required_roles(analytical_plan):
        if role not in needs:
            needs.append(role)
    if intent in APACHE_INTENTS:
        for role in requested_apache_roles(question):
            if role not in needs:
                needs.append(role)
    for capture in capture_names:
        role = _role_for_field(capture)
        if role and role not in needs:
            needs.append(role)

    # A literal grouping field needs exact existence, not an inferred role/value
    # interpretation. Keep conceptual predicates/measures independently required.
    literal_dimension_roles = _literal_dimension_roles(contract)
    needs = [role for role in needs if role not in literal_dimension_roles
             or _contract_requires_semantic_role(contract, role)]
    candidate_by_role: dict[str, list[str]] = {role: [] for role in needs}
    mappings = discovery.get("role_mappings", bound.get("role_mappings", {}))
    if isinstance(mappings, dict):
        for role, names in mappings.items():
            if role not in candidate_by_role or not isinstance(names, list):
                continue
            candidate_by_role[role].extend(str(name).strip() for name in names if str(name).strip())
    semantic = _semantic_aliases(sourcetype)
    for role in needs:
        if role == "authentication_outcome":
            candidate_by_role[role].extend(_registered_authentication_candidates(domains))
        if role in {"process_name", "process_path"}:
            candidate_by_role[role].extend(
                _registered_process_candidates(domains, semantic_role=role)
            )
        candidate_by_role[role].extend(semantic.get(role, []))
        candidate_by_role[role].extend(ROLE_FIELDS.get(role, ()))
        deduplicated: list[str] = []
        seen_candidates: set[str] = set()
        for candidate in candidate_by_role[role]:
            key = str(candidate).strip().casefold()
            if key and key not in seen_candidates:
                deduplicated.append(str(candidate).strip())
                seen_candidates.add(key)
        candidate_by_role[role] = deduplicated

    # Intent defaults and advisory plans must not turn an explicit aggregate
    # input into a coalesced concept. Keep a role independently required by the
    # original contract (for example, grouping by a concept while measuring a
    # literal field), but remove its otherwise irrelevant normalization advice.
    from spl_requirement_identifiers import literal_measure_fields
    literal_inputs = literal_measure_fields(contract)
    suppressed_roles = {}
    for role in needs:
        semantic_role = {"method": "http_method", "status": "http_status"}.get(role, role)
        candidates = {name.casefold() for name in candidate_by_role[role]}
        conflicts = [name for name in literal_inputs if name.casefold() in candidates]
        if conflicts and not _contract_requires_semantic_role(contract, semantic_role):
            suppressed_roles[role] = {"literal_measure_inputs": conflicts,
                                      "reason": "literal_input_does_not_require_role_normalization"}
    needs = [role for role in needs if role not in suppressed_roles]

    domain_results: list[dict[str, Any]] = []
    domain_field_sets: dict[tuple[str, str], set[str]] = {}
    trusted_spellings: dict[str, str] = {}
    for domain in domains:
        index = domain["index"]
        domain_sourcetype = domain["sourcetype"]
        live_fields, error, cache_hit = _verify_domain_fields(
            index,
            domain_sourcetype,
            earliest_time,
            latest_time,
            verifier=verifier,
            cache_ttl_seconds=cache_ttl_seconds,
            max_row_limit=probe_row_limit,
        )
        domain_field_sets[(index, domain_sourcetype)] = set(live_fields)
        for name in live_fields:
            trusted_spellings.setdefault(name.lower(), name)
        domain_results.append(
            {
                "index": index,
                "sourcetype": domain_sourcetype,
                "live_field_count": len(live_fields),
                "probe_error": error,
                "cache_hit": cache_hit,
                "source": "live_index_sourcetype_probe",
            }
        )
    successful_domains = [
        {name.lower() for name in fields}
        for (index, domain_sourcetype), fields in domain_field_sets.items()
        if not next(
            (
                row.get("probe_error")
                for row in domain_results
                if row["index"] == index and row["sourcetype"] == domain_sourcetype
            ),
            "",
        )
    ]
    trusted_across_domains = (
        set.intersection(*successful_domains)
        if successful_domains and len(successful_domains) == len(domains)
        else set()
    )

    structured_json = _looks_structured_json(
        intent,
        sourcetype,
        str(discovery.get("raw_sample") or bound.get("raw_sample_snippet") or ""),
    )
    discovery_samples = (
        discovery.get("field_samples", {})
        if isinstance(discovery.get("field_samples"), dict)
        else {}
    )
    discovery_samples = {
        str(key).casefold(): value
        for key, value in discovery_samples.items()
        if isinstance(value, list)
    }
    roles: dict[str, dict[str, Any]] = {}
    evidence: list[dict[str, Any]] = []
    for role in needs:
        candidates = candidate_by_role.get(role, [])
        verified = [
            trusted_spellings[name.lower()]
            for name in candidates
            if name.lower() in trusted_across_domains
        ]
        verified = list(dict.fromkeys(verified))
        # For requested host grouping, use the exact native Splunk host field
        # when every selected domain verified it live. Observing hostname/dvc
        # alongside host does not prove alias equivalence or justify rewriting
        # the grouping with coalesce. Preserve those observations in evidence.
        if (role == "host" and "host" in contract.get("dimensions", [])
                and "host" in verified
                and all("host" in fields for fields in domain_field_sets.values())
                and not any(isinstance(item, dict) and item.get("output") == "host"
                            for item in contract.get("derivations", []))):
            verified = ["host"]
        role_evidence: list[dict[str, Any]] = []
        for domain in domains:
            index = domain["index"]
            domain_sourcetype = domain["sourcetype"]
            domain_live = domain_field_sets.get((index, domain_sourcetype), set())
            for candidate in candidates:
                item = field_exists(
                    index,
                    domain_sourcetype,
                    candidate,
                    profile=profile,
                    live_fields=domain_live,
                    now=now,
                )
                if item["evidence_level"] != "absent":
                    role_evidence.append(item)
                    evidence.append(item)

        semantic_role = {
            "method": "http_method",
            "status": "http_status",
            "user": "user",
            "operation": "operation",
            "src_ip": "src_ip",
            "dest_ip": "dest_ip",
            "src_port": "src_port",
            "dest_port": "dest_port",
            "authentication_outcome": "authentication_outcome",
            "process_name": "process_name",
            "process_path": "process_path",
        }.get(role, "")
        required_literals = _semantic_role_literals(contract, semantic_role) if semantic_role else ()
        if semantic_role and (
            _contract_requires_semantic_role(contract, semantic_role)
            or semantic_role in analytical_plan_required_roles(analytical_plan)
        ):
            binding = _resolve_semantic_binding(
                semantic_role=semantic_role,
                max_row_limit=probe_row_limit,
                analyst_contract=contract,
                canonical_candidate=semantic_role,
                normalization_output=("method" if semantic_role == "http_method" else "http_status" if semantic_role == "http_status" else semantic_role),
                domains=domains,
                candidates=candidates,
                domain_field_sets=domain_field_sets,
                profile=profile,
                earliest_time=earliest_time,
                latest_time=latest_time,
                required_literals=required_literals,
                extraction_segments=registered_extraction_segments,
                structured_json=structured_json,
                semantic_value_verifier=semantic_value_verifier,
                cache_ttl_seconds=cache_ttl_seconds,
                candidate_fields=[
                    item["field"]
                    for item in role_evidence
                    if item.get("candidate") and not item.get("trusted")
                ],
                hint_fields=candidates[:12],
                evidence=role_evidence,
            )
            roles[role] = binding.to_dict()
            continue
        if intent in RAW_PARSE_REQUIRED_INTENTS:
            classification = "regex_fallback"
        elif len(verified) > 1:
            classification = "alias_coalesce"
        elif len(verified) == 1:
            classification = "native"
        elif structured_json:
            classification = "json"
        elif rex_segments:
            classification = "regex_fallback"
        else:
            classification = "unresolved"
        roles[role] = {
            "classification": classification,
            "trusted_fields": verified,
            "candidate_fields": [
                item["field"] for item in role_evidence if item.get("candidate") and not item.get("trusted")
            ],
            "hint_fields": candidates[:12],
            "coalesce_expression": coalesce_expression(verified),
            "observed_values": list(
                dict.fromkeys(
                    str(value).strip()
                    for field_name in verified
                    for value in discovery_samples.get(field_name.casefold(), [])
                    if str(value).strip()
                )
            )[:12],
            "value_evidence_source": (
                str(discovery.get("field_samples_source", ""))
                if verified else ""
            ),
            "evidence": role_evidence,
            "recoverability": (
                "native"
                if verified
                else "extract"
                if classification in {"regex_fallback", "json"}
                else "probe"
                if any(item.get("candidate") for item in role_evidence)
                else "reason"
            ),
        }

    requested_literals = _requested_literal_source_fields(contract)
    # Preserve exact spelling and domain provenance. An observed field proves
    # existence even in a partial inventory, but never proves absent fields.
    exact_observed = (set.intersection(*domain_field_sets.values())
                      if domain_field_sets and len(domain_field_sets) == len(domains) else set())
    observed_literals = sorted(requested_literals & exact_observed)
    trusted_fields = list(dict.fromkeys([*(name for role in roles.values() for name in role["trusted_fields"]), *observed_literals]))
    requested_json_extraction = any(
        isinstance(item, dict) and item.get("kind") == "json_path"
        for item in contract.get("derivations", [])
    )
    raw_parse_required = intent in RAW_PARSE_REQUIRED_INTENTS or requested_json_extraction
    fallback_kind = ("spath" if requested_json_extraction else "rex"
                     if intent in RAW_PARSE_REQUIRED_INTENTS else "spath" if structured_json else "rex")
    return {
        "intent": intent,
        "sourcetype": sourcetype,
        "indexes": indexes,
        "time_window": {"earliest_time": earliest_time, "latest_time": latest_time},
        "roles": roles,
        "suppressed_normalization_roles": suppressed_roles,
        "recoverability": {
            role: str(data.get("recoverability", "reason"))
            for role, data in roles.items()
            if isinstance(data, dict)
        },
        "trusted_fields": trusted_fields,
        "source_field_inventory": {
            "observed_fields": sorted(exact_observed),
            "domains": domains,
            "earliest_time": earliest_time,
            "latest_time": latest_time,
            "source": "live_index_sourcetype_probe",
            "transport_complete": bool(domains) and all(not row["probe_error"] for row in domain_results),
            "population_inventory_complete": False,
            "sample_event_limit": min(LIVE_SAMPLE_SIZE, probe_row_limit),
            "scope": "fields observed in a bounded event sample from every selected domain",
            "meaning": "exact field existence only; no semantic binding, output alias, numeric-domain, or all-event presence authority",
        },
        "literal_source_evidence": {
            "observed_fields": observed_literals,
            "unverified_fields": sorted(requested_literals - exact_observed),
            "domains": domains,
            "earliest_time": earliest_time,
            "latest_time": latest_time,
            "meaning": "exact field existence only; no semantic alias or numeric-domain authority",
        },
        "trusted_role_mappings": {
            role: data["trusted_fields"] for role, data in roles.items() if data["trusted_fields"]
        },
        "trusted_coalesce_hints": {
            role: data["coalesce_expression"]
            for role, data in roles.items()
            if data["classification"] == "alias_coalesce" and data["coalesce_expression"]
        },
        "forbid_unnecessary_extraction": bool(trusted_fields) and not raw_parse_required,
        "raw_parse_required": raw_parse_required,
        "structured_json": structured_json,
        "fallback_kind": fallback_kind,
        "fallback_extractions": extraction_segments,
        "domain_verifications": domain_results,
        "evidence": evidence,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


def _split_pipeline(query: str) -> list[str]:
    """Split on top-level pipes while preserving quoted rex expressions."""
    parts: list[str] = []
    current: list[str] = []
    quote = ""
    escaped = False
    bracket_depth = 0
    for char in str(query or ""):
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            current.append(char)
            escaped = True
            continue
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
            continue
        if char in {'"', "'"}:
            quote = char
            current.append(char)
            continue
        if char == "[":
            bracket_depth += 1
        elif char == "]" and bracket_depth:
            bracket_depth -= 1
        if char == "|" and bracket_depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    parts.append("".join(current).strip())
    return [part for part in parts if part]


def _field_referenced(text: str, field: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z0-9_.]){re.escape(field)}(?![A-Za-z0-9_.])", text, flags=re.IGNORECASE))


def _native_replacement(capture: str, strategy: dict[str, Any]) -> str:
    trusted = [str(item) for item in strategy.get("trusted_fields", [])]
    for name in trusted:
        if name.lower() == capture.lower():
            return ""
    role = _role_for_field(capture)
    role_data = (strategy.get("roles", {}) or {}).get(role, {}) if role else {}
    fields = [str(item) for item in role_data.get("trusted_fields", [])]
    if not fields:
        return ""
    expression = coalesce_expression(fields)
    return f"eval {capture}={expression}"


def _spath_output_names(segment: str) -> list[str]:
    names = re.findall(
        r"\boutput\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([A-Za-z_][A-Za-z0-9_.]*))",
        str(segment or ""),
        flags=re.IGNORECASE,
    )
    outputs = [next(part for part in match if part) for match in names]
    if outputs:
        return list(dict.fromkeys(outputs))
    paths = re.findall(
        r"\bpath\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([A-Za-z_][A-Za-z0-9_.{}]*))",
        str(segment or ""),
        flags=re.IGNORECASE,
    )
    for match in paths:
        path = next(part for part in match if part)
        leaf = path.rstrip("{}").rsplit(".", 1)[-1]
        if leaf:
            outputs.append(leaf)
    return list(dict.fromkeys(outputs))


def _all_required_roles_trusted(strategy: dict[str, Any]) -> bool:
    roles = strategy.get("roles", {}) if isinstance(strategy.get("roles"), dict) else {}
    return bool(roles) and all(
        isinstance(data, dict) and bool(data.get("trusted_fields"))
        for data in roles.values()
    )


def rewrite_query_fields_first(query: str, strategy: dict[str, Any]) -> tuple[str, list[str]]:
    """Use extraction stages only for roles without trusted native evidence."""
    if not query or strategy.get("raw_parse_required"):
        return query, ["preserved_raw_required_extraction"] if strategy.get("raw_parse_required") else []
    if query.lstrip().lower().startswith("| tstats "):
        return query, ["preserved_tstats_generating_command"]
    parts = _split_pipeline(query)
    if len(parts) < 2:
        return query, []
    actions: list[str] = []
    if initial_query_command(query) == ("search", True):
        # The pipeline reader drops its single optional initial separator.
        # Record that equivalent canonicalization independently of extraction.
        actions.append("canonicalized_leading_search_separator")
    rewritten: list[str] = [parts[0]]
    has_spath = any(re.match(r"^spath\b", part, flags=re.IGNORECASE) for part in parts[1:])
    spath_added = False
    verified_extractions = {
        (
            str(data.get("normalization", {}).get("kind", "")).casefold(),
            str(data.get("normalization", {}).get("output", "")).casefold(),
        )
        for data in (strategy.get("roles", {}) or {}).values()
        if isinstance(data, dict)
        and data.get("binding_status") == "verified"
        and isinstance(data.get("normalization"), dict)
        and str(data.get("normalization", {}).get("kind", "")).casefold() in {"rex", "spath"}
    }
    for index, segment in enumerate(parts[1:], start=1):
        is_rex = bool(re.match(r"^rex\b", segment, flags=re.IGNORECASE))
        is_spath = bool(re.match(r"^spath\b", segment, flags=re.IGNORECASE))
        if not (is_rex or is_spath):
            rewritten.append(segment)
            continue
        captures = _rex_capture_names(segment) if is_rex else _spath_output_names(segment)
        command_kind = "rex" if is_rex else "spath"
        if any(
            kind == command_kind and output in {item.casefold() for item in captures}
            for kind, output in verified_extractions
        ):
            rewritten.append(segment)
            actions.append(f"preserved_verified_semantic_extraction:{','.join(captures)}")
            continue
        downstream = " | ".join(parts[index + 1 :])
        required = [capture for capture in captures if _field_referenced(downstream, capture)]
        replacements: list[str] = []
        removable = bool(required or captures) or (is_spath and _all_required_roles_trusted(strategy))
        for capture in required:
            replacement = _native_replacement(capture, strategy)
            trusted_exact = any(
                str(name).lower() == capture.lower() for name in strategy.get("trusted_fields", [])
            )
            if not trusted_exact and not replacement:
                removable = False
                break
            if replacement and replacement.lower() != f"eval {capture.lower()}={capture.lower()}":
                replacements.append(replacement)
        if removable:
            rewritten.extend(list(dict.fromkeys(replacements)))
            command = "rex" if is_rex else "spath"
            actions.append(f"removed_redundant_{command}:{','.join(required or captures)}")
        elif is_rex and strategy.get("structured_json"):
            if not has_spath and not spath_added:
                rewritten.append("spath input=_raw")
                spath_added = True
            actions.append(f"replaced_rex_with_spath:{','.join(required or captures)}")
        else:
            rewritten.append(segment)
            command = "rex" if is_rex else "spath"
            actions.append(f"preserved_{command}_fallback:{','.join(required or captures)}")
    normalized = " | ".join(part.strip().lstrip("|").strip() for part in rewritten if part.strip())
    return normalized.strip(), actions


def apply_field_policy_to_plan(
    plan: dict[str, Any],
    strategy: dict[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Apply the shared deterministic fields-first policy to a candidate tool plan."""
    updated = deepcopy(plan or {})
    strategy = strategy if isinstance(strategy, dict) else {}
    if str(updated.get("selected_tool", "")).strip() != "splunk_run_query":
        return updated, {"changed": False, "actions": ["non_query_passthrough"]}
    args = updated.get("tool_args", {}) if isinstance(updated.get("tool_args"), dict) else {}
    original = str(args.get("query", "")).strip()
    rewritten, actions = rewrite_query_fields_first(original, strategy)
    if rewritten != original:
        args = dict(args)
        args["query"] = rewritten
        updated["tool_args"] = args
        reason = str(updated.get("reason", "")).strip()
        updated["reason"] = ";".join(part for part in (reason, "fields_first_policy") if part)
    policy = {
        "changed": rewritten != original,
        "actions": actions,
        "original_query": original,
        "rewritten_query": rewritten,
        "strategy_summary": {
            "intent": strategy.get("intent", ""),
            "trusted_fields": strategy.get("trusted_fields", []),
            "raw_parse_required": bool(strategy.get("raw_parse_required")),
            "fallback_kind": strategy.get("fallback_kind", ""),
        },
    }
    return updated, policy


def _bounded_semantic_facts(binding):
    """Expose meaning and sample occurrence separately, with no event records."""
    support=binding.get('semantic_support') or {}
    occurrence=binding.get('occurrence_evidence') or {}
    safe_support={key: support[key] for key in (
        'kind','format_identified','authentication_meaning_supported','failure_predicate_supported',
        'definition_fingerprint','applicability_fingerprint','positive_failure_example_required')
        if isinstance(support,dict) and key in support and type(support[key]) in {str,bool}}
    reuse=support.get('reuse') if isinstance(support,dict) else None
    if isinstance(reuse,dict):
        safe_support['reuse']={key:deepcopy(reuse[key]) for key in (
            'prior_verified_scope','prior_verified_at','ttl_seconds','freshness_policy','policy_version','observation_age_seconds') if key in reuse}
    safe_occurrence={key:occurrence[key] for key in (
        'sampled_records','applicable_records','failure_observed','current_window_empty','source')
        if isinstance(occurrence,dict) and key in occurrence and type(occurrence[key]) in {str,int,bool}}
    provenance=[]
    evidence=binding.get('evidence')
    for item in evidence[:4] if isinstance(evidence,list) else []:
        if not isinstance(item,dict):continue
        row={key:str(item[key])[:128] for key in ('kind','definition_id','definition_version','definition_fingerprint') if key in item}
        urls=item.get('provenance')
        if isinstance(urls,list):row['sources']=[url[:512] for url in urls[:4] if isinstance(url,str)]
        if row:provenance.append(row)
    return {'semantic_support':safe_support,'occurrence_evidence':safe_occurrence,'provenance':provenance}


def strategy_prompt_payload(strategy: dict[str, Any] | None) -> dict[str, Any]:
    """Return the bounded authoritative strategy subset safe for writer prompts."""
    strategy = strategy if isinstance(strategy, dict) else {}
    return {
        "intent": strategy.get("intent", ""),
        "indexes": strategy.get("indexes", []),
        "sourcetype": strategy.get("sourcetype", ""),
        "trusted_native_fields": strategy.get("trusted_fields", []),
        "literal_source_evidence": strategy.get("literal_source_evidence", {}),
        "source_field_inventory": strategy.get("source_field_inventory", {}),
        "grounded_event_query": strategy.get('grounded_event_query', ''),
        "generic_source_bindings": [{key: deepcopy(value) for key, value in row.items()
            if key != 'native_witness_rows'} for row in strategy.get('generic_source_bindings', [])[:4]],
        "source_bindings": [
            {"dataset": row.get("dataset", {}),
             "context_predicates": row.get("context_predicates", []),
             "predicate_projection": (row.get("binding") or {}).get("predicate_projection", {}),
             "scope": (row.get("binding") or {}).get("scope", {}),
             "evidence_level": (row.get("binding") or {}).get("evidence_level", "unknown"),
             **_bounded_semantic_facts(row.get('binding') or {})}
            for row in strategy.get("source_bindings", [])[:4] if isinstance(row, dict)
        ],
        "source_binding_policy": "For each exact dataset branch, retain its context predicates AND the requested outcome projection. OR branches across datasets. Never share a predicate across unlike sources or infer unique attempts.",
        "literal_input_policy": "Role bindings and coalesce hints apply only to requested concepts; never replace a literal measure input.",
        "trusted_role_mappings": strategy.get("trusted_role_mappings", {}),
        "trusted_coalesce_hints": strategy.get("trusted_coalesce_hints", {}),
        "role_classifications": {
            role: data.get("classification", "unresolved")
            for role, data in (strategy.get("roles", {}) or {}).items()
            if isinstance(data, dict)
        },
        "semantic_bindings": {
            str(data.get("semantic_role")): {
                "binding_status": data.get("binding_status"),
                "binding_kind": data.get("binding_kind"),
                "scope": data.get("scope", {}),
                "evidence_level": data.get("evidence_level"),
                "reason_codes": data.get("reason_codes", []),
                **_bounded_semantic_facts(data),
            }
            for data in (strategy.get("roles", {}) or {}).values()
            if isinstance(data, dict) and data.get("semantic_role")
        },
        "role_value_evidence": {
            role: {
                "observed_values": list(data.get("observed_values", []))[:12],
                "source": data.get("value_evidence_source", ""),
            }
            for role, data in (strategy.get("roles", {}) or {}).items()
            if isinstance(data, dict) and data.get("observed_values")
        },
        "forbid_unnecessary_extraction": bool(strategy.get("forbid_unnecessary_extraction")),
        "raw_parse_required": bool(strategy.get("raw_parse_required")),
        "fallback_kind": strategy.get("fallback_kind", ""),
    }


def semantic_binding_for_role(
    strategy: dict[str, Any] | None,
    semantic_role: str,
) -> dict[str, Any]:
    """Return the authoritative binding for a canonical semantic role."""
    strategy = strategy if isinstance(strategy, dict) else {}
    roles = strategy.get("roles", {}) if isinstance(strategy.get("roles"), dict) else {}
    wanted = str(semantic_role or "").strip().casefold()
    keys = (
        ("method", "http_method")
        if wanted == "http_method"
        else ("status", "http_status")
        if wanted == "http_status"
        else (wanted,)
    )
    for key in keys:
        data = roles.get(key, {})
        if (
            isinstance(data, dict)
            and str(data.get("semantic_role", "")).strip().casefold() == wanted
        ):
            return data
    return {}


def verified_normalization_outputs(strategy: dict[str, Any] | None) -> set[str]:
    """Return only binder-verified normalization outputs for compiler capability checks."""
    strategy = strategy if isinstance(strategy, dict) else {}
    roles = strategy.get("roles", {}) if isinstance(strategy.get("roles"), dict) else {}
    outputs: set[str] = set()
    for data in roles.values():
        if not isinstance(data, dict) or data.get("binding_status") != "verified":
            continue
        normalization = data.get("normalization", {})
        if isinstance(normalization, dict) and str(normalization.get("output", "")).strip():
            outputs.add(str(normalization["output"]).strip())
    return outputs


def analytical_plan_required_roles(plan: Any) -> list[str]:
    """Infer canonical field roles needed by an AnalyticalPlan."""
    if hasattr(plan, "to_dict"):
        payload = plan.to_dict()
    else:
        payload = dict(plan) if isinstance(plan, dict) else {}
    analysis = payload.get("analysis", {}) if isinstance(payload.get("analysis"), dict) else {}
    names: list[str] = []
    names.extend(str(item) for item in analysis.get("dimensions", []) if str(item).strip())
    names.extend(str(item) for item in analysis.get("output_fields", []) if str(item).strip())
    for measure in analysis.get("measures", []):
        if not isinstance(measure, dict):
            continue
        names.append(str(measure.get("field", "")))
        condition = measure.get("condition")
        if isinstance(condition, dict):
            names.append(str(condition.get("field", "")))
    for predicate in analysis.get("pre_aggregation_predicates", []):
        if isinstance(predicate, dict):
            names.append(str(predicate.get("field") or predicate.get("semantic_role") or ""))
    for group in analysis.get("pre_aggregation_predicate_groups", []):
        if not isinstance(group, dict):
            continue
        for predicate in group.get("members", []):
            if isinstance(predicate, dict):
                names.append(str(predicate.get("field") or predicate.get("semantic_role") or ""))
    for branch in payload.get("datasets", []):
        if not isinstance(branch, dict):
            continue
        for predicate in branch.get("filters", []):
            if isinstance(predicate, dict):
                names.append(str(predicate.get("field") or predicate.get("semantic_role") or ""))
    roles: list[str] = []
    for name in names:
        role = _role_for_field(name)
        if role and role not in roles:
            roles.append(role)
    return roles


def field_strategy_for_analytical_plan(
    plan: Any,
    strategy: dict[str, Any] | None,
) -> dict[str, Any]:
    """Return the bounded strategy subset relevant to one AnalyticalPlan."""
    strategy = strategy if isinstance(strategy, dict) else {}
    required = analytical_plan_required_roles(plan)
    roles = strategy.get("roles", {}) if isinstance(strategy.get("roles"), dict) else {}
    return {
        **strategy_prompt_payload(strategy),
        "required_roles": required,
        "roles": {
            role: deepcopy(roles[role])
            for role in required
            if role in roles and isinstance(roles[role], dict)
        },
    }
