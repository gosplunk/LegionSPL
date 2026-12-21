#!/usr/bin/env python3
"""Environment awareness helpers for index/sourcetype personalization."""

from __future__ import annotations

import json
import hashlib
import os
import re
import stat
from copy import deepcopy
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from botsv3_catalog import BOTSV3_SOURCETYPES

_PROFILE_REPO_ROOT = Path(__file__).resolve().parents[1]
PROFILE_PATH_DEFAULT = Path(
    os.getenv(
        "AGTSMITH_ENVIRONMENT_PROFILE_PATH",
        str(_PROFILE_REPO_ROOT / "artifacts/environment/environment_profile_latest.json"),
    )
).expanduser()
PROFILE_PATH_LEGACY = _PROFILE_REPO_ROOT / "docs/logs/environment_profile_latest.json"
INDEX_ALIASES_OVERRIDE_PATH = _PROFILE_REPO_ROOT / "artifacts/environment/index_aliases_override.json"
DATASET_PROVENANCE_PATH = _PROFILE_REPO_ROOT / 'config/dataset_provenance.json'


def load_dataset_provenance_registry(environment_id: str | None = None) -> dict[str, Any]:
    """Read operator-configured source ownership, never infer it from names.

    The configuration and referenced local manifests are trusted deployment
    inputs, not request/model/profile fields. Hashes bind the operator's exact
    scope attestation to unchanged manifest bytes; they do not grant access,
    event meaning, or complete-environment authority.
    """
    from coverage_runtime import environment_identity
    from runtime_config import get_splunk_mcp_url
    actual_environment = environment_id if environment_id is not None else environment_identity(get_splunk_mcp_url())
    result = {'version': '1.0', 'status': 'invalid', 'reason': 'dataset_provenance_invalid',
              'environment_id': actual_environment, 'records': [], 'registry_sha256': ''}
    path = Path(os.getenv('AGTSMITH_DATASET_PROVENANCE_PATH', str(DATASET_PROVENANCE_PATH))).expanduser()

    def bounded_bytes(source: Path, limit: int) -> bytes:
        descriptor = os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(descriptor, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError('dataset_provenance_regular_file_required')
            value = stream.read(limit + 1)
        if len(value) > limit:
            raise ValueError('dataset_provenance_size_limit')
        return value

    def exact_token(value: Any) -> bool:
        return isinstance(value, str) and bool(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.:-]{0,255}', value))

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('dataset_provenance_duplicate_key')
            result[key] = value
        return result

    try:
        try:
            wire = bounded_bytes(path, 1024 * 1024)
        except FileNotFoundError:
            return {**result, 'status': 'missing', 'reason': 'dataset_provenance_not_configured'}
        if not isinstance(actual_environment, str) or not re.fullmatch(r'splunk-endpoint-sha256:[0-9a-f]{64}', actual_environment):
            raise ValueError('dataset_provenance_environment_identity_invalid')
        result['registry_sha256'] = hashlib.sha256(wire).hexdigest()
        payload = json.loads(wire, object_pairs_hook=unique_object)
        if (not isinstance(payload, dict) or set(payload) != {'version', 'environment_id', 'manifests', 'records'}
                or payload['version'] != '1.0'):
            raise ValueError('dataset_provenance_schema_invalid')
        if payload['environment_id'] != actual_environment:
            return {**result, 'status': 'environment_mismatch', 'reason': 'dataset_provenance_environment_mismatch'}
        if (not isinstance(payload['manifests'], list) or len(payload['manifests']) > 64
                or not isinstance(payload['records'], list) or len(payload['records']) > 1024):
            raise ValueError('dataset_provenance_record_limit')
        manifests = {}
        total_bytes = 0
        for item in payload['manifests']:
            if (not isinstance(item, dict) or set(item) != {'id', 'path', 'sha256', 'source'}
                    or not exact_token(item['id']) or item['id'] in manifests
                    or not isinstance(item['path'], str) or not item['path'].strip()
                    or not isinstance(item['sha256'], str) or not re.fullmatch(r'[0-9a-f]{64}', item['sha256'])
                    or not isinstance(item['source'], str) or not 1 <= len(item['source']) <= 1024
                    or any(ord(char) < 32 for char in item['source'])):
                raise ValueError('dataset_provenance_manifest_reference_invalid')
            manifest_path = Path(item['path']).expanduser()
            if not manifest_path.is_absolute():
                manifest_path = path.parent / manifest_path
            try:
                contents = bounded_bytes(manifest_path, 4 * 1024 * 1024)
            except OSError as exc:
                raise ValueError('dataset_provenance_manifest_unavailable') from exc
            total_bytes += len(contents)
            if total_bytes > 8 * 1024 * 1024:
                raise ValueError('dataset_provenance_size_limit')
            if hashlib.sha256(contents).hexdigest() != item['sha256']:
                raise ValueError('dataset_provenance_manifest_hash_mismatch')
            manifests[item['id']] = {'manifest_id': item['id'], 'source': item['source'], 'sha256': item['sha256']}
        normalized = []
        for item in payload['records']:
            exact_keys = {'index', 'sourcetype', 'kind', 'manifest_id'}
            dedicated_keys = {'index', 'dedicated_index', 'kind', 'manifest_id'}
            if (not isinstance(item, dict) or set(item) not in (exact_keys, dedicated_keys)
                    or not exact_token(item.get('index')) or item.get('kind') not in {'synthetic', 'operational'}
                    or not isinstance(item.get('manifest_id'), str) or item['manifest_id'] not in manifests
                    or set(item) == exact_keys and not exact_token(item.get('sourcetype'))
                    or set(item) == dedicated_keys and item.get('dedicated_index') is not True):
                raise ValueError('dataset_provenance_scope_invalid')
            normalized.append({'index': item['index'], 'sourcetype': item.get('sourcetype', ''),
                               'dedicated_index': item.get('dedicated_index') is True, 'kind': item['kind'],
                               'provenance': dict(manifests[item['manifest_id']])})
        return {**result, 'status': 'available', 'reason': 'configured_manifest_hashes_verified', 'records': normalized}
    except (OSError, ValueError, TypeError, UnicodeError) as exc:
        # Invalid policy must be visible to the caller; treating this as a
        # missing registry could silently re-admit known synthetic sources.
        reason = str(exc) if isinstance(exc, ValueError) and str(exc).startswith('dataset_provenance_') else 'dataset_provenance_unreadable'
        return {**result, 'status': 'invalid', 'reason': reason}


def classify_dataset_provenance(dataset: dict[str, Any], registry: dict[str, Any]) -> dict[str, Any]:
    """Return an ownership receipt, distinct from access and semantic evidence."""
    status = registry.get('status', 'invalid') if isinstance(registry, dict) else 'invalid'
    receipt = {'kind': 'unknown', 'registry_status': status, 'reason': 'dataset_provenance_unknown',
               'provenance': [], 'scope': 'unknown',
               'environment_id': registry.get('environment_id', '') if isinstance(registry, dict) else '',
               'registry_sha256': registry.get('registry_sha256', '') if isinstance(registry, dict) else ''}
    if status != 'available':
        return {**receipt, 'reason': registry.get('reason', 'dataset_provenance_invalid') if isinstance(registry, dict) else 'dataset_provenance_invalid'}
    if not isinstance(dataset, dict) or not isinstance(registry.get('records'), list):
        return {**receipt, 'reason': 'dataset_provenance_scope_invalid'}
    matches = [row for row in registry['records'] if isinstance(row, dict)
               and row.get('index') == dataset.get('index')
               and (row.get('dedicated_index') is True or row.get('sourcetype') == dataset.get('sourcetype'))]
    if not matches:
        return receipt
    kinds = {row.get('kind') for row in matches}
    provenance = [deepcopy(row['provenance']) for row in matches if isinstance(row.get('provenance'), dict)]
    if len(kinds) != 1 or not kinds <= {'synthetic', 'operational'}:
        return {**receipt, 'reason': 'dataset_provenance_conflict', 'provenance': provenance}
    return {**receipt, 'kind': next(iter(kinds)), 'reason': 'configured_manifest_scope_match',
            'scope': 'dedicated_index' if any(row.get('dedicated_index') for row in matches) else 'exact_dataset',
            'provenance': provenance}


def query_dataset_provenance(query: str, *, environment_id: str | None = None,
                             registry: dict[str, Any] | None = None) -> dict[str, Any]:
    """Describe literal query input provenance; never authorize or confirm execution.

    Unknown/complex input scope remains unresolved. This intentionally does not
    infer scope from output fields, a model plan, names, or returned samples.
    """
    registry = load_dataset_provenance_registry(environment_id) if registry is None else registry
    result = {'status': 'unresolved', 'reason': 'query_dataset_scope_unresolved', 'datasets': [],
              'registry_status': registry.get('status', 'invalid') if isinstance(registry, dict) else 'invalid',
              'source': 'literal_query_input_scope'}
    if result['registry_status'] in {'invalid', 'environment_mismatch'}:
        return {**result, 'reason': registry.get('reason', 'dataset_provenance_invalid')}
    if not isinstance(query, str) or not query.strip() or len(query) > 65536:
        return result
    # Conservative metadata parsing: macros, subsearches and new data inputs
    # cannot inherit the first search's source ownership.
    if any(token in query for token in ('[', ']', '`')):
        return result
    from spl_semantic_coverage import _predicate_stages
    from selection_ast import parse_selection, SelectionSyntaxError
    stages = list(_predicate_stages(query))
    if not stages:
        return result
    first = stages[0].strip().split(None, 1)
    if len(first) != 2 or first[0].casefold() != 'search':
        return result
    # These commands consume only the already selected events. Their output is
    # not used to infer dataset identity or the meaning/completeness of results.
    local_commands = {'search', 'where', 'table', 'fields', 'head', 'tail', 'sort',
                      'dedup', 'stats', 'chart', 'timechart', 'eventstats', 'streamstats'}
    if any(not stage.strip() or stage.strip().split(None, 1)[0].casefold() not in local_commands
           for stage in stages[1:]):
        return result
    try:
        branches = parse_selection(first[1]).branches(casefold_fields=False)
    except (SelectionSyntaxError, ValueError, TypeError):
        return result
    if not branches or len(branches) > 16:
        return result
    datasets = set()
    for branch in branches:
        selected = {}
        for field, operator, value in branch:
            if field.casefold() not in {'index', 'sourcetype'}:
                continue
            key = field.casefold()
            if (operator != '=' or not isinstance(value, str) or not value
                    or any(char in value for char in '*?') or key in selected and selected[key] != value):
                return result
            selected[key] = value
        if set(selected) != {'index', 'sourcetype'}:
            return result
        datasets.add((selected['index'], selected['sourcetype']))
    receipts = []
    for index, sourcetype in sorted(datasets):
        dataset = {'index': index, 'sourcetype': sourcetype}
        receipts.append({'dataset': dataset, **classify_dataset_provenance(dataset, registry)})
    return {**result, 'status': 'available', 'reason': 'exact_literal_query_inputs', 'datasets': receipts}

SRC_PRETRAINED = "https://docs.splunk.com/Documentation/Splunk/9.4.2/Data/Listofpretrainedsourcetypes"
SRC_WIN_ADDON = "https://docs.splunk.com/Documentation/WindowsAddOn/8.1.2/User/SourcetypesandCIMdatamodelinfo"
SRC_WIN_HOSTMON = "https://docs.splunk.com/Documentation/Splunk/9.4.2/Data/MonitorWindowshostinformation"
SRC_ADDON_NAMING = "https://docs.splunk.com/Documentation/AddOns/released/Overview/Sourcetypes"
SRC_UNIX_ADDON = "https://docs.splunk.com/Documentation/UnixAddOn/6.0.0/User/SourcetypesandCIMdatamodelinfo"

# Offline protocol knowledge, not environment coverage or a sourcetype alias.
# Applicability requires the native record envelope and extracted values to
# agree; names such as index/sourcetype are deliberately absent.
KNOWN_EVENT_FORMAT_SEMANTICS = {
    "linux_audit_user_auth": {
        "version": "2",
        "parser": "audit_nested_message_v1",
        # libaudit's user-message envelope and res encoding are shared by
        # authentication and other user-space audit record types. Applicability
        # can be established from that schema without observing USER_AUTH.
        "family_schema": {
            "version": "audit_user_message_v1",
            "required_outer_fields": ["pid", "uid", "auid"],
            "required_message_fields": ["exe", "res"],
            "context_location": "record_header",
            "outcome_location": "message",
        },
        "context": {"field": "type", "value": "USER_AUTH"},
        "outcome": {"field": "res", "values": {"success": ["success"], "failure": ["failed"]}},
        "required_outer_fields": ["pid", "uid", "auid"],
        "required_message_fields": ["op", "exe", "res"],
        "sources": [
            "https://github.com/linux-audit/audit-userspace/blob/280cb8c07c431439ff85771988b9656780b8ef2b/lib/audit-records.h",
            "https://github.com/linux-audit/audit-userspace/blob/280cb8c07c431439ff85771988b9656780b8ef2b/lib/audit_logging.c",
            "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/security_guide/sec-understanding_audit_log_files",
        ],
        "meaning": "Authentication result records, not unique attempts or a complete login/session universe.",
    },
}

KNOWN_SOURCETYPE_SEMANTICS: dict[str, dict[str, Any]] = {
    "_audit": {
        "description": "Splunk audit trail for auth, role, and search actions.",
        "use_cases": ["failed_login_activity", "splunk_admin_activity", "search_audit"],
        "field_aliases": {
            "src_ip": ["src", "clientip", "ip", "host"],
            "username": ["user", "username"],
        },
        "confidence": "high",
        "sources": [SRC_PRETRAINED],
    },
    "audittrail": {
        "description": "Splunk audit trail events (auth, search, role/config actions).",
        "use_cases": ["failed_login_activity", "splunk_admin_activity", "search_audit"],
        "field_aliases": {
            "src_ip": ["src", "clientip", "ip", "host"],
            "username": ["user", "username"],
        },
        "confidence": "high",
        "sources": [SRC_PRETRAINED],
    },
    "access_combined": {
        "description": "Apache/Nginx style web access logs.",
        "use_cases": [
            "apache_access_top_ips",
            "apache_suspicious_activity",
            "apache_404_spike",
            "apache_404_scanning",
            "apache_suspicious_user_agents",
            "apache_sensitive_path_probing",
            "web_scanning",
        ],
        "field_aliases": {
            "src_ip": ["clientip", "src", "ip"],
            "status_code": ["status", "sc_status"],
            "url_path": ["uri_path", "uri", "url"],
            "method": ["method", "http_method", "verb"],
            "user_agent": ["useragent", "user_agent", "http_user_agent"],
        },
        "confidence": "high",
        "sources": [SRC_PRETRAINED],
    },
    "apache:access": {
        "description": "Apache access logs with standard HTTP request lines.",
        "use_cases": ["apache_access_top_ips", "apache_404_spike", "web_scanning"],
        "field_aliases": {
            "src_ip": ["clientip", "src", "src_ip", "ip"],
            "status_code": ["status", "status_code", "sc_status"],
            "url_path": ["uri_path", "uri", "url", "request"],
        },
        "confidence": "high",
        "sources": [SRC_PRETRAINED],
    },
    "apache_error": {
        "description": "Apache HTTP server error log events.",
        "use_cases": ["apache_error_spike", "web_app_faults", "web_attack_signals"],
        "field_aliases": {"src_ip": ["clientip", "src", "ip"], "message": ["_raw", "msg"]},
        "confidence": "medium",
        "sources": [SRC_PRETRAINED, SRC_ADDON_NAMING],
    },
    "apache:error": {
        "description": "Apache error log events with web app failure context.",
        "use_cases": ["apache_error_spike", "web_app_faults", "web_attack_signals"],
        "field_aliases": {"src_ip": ["src", "clientip", "ip"], "message": ["error_message", "_raw", "msg"]},
        "confidence": "high",
        "sources": [SRC_PRETRAINED, SRC_ADDON_NAMING],
    },
    "auth.log": {
        "description": "Linux authentication log stream (ssh/sudo/su/pam).",
        "use_cases": ["linux_auth_failures", "linux_privilege_escalation"],
        "field_aliases": {
            "src_ip": ["src", "rhost", "ip", "clientip"],
            "username": ["user", "account", "uid"],
        },
        "confidence": "high",
        "sources": [SRC_PRETRAINED, SRC_UNIX_ADDON],
    },
    "syslog": {
        "description": "Generic syslog events from Linux/Unix services.",
        "use_cases": ["linux_system_health", "service_error_detection", "timeline_context"],
        "field_aliases": {"host": ["host"], "process": ["process", "proc"], "message": ["_raw", "msg"]},
        "confidence": "high",
        "sources": [SRC_PRETRAINED],
    },
    "dmesg": {
        "description": "Kernel ring-buffer/system boot and device messages.",
        "use_cases": ["kernel_error_hunt", "driver_instability", "boot_troubleshooting"],
        "field_aliases": {"host": ["host"], "message": ["_raw", "msg"]},
        "confidence": "high",
        "sources": [SRC_PRETRAINED],
    },
    "ufw": {
        "description": "Uncomplicated Firewall (UFW) events.",
        "use_cases": ["blocked_connection_analysis", "network_perimeter_triage"],
        "field_aliases": {"src_ip": ["SRC", "src", "src_ip", "ip"], "dest_ip": ["DST", "dest", "dest_ip"]},
        "confidence": "medium",
        "sources": [SRC_UNIX_ADDON],
    },
    "fail2ban.log": {
        "description": "Fail2ban ban/unban and authentication protection events.",
        "use_cases": ["bruteforce_protection_effectiveness", "banned_ip_review"],
        "field_aliases": {"src_ip": ["ip", "src", "src_ip"], "action": ["action", "status"]},
        "confidence": "medium",
        "sources": [SRC_UNIX_ADDON],
    },
    "fail2ban-2": {
        "description": "Fail2ban log variant (line-broken/alt parser form).",
        "use_cases": ["bruteforce_protection_effectiveness", "banned_ip_review"],
        "field_aliases": {"src_ip": ["ip", "src", "src_ip"], "action": ["action", "status"]},
        "confidence": "medium",
        "sources": [SRC_UNIX_ADDON],
    },
    "xmlwineventlog": {
        "description": "Windows Event Log in XML channel format.",
        "use_cases": ["windows_auth_failures", "windows_process_creation", "windows_privilege_events"],
        "field_aliases": {
            "username": ["TargetUserName", "SubjectUserName", "user", "Account_Name"],
            "src_ip": ["IpAddress", "Source_Network_Address", "src"],
            "event_code": ["EventCode", "EventID"],
            "process_name": ["Image", "New_Process_Name", "NewProcessName", "ProcessName"],
            "process_path": ["Image", "New_Process_Name", "NewProcessName"],
        },
        "semantic_mappings": {
            "process_name": {
                "kind": "basename",
                "fields": ["Image", "New_Process_Name", "NewProcessName", "ProcessName"],
                "binding_kind": "registered_native",
                "mapping_version": "windows_current_process_v1",
            },
            "process_path": {
                "kind": "native",
                "fields": ["Image", "New_Process_Name", "NewProcessName"],
                "binding_kind": "registered_native",
                "mapping_version": "windows_current_process_path_v1",
            },
        },
        "confidence": "high",
        "sources": [SRC_WIN_ADDON],
    },
    "oktaim2:log": {
        "description": "Okta identity activity logs including authentication, MFA, and account access events.",
        "use_cases": ["identity_auth_activity", "failed_login_activity", "credential_abuse"],
        "field_aliases": {
            "username": ["actor.alternateId", "user", "username"],
            "src_ip": ["client.ipAddress", "ipAddress", "src_ip", "src"],
        },
        "confidence": "high",
        "sources": [SRC_ADDON_NAMING],
    },
    "o365:management:activity": {
        "description": "Microsoft 365 management activity logs for user and workload operations.",
        "use_cases": ["identity_auth_activity", "o365_management_activity"],
        "field_aliases": {
            "username": ["UserId", "user", "username"],
            "src_ip": ["ClientIP", "src_ip", "src"],
        },
        "confidence": "high",
        "sources": [SRC_ADDON_NAMING],
    },
    "aws:cloudtrail": {
        "description": "AWS CloudTrail API activity and service events.",
        "use_cases": ["aws_cloudtrail_activity", "cloud_api_activity"],
        "field_aliases": {
            # Approved authoring playbook identifies eventName as the API action.
            "operation": ["eventName"],
            "src_ip": ["sourceIPAddress", "src_ip", "src"],
            "username": ["userIdentity.arn", "userIdentity.principalId", "principal"],
        },
        "confidence": "high",
        "sources": [SRC_ADDON_NAMING],
    },
    "aws:cloudwatchlogs:vpcflow": {
        "description": "AWS VPC Flow Logs for accepted and rejected network flows.",
        "use_cases": ["network_flow", "aws_vpc_flow_activity"],
        "field_aliases": {
            "src_ip": ["src_ip", "srcaddr", "src"],
            "dest_ip": ["dest_ip", "dstaddr", "dest"],
            "src_port": ["src_port", "srcport"],
            "dest_port": ["dest_port", "dstport"],
        },
        "confidence": "high",
        "sources": [SRC_ADDON_NAMING],
    },
    "ms:aad:signin": {
        "description": "Azure AD / Entra ID sign-in activity logs.",
        "use_cases": ["identity_auth_activity", "aad_signin_activity"],
        "field_aliases": {
            "username": ["userPrincipalName", "user", "username"],
            "src_ip": ["ipAddress", "src_ip", "src"],
        },
        "confidence": "high",
        "sources": [SRC_ADDON_NAMING],
    },
    "linux_secure": {
        "description": "Linux authentication and sudo/su events from secure/auth logs.",
        "use_cases": ["linux_auth_failures", "linux_privilege_escalation"],
        "field_aliases": {
            "src_ip": ["src", "src_ip", "rhost", "ip"],
            "username": ["user", "uid", "account"],
        },
        "confidence": "high",
        "sources": [SRC_PRETRAINED],
    },
    "auditd": {
        "description": "Linux audit framework events covering authentication, process, and privilege actions.",
        "use_cases": ["linux_auth_failures", "linux_privilege_escalation", "linux_audit_activity"],
        "field_aliases": {
            "src_ip": ["addr", "src", "src_ip", "rhost", "ip"],
            "username": ["acct", "auid", "uid", "user"],
            "process_name": ["exe", "comm", "process_name"],
            "process_path": ["exe"],
        },
        "semantic_mappings": {
            "process_name": {
                "kind": "basename",
                "fields": ["exe", "comm", "process_name"],
                "binding_kind": "registered_native",
                "mapping_version": "linux_audit_current_process_v1",
            },
            "process_path": {
                "kind": "native",
                "fields": ["exe"],
                "binding_kind": "registered_native",
                "mapping_version": "linux_audit_current_process_path_v1",
            },
        },
        "confidence": "high",
        "sources": [SRC_UNIX_ADDON],
    },
    "linux_audit": {
        "description": "Linux auditd events normalized into a dedicated sourcetype.",
        "use_cases": ["linux_auth_failures", "linux_privilege_escalation", "linux_audit_activity"],
        "field_aliases": {
            "src_ip": ["addr", "src", "src_ip", "rhost", "ip"],
            "username": ["acct", "auid", "uid", "user"],
            "process_name": ["exe", "comm", "process_name"],
            "process_path": ["exe"],
        },
        "semantic_mappings": {
            "process_name": {
                "kind": "basename",
                "fields": ["exe", "comm", "process_name"],
                "binding_kind": "registered_native",
                "mapping_version": "linux_audit_current_process_v1",
            },
            "process_path": {
                "kind": "native",
                "fields": ["exe"],
                "binding_kind": "registered_native",
                "mapping_version": "linux_audit_current_process_path_v1",
            },
        },
        "confidence": "high",
        "sources": [SRC_UNIX_ADDON],
    },
    "wineventlog:security": {
        "description": "Windows Security event log (legacy source type casing).",
        "use_cases": ["windows_auth_failures", "windows_privilege_events"],
        "field_aliases": {
            "username": ["TargetUserName", "user", "Account_Name"],
            "src_ip": ["IpAddress", "Source_Network_Address", "src"],
            "process_name": ["New_Process_Name", "NewProcessName", "Process_Name"],
            "process_path": ["New_Process_Name", "NewProcessName", "Process_Name"],
        },
        "semantic_mappings": {
            "process_name": {
                "kind": "basename",
                "fields": ["New_Process_Name", "NewProcessName", "Process_Name"],
                "binding_kind": "registered_native",
                "mapping_version": "windows_security_current_process_v1",
            },
            "process_path": {
                "kind": "native",
                "fields": ["New_Process_Name", "NewProcessName", "Process_Name"],
                "binding_kind": "registered_native",
                "mapping_version": "windows_security_current_process_path_v1",
            },
            "authentication_outcome": {
                "kind": "event_code",
                "fields": ["EventCode", "EventID"],
                "values": {"success": [4624], "failure": [4625]},
                "scope_to_values": True,
                "complete_attempt_universe": True,
                "mapping_version": "windows_security_logon_v1",
            }
        },
        "confidence": "high",
        "sources": [SRC_WIN_ADDON],
    },
    "xmlwineventlog:security": {
        "description": "Windows Security event log in XML format.",
        "use_cases": ["windows_auth_failures", "windows_privilege_events"],
        "field_aliases": {
            "username": ["TargetUserName", "user", "Account_Name"],
            "src_ip": ["IpAddress", "Source_Network_Address", "src"],
            "process_name": ["New_Process_Name", "NewProcessName", "Process_Name"],
            "process_path": ["New_Process_Name", "NewProcessName", "Process_Name"],
        },
        "semantic_mappings": {
            "process_name": {
                "kind": "basename",
                "fields": ["New_Process_Name", "NewProcessName", "Process_Name"],
                "binding_kind": "registered_native",
                "mapping_version": "windows_security_current_process_v1",
            },
            "process_path": {
                "kind": "native",
                "fields": ["New_Process_Name", "NewProcessName", "Process_Name"],
                "binding_kind": "registered_native",
                "mapping_version": "windows_security_current_process_path_v1",
            },
            "authentication_outcome": {
                "kind": "event_code",
                "fields": ["EventCode", "EventID"],
                "values": {"success": [4624], "failure": [4625]},
                "scope_to_values": True,
                "complete_attempt_universe": True,
                "mapping_version": "windows_security_logon_v1",
            }
        },
        "confidence": "high",
        "sources": [SRC_WIN_ADDON],
    },
    "winhostmon": {
        "description": "Windows host monitor inventory/host metadata events.",
        "use_cases": ["host_inventory_context", "os_state_validation", "asset_enrichment"],
        "field_aliases": {"host": ["host"], "os": ["os", "family", "version"]},
        "confidence": "high",
        "sources": [SRC_WIN_HOSTMON, SRC_WIN_ADDON],
    },
    "winnetmon": {
        "description": "Windows network monitoring events from WinNetMon input.",
        "use_cases": ["network_connection_triage", "lateral_movement_hunt"],
        "field_aliases": {"src_ip": ["src", "src_ip", "ip"], "dest_ip": ["dest", "dest_ip", "d_ip"]},
        "confidence": "medium",
        "sources": [SRC_WIN_ADDON],
    },
    "script:listeningports": {
        "description": "Scripted Windows listening port inventory snapshots.",
        "use_cases": ["unexpected_exposure_review", "service_hardening_validation"],
        "field_aliases": {"host": ["host"], "port": ["port", "local_port"], "process": ["process", "process_name"]},
        "confidence": "medium",
        "sources": [SRC_WIN_ADDON],
    },
    "script:installedapps": {
        "description": "Scripted Windows installed software inventory snapshots.",
        "use_cases": ["asset_baselining", "software_risk_review"],
        "field_aliases": {"host": ["host"], "app_name": ["name", "display_name"], "version": ["version"]},
        "confidence": "medium",
        "sources": [SRC_WIN_ADDON],
    },
}


def load_index_alias_overrides(path: str | Path = INDEX_ALIASES_OVERRIDE_PATH) -> dict[str, str]:
    p = Path(path)
    if not p.is_file():
        return {}
    try:
        payload = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(payload, dict):
        return {}
    out: dict[str, str] = {}
    for alias, canonical in payload.items():
        alias_name = str(alias).strip().lower()
        canonical_name = str(canonical).strip()
        if alias_name and canonical_name:
            out[alias_name] = canonical_name
    return out


def save_index_alias_overrides(
    aliases: dict[str, str],
    *,
    path: str | Path = INDEX_ALIASES_OVERRIDE_PATH,
) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    normalized: dict[str, str] = {}
    for alias, canonical in (aliases or {}).items():
        alias_name = str(alias).strip().lower()
        canonical_name = str(canonical).strip()
        if alias_name and canonical_name:
            normalized[alias_name] = canonical_name
    p.write_text(json.dumps(normalized, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return p


def _merge_profile_index_aliases(profile: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(profile, dict):
        return {}
    merged = dict(profile)
    explicit = merged.get("index_aliases", {})
    explicit_map: dict[str, str] = {}
    if isinstance(explicit, dict):
        for alias, canonical in explicit.items():
            alias_name = str(alias).strip().lower()
            canonical_name = str(canonical).strip()
            if alias_name and canonical_name:
                explicit_map[alias_name] = canonical_name
    overrides = load_index_alias_overrides()
    if overrides:
        explicit_map.update(overrides)
    if explicit_map:
        merged["index_aliases"] = explicit_map
    return merged


@lru_cache(maxsize=8)
def _load_environment_profile_cached(
    path_str: str, revision: tuple[int, int, int, int, int]
) -> dict[str, Any]:
    # The revision makes refreshes (including atomic replacement) invalidate the
    # parsed snapshot. Exceptions are not cached, so transient reads can recover.
    data = json.loads(Path(path_str).read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _environment_profile_snapshot(path: str | Path) -> dict[str, Any] | None:
    """Internal read-only parsed snapshot, refreshed against file identity."""
    p = Path(path).expanduser().resolve()
    if not p.exists() and p == PROFILE_PATH_DEFAULT.expanduser().resolve():
        p = PROFILE_PATH_LEGACY.expanduser().resolve()
    try:
        stat = p.stat()
        revision = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
        return _load_environment_profile_cached(str(p), revision)
    except (OSError, ValueError):
        return None


def load_environment_index_names(path: str | Path = PROFILE_PATH_DEFAULT) -> tuple[str, ...]:
    """Immutable inventory spelling only, without copying unrelated schemas.

    Every call checks the same file revision as the full profile loader. This
    projection grants no search permission and performs no alias substitution.
    The internal cached dictionaries are never exposed to callers.
    """
    from scripts.investigation_context import SOURCE_ENVIRONMENT
    scoped = SOURCE_ENVIRONMENT.get()
    rows = (scoped if scoped is not None else _environment_profile_snapshot(path) or {}).get('indexes', [])
    return tuple(row['index'] for row in rows if isinstance(row, dict)
                 and isinstance(row.get('index'), str) and row['index']) if isinstance(rows, list) else ()


def load_environment_profile(path: str | Path = PROFILE_PATH_DEFAULT) -> dict[str, Any]:
    from scripts.investigation_context import SOURCE_ENVIRONMENT
    scoped = SOURCE_ENVIRONMENT.get()
    if scoped is not None:
        return json.loads(json.dumps(scoped))
    data = scoped if scoped is not None else _environment_profile_snapshot(path)
    if data is None:
        return {}
    # This private snapshot came from JSON, so a C JSON roundtrip preserves its
    # values while avoiding Python deepcopy's per-field recursion on large
    # inventories. Every caller still owns independent nested containers, and
    # aliases are reapplied after the same per-read file revision check.
    return _merge_profile_index_aliases(json.loads(json.dumps(data)))


def profile_age_minutes(profile: dict[str, Any] | None = None, *, profile_path: str | Path = PROFILE_PATH_DEFAULT) -> float | None:
    payload = profile if isinstance(profile, dict) and profile else load_environment_profile(profile_path)
    ts_raw = str(payload.get("timestamp_utc", "")).strip()
    if not ts_raw:
        return None
    try:
        ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
    except Exception:
        return None
    return (datetime.now(timezone.utc) - ts).total_seconds() / 60.0


def profile_is_fresh(
    profile: dict[str, Any] | None = None,
    *,
    profile_path: str | Path = PROFILE_PATH_DEFAULT,
    max_age_minutes: int = 60,
) -> bool:
    age = profile_age_minutes(profile, profile_path=profile_path)
    if age is None:
        return False
    return age <= max(1, int(max_age_minutes))


def indexes_with_data_in_window(
    profile: dict[str, Any] | None,
    *,
    earliest: str = "-1h",
    min_count: int = 1,
) -> list[dict[str, Any]]:
    if not isinstance(profile, dict):
        return []
    activity = profile.get("index_activity", {})
    if not isinstance(activity, dict):
        return []
    windows = activity.get("windows", {})
    if not isinstance(windows, dict):
        return []
    rows = windows.get(str(earliest).strip(), [])
    if not isinstance(rows, list):
        return []
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        index_name = str(row.get("index", "")).strip()
        if not index_name:
            continue
        try:
            count = int(row.get("count", 0))
        except Exception:
            count = 0
        if count >= max(1, int(min_count)):
            out.append({"index": index_name, "count": count})
    out.sort(key=lambda item: (-int(item.get("count", 0)), str(item.get("index", ""))))
    return out


def profile_can_answer_inventory(
    question: str,
    profile: dict[str, Any] | None = None,
    *,
    profile_path: str | Path = PROFILE_PATH_DEFAULT,
    max_age_minutes: int = 60,
) -> tuple[bool, str]:
    """Return whether a fresh profile snapshot can answer an inventory question."""
    from question_intelligence import infer_time_window

    payload = profile if isinstance(profile, dict) and profile else load_environment_profile(profile_path)
    if not payload:
        return False, "missing_profile"
    if not profile_is_fresh(payload, max_age_minutes=max_age_minutes):
        return False, "stale_profile"
    from intent_scope import is_index_activity_inventory_question
    if not is_index_activity_inventory_question(question):
        return False, "not_inventory_question"
    earliest, latest = infer_time_window(question)
    if latest != "now":
        return False, "profile_window_mismatch"
    activity = payload.get("index_activity", {})
    windows = activity.get("windows", {}) if isinstance(activity, dict) else {}
    if not isinstance(windows, dict) or earliest not in windows:
        return False, f"missing_window:{earliest}"
    rows = indexes_with_data_in_window(payload, earliest=earliest)
    if not rows:
        return False, "empty_window"
    return True, earliest


def profile_inventory_structured_results(
    question: str,
    profile: dict[str, Any] | None = None,
    *,
    profile_path: str | Path = PROFILE_PATH_DEFAULT,
    max_age_minutes: int = 60,
) -> dict[str, Any] | None:
    from question_intelligence import infer_time_window

    payload = profile if isinstance(profile, dict) and profile else load_environment_profile(profile_path)
    can_answer, reason = profile_can_answer_inventory(
        question,
        payload,
        profile_path=profile_path,
        max_age_minutes=max_age_minutes,
    )
    if not can_answer:
        return None
    earliest = reason if reason.startswith("-") else infer_time_window(question)[0]
    if not str(earliest).startswith("-"):
        earliest, _latest = infer_time_window(question)
    _earliest, latest = infer_time_window(question)
    rows = indexes_with_data_in_window(payload, earliest=_earliest)
    if not rows:
        return None
    return {
        "results": rows,
        "total_rows": len(rows),
        "source": "environment_profile_index_activity",
        "profile_window": _earliest,
        "earliest_time": _earliest,
        "latest_time": latest,
    }


def _normalize_sourcetype(name: str) -> str:
    return (name or "").strip().lower()


def _semantic_for_sourcetype(sourcetype: str) -> dict[str, Any]:
    key = _normalize_sourcetype(sourcetype)
    if key in KNOWN_SOURCETYPE_SEMANTICS:
        return KNOWN_SOURCETYPE_SEMANTICS[key]
    if key.startswith("xmlwineventlog"):
        return KNOWN_SOURCETYPE_SEMANTICS["xmlwineventlog"]
    if key.startswith("perfmomk:") or key.startswith("perfmonmk:") or key.startswith("perfmon:"):
        return {
            "description": "Windows Performance Monitor counter metrics.",
            "use_cases": ["host_performance_triage", "capacity_anomaly_detection"],
            "field_aliases": {"counter": ["counter", "object"], "value": ["Value", "value"]},
            "confidence": "high",
            "sources": [SRC_WIN_ADDON],
        }
    if key.startswith("script:"):
        return {
            "description": "Scripted inventory/telemetry events from endpoint data collection.",
            "use_cases": ["asset_baselining", "host_state_context"],
            "field_aliases": {"host": ["host"], "message": ["_raw", "msg"]},
            "confidence": "medium",
            "sources": [SRC_ADDON_NAMING],
        }
    if key.startswith("splunkd") or key.startswith("splunk_") or key.startswith("splunk"):
        return {
            "description": "Splunk platform internal/service telemetry logs.",
            "use_cases": ["splunk_health_monitoring", "search_pipeline_troubleshooting", "platform_security_audit"],
            "field_aliases": {"component": ["component"], "host": ["host"], "message": ["_raw", "msg"]},
            "confidence": "high",
            "sources": [SRC_PRETRAINED],
        }
    if key.startswith("node:sidecar:") or key.startswith("sup-pkg-") or key == "node:supervisor" or key == "supervisor-2":
        return {
            "description": "Sidecar/supervisor service logs for Splunk platform components.",
            "use_cases": ["platform_component_health", "collector_pipeline_diagnostics"],
            "field_aliases": {"component": ["component", "service"], "host": ["host"], "message": ["_raw", "msg"]},
            "confidence": "medium",
            "sources": [SRC_ADDON_NAMING],
        }
    if key.startswith("ds"):
        return {
            "description": "Deployment server/client management telemetry.",
            "use_cases": ["forwarder_deployment_audit", "configuration_distribution_health"],
            "field_aliases": {"host": ["host"], "client": ["client", "server"]},
            "confidence": "medium",
            "sources": [SRC_PRETRAINED],
        }
    if key.endswith("-too_small"):
        return {
            "description": "Ingested file marker indicating minimal/truncated content variant.",
            "use_cases": ["input_health_monitoring", "parser_quality_review"],
            "field_aliases": {"source": ["source"], "host": ["host"]},
            "confidence": "medium",
            "sources": [SRC_ADDON_NAMING],
        }
    if key in {"df", "interfaces", "ps", "top"}:
        return {
            "description": "Unix/Linux host telemetry metrics from scripted inputs.",
            "use_cases": ["host_performance_triage", "capacity_anomaly_detection"],
            "field_aliases": {"host": ["host"], "metric": ["metric", "value"]},
            "confidence": "high",
            "sources": [SRC_UNIX_ADDON],
        }
    if key in {"postgresql-16-main", "amazon-ssm-agent", "cloud-init-2", "cloud-init-output", "mail-3"}:
        return {
            "description": "Linux service/application logs from common system daemons.",
            "use_cases": ["service_failure_triage", "operational_timeline_context"],
            "field_aliases": {"host": ["host"], "message": ["_raw", "msg"]},
            "confidence": "medium",
            "sources": [SRC_UNIX_ADDON],
        }
    if key in {"secure_gateway_app_internal_log", "mcp_server", "mongod"}:
        return {
            "description": "Splunk app or data service logs used for platform operations.",
            "use_cases": ["app_health_diagnostics", "service_error_timeline"],
            "field_aliases": {"host": ["host"], "message": ["_raw", "msg"]},
            "confidence": "medium",
            "sources": [SRC_ADDON_NAMING],
        }
    if key.startswith("dpkg-") or key.startswith("unattended-upgrades"):
        return {
            "description": "Linux package-management lifecycle events.",
            "use_cases": ["patching_audit", "change_timeline_validation"],
            "field_aliases": {"host": ["host"], "package": ["package", "name"], "action": ["action", "status"]},
            "confidence": "medium",
            "sources": [SRC_UNIX_ADDON],
        }
    if key.startswith("letsencrypt"):
        return {
            "description": "Let's Encrypt certificate issuance/renewal logs.",
            "use_cases": ["tls_certificate_health", "expiration_failure_triage"],
            "field_aliases": {"host": ["host"], "domain": ["domain", "cn"], "message": ["_raw", "msg"]},
            "confidence": "medium",
            "sources": [SRC_UNIX_ADDON],
        }
    if key in {"errors"}:
        return {
            "description": "Generic application/system error stream.",
            "use_cases": ["error_spike_triage", "service_stability_review"],
            "field_aliases": {"host": ["host"], "message": ["_raw", "msg"], "severity": ["level", "severity"]},
            "confidence": "medium",
            "sources": [SRC_ADDON_NAMING],
        }
    if key in {"kvstore", "search_telemetry", "scheduler", "language-server-2"}:
        return {
            "description": "Splunk internal subsystem telemetry.",
            "use_cases": ["splunk_health_monitoring", "search_scheduler_diagnostics"],
            "field_aliases": {"host": ["host"], "component": ["component"], "message": ["_raw", "msg"]},
            "confidence": "high",
            "sources": [SRC_PRETRAINED],
        }
    if key.startswith("enphase:"):
        return {
            "description": "Custom Enphase solar telemetry sourcetype.",
            "use_cases": ["custom_data_ingestion_validation", "asset_specific_monitoring"],
            "field_aliases": {"host": ["host"], "message": ["_raw", "msg"]},
            "confidence": "medium",
            "sources": [SRC_ADDON_NAMING],
        }
    if "access" in key and ("apache" in key or "nginx" in key):
        return {
            "description": "Likely web access logs.",
            "use_cases": ["web_traffic_analysis", "suspicious_ip_activity"],
            "field_aliases": {"src_ip": ["clientip", "src", "ip"]},
            "confidence": "medium",
            "sources": [SRC_PRETRAINED],
        }
    if "secure" in key or "auth" in key:
        return {
            "description": "Likely authentication/security events.",
            "use_cases": ["auth_failures", "credential_abuse"],
            "field_aliases": {"src_ip": ["src", "ip"], "username": ["user", "username"]},
            "confidence": "medium",
            "sources": [SRC_PRETRAINED],
        }
    return {
        "description": "Unclassified sourcetype; manual labeling recommended.",
        "use_cases": ["general_log_review"],
        "field_aliases": {},
        "confidence": "low",
        "sources": [SRC_PRETRAINED],
    }


def attach_semantics(profile: dict[str, Any]) -> dict[str, Any]:
    out = dict(profile)
    sourcetype_to_indexes = out.get("sourcetype_to_indexes", {})
    semantics: dict[str, Any] = {}
    if isinstance(sourcetype_to_indexes, dict):
        for st in sorted(sourcetype_to_indexes.keys()):
            semantics[st] = _semantic_for_sourcetype(st)
    out["sourcetype_semantics"] = semantics
    return out


def build_environment_context(
    question: str,
    *,
    profile_path: str | Path = PROFILE_PATH_DEFAULT,
    max_indexes: int = 10,
    max_sourcetypes_per_index: int = 12,
    max_chars: int = 2400,
) -> str:
    profile = load_environment_profile(profile_path)
    if not profile:
        return ""

    q = (question or "").lower()
    indexes = profile.get("indexes", [])
    semantics = profile.get("sourcetype_semantics", {}) if isinstance(profile.get("sourcetype_semantics"), dict) else {}
    field_inventory = (
        profile.get("sourcetype_field_inventory", {})
        if isinstance(profile.get("sourcetype_field_inventory"), dict)
        else {}
    )
    if not isinstance(indexes, list):
        return ""

    apache_mode = any(tok in q for tok in ("apache", "access_combined", "http", "web", "404", "user agent", "client ip"))
    windows_mode = any(tok in q for tok in ("windows", "eventcode", "xmlwineventlog", "security log", "4625"))
    linux_mode = any(tok in q for tok in ("linux", "rpi5", "sudo", "ssh", "auth.log", "/var/log/auth.log", "syslog", "linux_secure"))
    failed_auth_mode = any(tok in q for tok in ("failed", "login", "auth", "authentication", "password"))

    scored: list[tuple[int, dict[str, Any]]] = []
    for row in indexes:
        if not isinstance(row, dict):
            continue
        idx = str(row.get("index", "")).strip()
        sts = row.get("sourcetypes", [])
        if not idx or not isinstance(sts, list):
            continue
        score = 0
        if idx.lower() in q:
            score += 8
        for st in sts:
            st_l = str(st).lower()
            if st_l and st_l in q:
                score += 6
            if failed_auth_mode and ("audit" in st_l or "security" in st_l or "auth" in st_l):
                score += 3
            if apache_mode and ("access_combined" in st_l or "apache" in st_l or "access" in st_l):
                score += 6
            if windows_mode and ("xmlwineventlog" in st_l or "wineventlog" in st_l or "security" in st_l):
                score += 6
            if linux_mode and any(tok in st_l for tok in ("auth.log", "linux_secure", "syslog", "sudo", "ufw", "auth")):
                score += 4

        idx_l = idx.lower()
        if apache_mode:
            if idx_l == "linux":
                score += 6
            if "perf" in idx_l and not any("access_combined" in str(st).lower() for st in sts):
                score -= 6
        if windows_mode and idx_l.startswith("windows"):
            score += 6
        if linux_mode and idx_l == "linux":
            score += 6
        if failed_auth_mode and idx_l.startswith("_") and not any(tok in q for tok in ("splunk internal", "_audit", "_internal")):
            score -= 4
        scored.append((score, row))

    scored.sort(key=lambda x: x[0], reverse=True)
    positive = [row for score, row in scored if score > 0]
    chosen = positive[:max(1, max_indexes)] if positive else [row for _, row in scored[:max(1, max_indexes)]]

    lines: list[str] = []
    lines.append("[ENVIRONMENT_PROFILE]")
    lines.append("Use only discovered index/sourcetype combinations when drafting SPL.")
    for row in chosen:
        idx = str(row.get("index", "")).strip()
        sts = [str(x).strip() for x in row.get("sourcetypes", []) if str(x).strip()]
        if not idx:
            continue
        preview = sts[:max_sourcetypes_per_index]
        lines.append(f"- index={idx} sourcetypes={', '.join(preview)}")
        for st in preview[:5]:
            sem = semantics.get(st, {}) if isinstance(semantics, dict) else {}
            desc = str(sem.get("description", ""))
            if desc:
                lines.append(f"  - {st}: {desc}")
            field_meta = field_inventory.get(st, {}) if isinstance(field_inventory, dict) else {}
            if isinstance(field_meta, dict):
                field_examples = field_meta.get("interesting_field_examples", [])
                if isinstance(field_examples, list) and field_examples:
                    parts: list[str] = []
                    for item in field_examples[:4]:
                        if not isinstance(item, dict):
                            continue
                        field_name = str(item.get("field", "")).strip()
                        samples = item.get("sample_values", [])
                        if not field_name:
                            continue
                        if isinstance(samples, list) and samples:
                            parts.append(f"{field_name}={{{', '.join(str(x).strip() for x in samples[:2] if str(x).strip())}}}")
                        else:
                            parts.append(field_name)
                    if parts:
                        lines.append(f"  - {st} fields: {'; '.join(parts)}")
                        continue
                field_names = field_meta.get("interesting_fields", [])
                if not isinstance(field_names, list) or not field_names:
                    fields = field_meta.get("fields", [])
                    if isinstance(fields, list) and fields:
                        field_names = [str(item.get("field", "")).strip() for item in fields[:8] if isinstance(item, dict)]
                field_names = [name for name in field_names if str(name).strip()]
                if field_names:
                    lines.append(f"  - {st} fields: {', '.join(field_names[:8])}")

    # Explicit index<->sourcetype bindings for high-value SOC domains.
    reverse_map: dict[str, list[str]] = {}
    for row in indexes:
        if not isinstance(row, dict):
            continue
        idx = str(row.get("index", "")).strip()
        if not idx:
            continue
        for st in row.get("sourcetypes", []):
            st_name = str(st).strip()
            if not st_name:
                continue
            reverse_map.setdefault(st_name, []).append(idx)
    key_sourcetypes = ("access_combined", "XmlWinEventLog", "auth.log", "linux_secure", "apache_error")
    bindings: list[str] = []
    for st in key_sourcetypes:
        idxs = reverse_map.get(st, [])
        if idxs:
            uniq = []
            for idx in idxs:
                if idx not in uniq:
                    uniq.append(idx)
            bindings.append(f"- sourcetype={st} indexes={', '.join(uniq)}")
    if bindings:
        lines.append("[INDEX_SOURCETYPE_BINDINGS]")
        lines.append("Never invent index names; bind these sourcetypes to discovered indexes.")
        lines.extend(bindings)

    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max_chars]
    return text


INTENT_USE_CASE_ALIASES: dict[str, tuple[str, ...]] = {
    "failed_login_activity": ("linux_auth_failures", "windows_auth_failures", "credential_abuse"),
    "successful_login_activity": ("linux_auth_failures", "windows_auth_failures", "credential_abuse"),
    "linux_auth_failures": ("linux_auth_failures", "credential_abuse"),
    "linux_successful_logins": ("linux_auth_failures", "credential_abuse"),
    "windows_auth_failures": ("windows_auth_failures", "credential_abuse"),
    "windows_successful_logons": ("windows_auth_failures", "credential_abuse"),
    "linux_privilege_escalation": ("linux_privilege_escalation", "linux_auth_failures"),
    "linux_privilege_escalation_activity": ("linux_privilege_escalation", "linux_auth_failures"),
    "linux_session_activity": ("linux_auth_failures",),
    "linux_audit_activity": ("linux_audit_activity", "linux_privilege_escalation", "linux_auth_failures"),
    "windows_process_activity": ("windows_process_creation", "windows_process_activity"),
    "windows_sysmon_network_activity": ("network_connection_triage", "lateral_movement_hunt"),
    "windows_sysmon_dns_activity": ("windows_process_activity",),
    "windows_credential_access_activity": ("windows_privilege_events", "credential_abuse"),
    "windows_process_audit_activity": ("windows_process_creation", "windows_process_activity"),
    "windows_privilege_assigned_activity": ("windows_privilege_events", "windows_auth_failures"),
    "apache_access_top_ips": ("apache_access_top_ips", "web_scanning"),
    "apache_404_spike": ("apache_404_spike", "web_scanning"),
    "aws_cloudtrail_activity": ("aws_cloudtrail_activity", "cloud_api_activity"),
    "aws_vpc_flow_activity": ("network_flow",),
    "aad_signin_activity": ("identity_auth_activity",),
    "o365_management_activity": ("o365_management_activity",),
    "stream_dns_activity": ("dns_activity",),
}


INTENT_CANONICAL_ALIASES: dict[str, str] = {
    "linux_audit_activity_summary": "linux_audit_activity",
    "investigate_linux_audit_activity": "linux_audit_activity",
    "windows_process_activity_summary": "windows_process_activity",
    "windows_sysmon_network_summary": "windows_sysmon_network_activity",
    "windows_sysmon_network_connections": "windows_sysmon_network_activity",
    "windows_sysmon_network_connections_summary": "windows_sysmon_network_activity",
    "windows_sysmon_dns_summary": "windows_sysmon_dns_activity",
    "windows_sysmon_dns_activity_summary": "windows_sysmon_dns_activity",
    "windows_dns_activity_summary": "windows_sysmon_dns_activity",
    "windows_credential_access_summary": "windows_credential_access_activity",
    "windows_process_audit_summary": "windows_process_audit_activity",
    "windows_privilege_assigned_summary": "windows_privilege_assigned_activity",
    "linux_session_activity_summary": "linux_session_activity",
}


def canonicalize_intent(intent: str, question: str = "") -> str:
    intent_l = str(intent or "").strip().lower()
    canonical = INTENT_CANONICAL_ALIASES.get(intent_l, intent_l)
    q = str(question or "").lower()
    if canonical == "linux_privilege_escalation_activity":
        failed_priv_esc = any(
            tok in q
            for tok in (
                "failed sudo",
                "sudo failure",
                "failed privilege escalation",
                "failed su",
                "privilege escalation attempts",
            )
        )
        activity_focused = any(
            tok in q
            for tok in (
                "sudo behavior",
                "sudo activity",
                "su behavior",
                "su activity",
                "root session",
                "sudo sessions",
                "preserve context sudo",
            )
        )
        if failed_priv_esc and not activity_focused:
            return "linux_privilege_escalation"
    return canonical


def _question_tokens(question: str) -> set[str]:
    return {token for token in re.findall(r"[a-z0-9_:.+-]{3,}", str(question or "").lower()) if token}


def _intent_use_cases(intent: str, question: str) -> set[str]:
    intent_canonical = canonicalize_intent(intent, question)
    derived = set(INTENT_USE_CASE_ALIASES.get(intent_canonical, ()))
    q = str(question or "").lower()
    if any(tok in q for tok in ("failed", "login", "authentication", "password", "brute force", "failed logon")):
        derived.update({"linux_auth_failures", "windows_auth_failures", "credential_abuse"})
    if any(tok in q for tok in ("successful login", "successful logon", "successful authentication", "accepted password", "accepted publickey", "4624")):
        derived.update({"linux_auth_failures", "windows_auth_failures", "credential_abuse"})
    if any(tok in q for tok in ("sudo", "su", "privilege escalation", "root session")):
        derived.update({"linux_privilege_escalation", "linux_audit_activity"})
    if any(tok in q for tok in ("apache", "http", "404", "web", "client ip", "user agent")):
        derived.update({"apache_access_top_ips", "apache_404_spike", "web_scanning"})
    if any(tok in q for tok in ("cloudtrail", "aws api", "eventname", "eventsource", "sourceipaddress", "iam activity")):
        derived.update({"aws_cloudtrail_activity", "cloud_api_activity"})
    if any(tok in q for tok in ("vpc flow", "vpc flows", "aws vpc flow", "cloudwatchlogs:vpcflow")):
        derived.update({"network_flow", "aws_vpc_flow_activity"})
    if any(tok in q for tok in ("azure ad", "aad sign-in", "aad signin", "ms:aad:signin")):
        derived.update({"identity_auth_activity", "aad_signin_activity"})
    if any(tok in q for tok in ("office 365 management", "o365 management", "ms:o365:management", "o365:management:activity")):
        derived.update({"o365_management_activity"})
    return derived


def _intent_style_targets(intent: str, question: str) -> set[str]:
    styles: set[str] = set()
    for use_case in _intent_use_cases(intent, question):
        if use_case.startswith("linux_"):
            styles.add("linux")
        elif use_case.startswith("windows_"):
            styles.add("windows")
        elif use_case.startswith("apache_") or use_case in {"web_scanning"}:
            styles.add("web")
    q = str(question or "").lower()
    if any(tok in q for tok in ("apache", "http", "web", "404", "user agent")):
        styles.add("web")
    if any(tok in q for tok in ("linux", "ssh", "sudo", "su", "auth.log", "secure")):
        styles.add("linux")
    if any(tok in q for tok in ("windows", "sysmon", "xmlwineventlog", "4625", "4624")):
        styles.add("windows")
    return styles


def _preferred_index_order(intent: str, question: str) -> list[str]:
    intent_canonical = canonicalize_intent(intent, question)
    q = str(question or "").lower()
    if any(tok in q for tok in ("splunk internal", "_audit", "_internal", "splunk auth", "splunk platform")):
        return ["_audit", "internal"]
    if intent_canonical in {"windows_sysmon_network_activity", "windows_sysmon_dns_activity"} or "sysmon" in q:
        return ["windows_sysmon", "windows"]
    if intent_canonical in {"failed_login_activity", "successful_login_activity"}:
        return ["linux", "windows"]
    if intent_canonical.startswith("linux_"):
        return ["linux"]
    if intent_canonical.startswith("windows_"):
        return ["windows_sysmon", "windows", "soc_windows", "botsv3"]
    if intent_canonical == "aws_cloudtrail_activity":
        return ["aws_prod", "aws_cloudtrail", "cloudtrail", "aws"]
    if intent_canonical == "o365_management_activity":
        return ["o365_prod", "o365"]
    if intent_canonical == "stream_dns_activity":
        return ["botsv3", "soc_linux", "main"]
    return []


def _index_priority_bucket(index_name: str, domain: dict[str, Any], preferred: list[str]) -> tuple[int, int]:
    """Return (preferred_bucket, tie_breaker) where lower tie_breaker is stronger."""
    if not preferred:
        return (len(preferred), 1)
    idx_l = str(index_name or "").lower()
    for pos, target in enumerate(preferred):
        if idx_l == target.lower():
            return (pos, 0)
    styles = {str(item).strip() for item in domain.get("styles", []) if str(item).strip()} if isinstance(domain, dict) else set()
    for pos, target in enumerate(preferred):
        if target == "_audit" and idx_l == "_audit":
            return (pos, 1)
        if target == "internal" and idx_l.startswith("_"):
            return (pos, 1)
        if target == "windows_sysmon" and ("sysmon" in idx_l or "windows_sysmon" in idx_l):
            return (pos, 1)
        if target in styles:
            return (pos, 1)
    return (len(preferred), 1)


def _domain_styles(index_name: str, sourcetypes: list[str], semantics: dict[str, Any]) -> set[str]:
    styles: set[str] = set()
    idx_l = str(index_name or "").lower()
    joined = " ".join(str(item or "").lower() for item in sourcetypes)
    for st in sourcetypes:
        sem = semantics.get(st, {}) if isinstance(semantics, dict) else {}
        for use_case in sem.get("use_cases", []) if isinstance(sem.get("use_cases", []), list) else []:
            if str(use_case).startswith("linux_"):
                styles.add("linux")
            if str(use_case).startswith("windows_"):
                styles.add("windows")
            if str(use_case).startswith("apache_") or use_case in {"web_scanning"}:
                styles.add("web")
    if any(tok in joined or tok in idx_l for tok in ("linux_secure", "auth.log", "auditd", "syslog", "sudo", "su")):
        styles.add("linux")
    if any(tok in joined or tok in idx_l for tok in ("xmlwineventlog", "wineventlog", "sysmon")):
        styles.add("windows")
    if any(tok in joined or tok in idx_l for tok in ("access_combined", "apache", "nginx", "http")):
        styles.add("web")
    return styles


def _field_inventory_names(field_meta: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    if not isinstance(field_meta, dict):
        return names
    for key in ("interesting_fields",):
        values = field_meta.get(key, [])
        if isinstance(values, list):
            names.update(str(item).strip() for item in values if str(item).strip())
    fields = field_meta.get("fields", [])
    if isinstance(fields, list):
        for item in fields:
            if isinstance(item, dict):
                name = str(item.get("field", "")).strip()
                if name:
                    names.add(name)
    examples = field_meta.get("interesting_field_examples", [])
    if isinstance(examples, list):
        for item in examples:
            if isinstance(item, dict):
                name = str(item.get("field", "")).strip()
                if name:
                    names.add(name)
    return names


def _field_inventory_populated_names(field_meta: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    if not isinstance(field_meta, dict):
        return names
    examples = field_meta.get("interesting_field_examples", [])
    if isinstance(examples, list):
        for item in examples:
            if isinstance(item, dict):
                name = str(item.get("field", "")).strip()
                if name:
                    names.add(name)
    fields = field_meta.get("fields", [])
    if isinstance(fields, list):
        for item in fields:
            if not isinstance(item, dict):
                continue
            name = str(item.get("field", "")).strip()
            if not name:
                continue
            try:
                count = int(item.get("count", 0))
            except Exception:
                count = 0
            if count > 0:
                names.add(name)
    return names


def _domain_field_meta(
    *,
    index_name: str,
    sourcetype: str,
    field_inventory: dict[str, Any],
    index_sourcetype_inventory: dict[str, Any],
) -> dict[str, Any]:
    domain_bucket = index_sourcetype_inventory.get(index_name, {}) if isinstance(index_sourcetype_inventory, dict) else {}
    if isinstance(domain_bucket, dict):
        domain_meta = domain_bucket.get(sourcetype, {})
        if isinstance(domain_meta, dict) and domain_meta:
            return domain_meta
    meta = field_inventory.get(sourcetype, {}) if isinstance(field_inventory, dict) else {}
    return meta if isinstance(meta, dict) else {}


def _domain_supports_intent(
    intent: str,
    index_name: str,
    sourcetypes: list[str],
    semantics: dict[str, Any],
    field_inventory: dict[str, Any],
    index_sourcetype_inventory: dict[str, Any],
) -> bool:
    auth_linux_fields = {"user", "uid", "acct", "rhost", "addr", "src_ip"}
    auth_windows_fields = {"TargetUserName", "SubjectUserName", "IpAddress", "Source_Network_Address", "LogonType", "FailureReason"}
    sysmon_markers = {"Image", "CommandLine", "DestinationIp", "QueryName", "DestinationPort", "ParentImage"}
    web_fields = {"clientip", "status", "uri", "uri_path", "method"}
    all_fields: set[str] = set()
    all_populated_fields: set[str] = set()
    use_cases: set[str] = set()
    for st in sourcetypes:
        sem = semantics.get(st, {}) if isinstance(semantics, dict) else {}
        st_field_meta = _domain_field_meta(
            index_name=index_name,
            sourcetype=st,
            field_inventory=field_inventory,
            index_sourcetype_inventory=index_sourcetype_inventory,
        )
        st_field_names = _field_inventory_names(st_field_meta)
        st_populated_fields = _field_inventory_populated_names(st_field_meta)
        st_known_fields = st_field_names | st_populated_fields
        all_fields.update(st_field_names)
        all_populated_fields.update(st_populated_fields)
        st_use_cases = {str(item).strip() for item in sem.get("use_cases", []) if str(item).strip()} if isinstance(sem, dict) else set()
        st_l = str(st).strip().lower()
        if st_l == "xmlwineventlog" or st_l.startswith("xmlwineventlog:"):
            if st_known_fields:
                if sysmon_markers & st_known_fields and not (
                    auth_windows_fields & st_known_fields or {"Channel", "EventCode", "EventID"} & st_known_fields
                ):
                    st_use_cases.discard("windows_auth_failures")
                    st_use_cases.discard("windows_privilege_events")
                elif not (auth_windows_fields & st_known_fields) and not (
                    {"Channel", "EventCode", "EventID"} & st_known_fields
                ):
                    st_use_cases.discard("windows_auth_failures")
                    st_use_cases.discard("windows_privilege_events")
        use_cases.update(st_use_cases)
    st_joined = " ".join(str(item).lower() for item in sourcetypes)

    if intent in {"failed_login_activity", "successful_login_activity"}:
        return bool(
            {"linux_auth_failures", "windows_auth_failures", "credential_abuse"} & use_cases
            or auth_linux_fields & all_populated_fields
            or auth_windows_fields & all_populated_fields
            or any(tok in st_joined for tok in ("auth", "secure", "auditd", "wineventlog:security", "xmlwineventlog:security"))
        )
    if intent in {"linux_auth_failures", "linux_successful_logins", "linux_privilege_escalation", "linux_privilege_escalation_activity", "linux_session_activity", "linux_audit_activity"}:
        return bool(
            {"linux_auth_failures", "linux_privilege_escalation", "linux_audit_activity"} & use_cases
            or auth_linux_fields & all_populated_fields
            or any(tok in st_joined for tok in ("auth", "secure", "auditd", "linux_audit"))
        )
    if intent in {"windows_auth_failures", "windows_successful_logons", "windows_credential_access_activity"}:
        windows_security_like = (
            ("xmlwineventlog" in st_joined or "wineventlog:security" in st_joined)
            and not (sysmon_markers & all_populated_fields)
            and ("Channel" in all_populated_fields or "EventCode" in all_populated_fields or "EventID" in all_populated_fields)
        )
        return bool(
            {"windows_auth_failures", "windows_privilege_events"} & use_cases
            or auth_windows_fields & all_populated_fields
            or windows_security_like
            or "xmlwineventlog" in st_joined
            or any(tok in st_joined for tok in ("wineventlog:security", "xmlwineventlog:security"))
        )
    if intent in {
        "apache_access_top_ips",
        "apache_suspicious_activity",
        "apache_404_spike",
        "apache_404_scanning",
        "apache_suspicious_user_agents",
        "apache_sensitive_path_probing",
    }:
        return bool(
            {"apache_access_top_ips", "apache_404_spike", "web_scanning"} & use_cases
            or web_fields & all_populated_fields
            or any(tok in st_joined for tok in ("access_combined", "apache", "nginx"))
        )
    if intent == "aws_cloudtrail_activity":
        return bool(
            {"aws_cloudtrail_activity", "cloud_api_activity"} & use_cases
            or {"eventSource", "eventName", "sourceIPAddress"} & all_populated_fields
            or "cloudtrail" in st_joined
        )
    if intent == "aws_vpc_flow_activity":
        return bool(
            ({"network_flow", "aws_vpc_flow_activity"} & use_cases and "vpcflow" in st_joined)
            or ("vpcflow" in st_joined)
            or {"src_ip", "dest_ip", "dest_port", "action"} <= all_populated_fields
        )
    if intent == "aad_signin_activity":
        return bool(
            {"aad_signin_activity"} & use_cases
            or "aad:signin" in st_joined
            or {"userPrincipalName", "ipAddress", "appDisplayName"} <= all_populated_fields
        )
    if intent == "o365_management_activity":
        return bool(
            {"o365_management_activity"} & use_cases
            or "o365:management" in st_joined
            or {"UserId", "Operation", "Workload", "ClientIP"} <= all_populated_fields
        )
    if intent in {"windows_process_activity", "windows_sysmon_network_activity", "windows_sysmon_dns_activity", "windows_process_audit_activity"}:
        return bool(
            {"windows_process_creation", "windows_process_activity", "network_connection_triage", "lateral_movement_hunt"} & use_cases
            or {"Image", "CommandLine", "DestinationIp", "QueryName", "Computer", "EventCode", "EventID", "New_Process_Name", "Process_Command_Line"} & all_populated_fields
            or any(tok in st_joined for tok in ("xmlwineventlog", "sysmon"))
        )
    if intent == "windows_privilege_assigned_activity":
        return bool(
            {"windows_privilege_events", "windows_auth_failures"} & use_cases
            or {"PrivilegeList", "SubjectUserName"} & all_populated_fields
            or "xmlwineventlog" in st_joined
        )
    return True


INTENT_FALLBACK_SOURCETYPES: dict[str, tuple[str, ...]] = {
    "linux_auth_failures": ("auth.log", "linux_secure", "secure"),
    "linux_successful_logins": ("auth.log", "linux_secure", "secure"),
    "linux_privilege_escalation": ("auth.log", "linux_secure", "linux_audit", "auditd"),
    "linux_privilege_escalation_activity": ("auth.log", "linux_secure", "linux_audit", "auditd"),
    "linux_audit_activity": ("auditd", "linux_audit"),
    "windows_auth_failures": ("xmlwineventlog:security", "xmlwineventlog", "XmlWinEventLog", "WinEventLog"),
    "windows_successful_logons": ("xmlwineventlog:security", "xmlwineventlog", "XmlWinEventLog", "WinEventLog"),
    "windows_process_activity": ("xmlwineventlog", "XmlWinEventLog"),
    "windows_process_audit_activity": ("xmlwineventlog:security", "xmlwineventlog", "XmlWinEventLog"),
    "windows_privilege_assigned_activity": ("xmlwineventlog:security", "xmlwineventlog", "XmlWinEventLog"),
    "windows_sysmon_network_activity": ("xmlwineventlog", "XmlWinEventLog"),
    "windows_sysmon_dns_activity": ("xmlwineventlog", "XmlWinEventLog"),
    "windows_credential_access_activity": ("xmlwineventlog:security", "xmlwineventlog", "XmlWinEventLog"),
    "apache_access_top_ips": ("access_combined", "apache:access"),
    "apache_suspicious_activity": ("access_combined", "apache:access"),
    "apache_404_spike": ("access_combined", "apache:access"),
    "apache_404_scanning": ("access_combined", "apache:access"),
    "apache_suspicious_user_agents": ("access_combined", "apache:access"),
    "apache_sensitive_path_probing": ("access_combined", "apache:access"),
    "aws_cloudtrail_activity": ("aws:cloudtrail",),
    "aws_vpc_flow_activity": ("aws:cloudwatchlogs:vpcflow",),
    "aad_signin_activity": ("ms:aad:signin",),
    "o365_management_activity": ("o365:management:activity",),
}


def _lookup_sourcetype_indexes(st_to_indexes: dict[str, Any], sourcetype: str) -> list[str]:
    indexes = st_to_indexes.get(sourcetype)
    if not indexes:
        indexes = st_to_indexes.get(str(sourcetype or "").lower())
    if not indexes:
        key_l = str(sourcetype or "").lower()
        for key, idxs in st_to_indexes.items():
            if str(key).lower() == key_l:
                indexes = idxs
                break
    if not isinstance(indexes, list):
        return []
    return [str(item).strip() for item in indexes if str(item).strip()]


def _fallback_domains_from_profile(
    profile: dict[str, Any],
    intent: str,
    question: str,
    *,
    max_domains: int = 4,
) -> list[dict[str, Any]]:
    """When field-inventory scoring yields no domains, fall back to sourcetype_to_indexes."""
    st_to_indexes = profile.get("sourcetype_to_indexes", {})
    if not isinstance(st_to_indexes, dict) or not st_to_indexes:
        return []

    semantics = profile.get("sourcetype_semantics", {}) if isinstance(profile.get("sourcetype_semantics"), dict) else {}
    indexes = profile.get("indexes", [])
    if not isinstance(indexes, list):
        indexes = []

    target_use_cases = _intent_use_cases(intent, question)
    preferred_sourcetypes: list[str] = []
    seen_st: set[str] = set()

    for st in INTENT_FALLBACK_SOURCETYPES.get(intent, ()):
        key = st.lower()
        if key not in seen_st:
            preferred_sourcetypes.append(st)
            seen_st.add(key)

    for st, sem in sorted(semantics.items(), key=lambda item: str(item[0])):
        if not isinstance(sem, dict):
            continue
        use_cases = {str(item).strip() for item in sem.get("use_cases", []) if str(item).strip()}
        if use_cases & target_use_cases:
            key = str(st).lower()
            if key not in seen_st:
                preferred_sourcetypes.append(str(st))
                seen_st.add(key)

    seen_indexes: set[str] = set()
    domains: list[dict[str, Any]] = []
    for st in preferred_sourcetypes:
        for idx in _lookup_sourcetype_indexes(st_to_indexes, st):
            if idx in seen_indexes:
                continue
            index_row = next(
                (row for row in indexes if isinstance(row, dict) and str(row.get("index", "")).strip() == idx),
                None,
            )
            sourcetypes = [str(item).strip() for item in (index_row or {}).get("sourcetypes", []) if str(item).strip()]
            if not sourcetypes:
                sourcetypes = [st]
            elif st not in sourcetypes and not any(str(item).lower() == st.lower() for item in sourcetypes):
                sourcetypes = [st] + sourcetypes
            styles = _domain_styles(idx, sourcetypes, semantics)
            matched = set()
            for candidate_st in sourcetypes:
                sem = semantics.get(candidate_st, {}) if isinstance(semantics, dict) else {}
                use_cases = {str(item).strip() for item in sem.get("use_cases", []) if str(item).strip()} if isinstance(sem, dict) else set()
                matched.update(use_cases & target_use_cases)
            domains.append(
                {
                    "index": idx,
                    "sourcetypes": sourcetypes,
                    "styles": sorted(styles),
                    "matched_use_cases": sorted(matched),
                    "score": 0,
                    "source": "profile_fallback",
                }
            )
            seen_indexes.add(idx)
            if len(domains) >= max(1, max_domains):
                return domains
    return domains


def _domain_embedding_index_scores(question: str, *, profile: dict[str, Any] | None = None) -> dict[str, float]:
    """Best-effort index-level embedding retrieval scores for `question`.

    Enriches the retrieval query with the optional edge-model classifier's
    structured hint (platform/activity/data_category/entities/time_hint) when
    enabled. Any failure anywhere in this chain (edge LLM disabled/unreachable,
    no domain embedding index built yet, embedder unreachable) degrades to an
    empty dict, so `resolve_authoritative_domains_for_question` falls back to
    pure keyword scoring exactly as before this feature existed.
    """
    try:
        from domain_embedding_retrieval import domain_embedding_enabled, index_level_scores, retrieve_domain_scores

        if not domain_embedding_enabled():
            return {}
        query_hint = ""
        try:
            from runtime_config import get_edge_llm_enabled

            if get_edge_llm_enabled():
                from edge_question_classifier import question_query_hint

                query_hint = question_query_hint(question)
        except Exception:
            query_hint = ""
        domain_scores = retrieve_domain_scores(question, query_hint=query_hint, profile=profile)
        return index_level_scores(domain_scores) if domain_scores else {}
    except Exception:
        return {}


def resolve_authoritative_domains_for_question(
    question: str,
    intent: str,
    *,
    profile_path: str | Path = PROFILE_PATH_DEFAULT,
    max_domains: int = 4,
) -> list[dict[str, Any]]:
    intent = canonicalize_intent(intent, question)
    profile = attach_semantics(load_environment_profile(profile_path))
    indexes = profile.get("indexes", [])
    semantics = profile.get("sourcetype_semantics", {}) if isinstance(profile.get("sourcetype_semantics"), dict) else {}
    field_inventory = profile.get("sourcetype_field_inventory", {}) if isinstance(profile.get("sourcetype_field_inventory"), dict) else {}
    index_sourcetype_inventory = (
        profile.get("index_sourcetype_field_inventory", {})
        if isinstance(profile.get("index_sourcetype_field_inventory"), dict)
        else {}
    )
    if not isinstance(indexes, list) or not indexes:
        return []

    from question_intelligence import extract_explicit_dataset_locks
    locks = extract_explicit_dataset_locks(question)
    locked_indexes = locks.get("indexes", [])
    locked_sourcetypes = locks.get("sourcetypes", [])
    has_locks = bool(locked_indexes or locked_sourcetypes)

    def matches_lock(value: str, patterns: list[str]) -> bool:
        # Profile hints cannot change a literal identity (including its case).
        # A user wildcard filters observed profile identities, not authorization.
        return not patterns or any(re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), value)
                                   for pattern in patterns)

    tokens = _question_tokens(question)
    target_use_cases = _intent_use_cases(intent, question)
    explicit_internal = any(tok in str(question or "").lower() for tok in ("_audit", "_internal", "splunk internal"))
    embed_index_scores = _domain_embedding_index_scores(question, profile=profile)

    scored: list[tuple[int, dict[str, Any]]] = []
    for row in indexes:
        if not isinstance(row, dict):
            continue
        idx = str(row.get("index", "")).strip()
        sourcetypes = [str(st).strip() for st in row.get("sourcetypes", []) if str(st).strip()]
        if not idx or not sourcetypes or not matches_lock(idx, locked_indexes):
            continue
        sourcetypes = [st for st in sourcetypes if matches_lock(st, locked_sourcetypes)]
        if not sourcetypes:
            continue
        if not has_locks and not _domain_supports_intent(intent, idx, sourcetypes, semantics, field_inventory, index_sourcetype_inventory):
            continue

        score = 0
        idx_l = idx.lower()
        styles = _domain_styles(idx, sourcetypes, semantics)
        matched_use_cases: set[str] = set()
        for st in sourcetypes:
            sem = semantics.get(st, {}) if isinstance(semantics, dict) else {}
            use_cases = {str(item).strip() for item in sem.get("use_cases", []) if str(item).strip()} if isinstance(sem, dict) else set()
            matched_use_cases.update(use_cases & target_use_cases)
            score += 8 * len(use_cases & target_use_cases)
            desc = str(sem.get("description", "")).lower() if isinstance(sem, dict) else ""
            for token in tokens:
                if token == idx_l:
                    score += 6
                if token in str(st).lower():
                    score += 4
                if token in desc:
                    score += 2
        if idx_l in tokens:
            score += 6
        if idx_l.startswith("_") and not explicit_internal:
            score -= 6
        embed_score = embed_index_scores.get(idx_l, 0.0)
        if embed_score > 0:
            # Additive, bounded bonus: strong semantic similarity (>=0.8 cosine)
            # can contribute up to +8, matching the weight of a full use-case
            # match above. This lets embedding retrieval rescue domains a
            # question phrases in vocabulary the keyword lists never anticipated,
            # without letting it override a solid keyword match on its own.
            score += round(embed_score * 8)
        ranked_sourcetypes = _rank_domain_sourcetypes(
            index_name=idx,
            sourcetypes=sourcetypes,
            intent=intent,
            question=question,
            semantics=semantics,
            field_inventory=field_inventory,
            index_sourcetype_inventory=index_sourcetype_inventory,
        )
        scored.append(
            (
                score,
                {
                    "index": idx,
                    "sourcetypes": ranked_sourcetypes,
                    "styles": sorted(styles),
                    "matched_use_cases": sorted(matched_use_cases),
                    "score": score,
                },
            )
        )

    preferred_order = _preferred_index_order(intent, question)
    scored.sort(
        key=lambda item: (
            _index_priority_bucket(str(item[1].get("index", "")).strip(), item[1], preferred_order),
            -item[0],
            str(item[1].get("index", "")).strip(),
        )
    )
    positive = [(score, row) for score, row in scored if score > 0]
    pool = positive if positive else scored
    chosen: list[dict[str, Any]] = []
    if preferred_order:
        used_indexes: set[str] = set()
        for bucket_idx in range(len(preferred_order)):
            for _score, row in pool:
                idx = str(row.get("index", "")).strip()
                if idx in used_indexes:
                    continue
                bucket, _tie = _index_priority_bucket(idx, row, preferred_order)
                if bucket == bucket_idx:
                    chosen.append(row)
                    used_indexes.add(idx)
                    break
        for _score, row in pool:
            idx = str(row.get("index", "")).strip()
            if idx in used_indexes:
                continue
            chosen.append(row)
            used_indexes.add(idx)
        chosen = chosen[: max(1, max_domains)]
    else:
        chosen = [row for score, row in positive][: max(1, max_domains)]
        if not chosen:
            chosen = [row for _score, row in scored[: max(1, max_domains)]]
    if not chosen and not has_locks:
        chosen = _fallback_domains_from_profile(profile, intent, question, max_domains=max_domains)
    return chosen


def _format_sourcetype_term(value: str) -> str:
    token = str(value or "").strip()
    if not token:
        return ""
    if re.fullmatch(r"[A-Za-z0-9_:.+-]+", token):
        return f"sourcetype={token}"
    return f'sourcetype="{token}"'


def _select_domain_by_style(domains: list[dict[str, Any]], style: str) -> dict[str, Any] | None:
    for domain in domains:
        styles = domain.get("styles", [])
        if isinstance(styles, list) and style in styles:
            return domain
    return None


def _select_domains_by_style(domains: list[dict[str, Any]], style: str) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for domain in domains:
        styles = domain.get("styles", [])
        if isinstance(styles, list) and style in styles:
            selected.append(domain)
    return selected


def _domain_style_set(domain: dict[str, Any]) -> set[str]:
    styles = domain.get("styles", [])
    if not isinstance(styles, list):
        return set()
    return {str(item).strip().lower() for item in styles if str(item).strip()}


def _is_windows_only_domain(domain: dict[str, Any]) -> bool:
    styles = _domain_style_set(domain)
    return "windows" in styles and "linux" not in styles


def _is_linux_only_domain(domain: dict[str, Any]) -> bool:
    styles = _domain_style_set(domain)
    return "linux" in styles and "windows" not in styles


def _has_windows_only_domain(domains: list[dict[str, Any]]) -> bool:
    return any(_is_windows_only_domain(domain) for domain in domains)


def _has_linux_only_domain(domains: list[dict[str, Any]]) -> bool:
    for domain in domains:
        styles = _domain_style_set(domain)
        if "linux" in styles and "windows" not in styles:
            return True
    return False


def _question_requests_cross_platform_auth(question: str) -> bool:
    from question_intelligence import infer_question_dimensions

    platforms = set(infer_question_dimensions(question).get("platforms", []))
    return "linux" in platforms and "windows" in platforms


def _question_is_bare_failed_logons_phrasing(question: str) -> bool:
    q = str(question or "").strip().lower()
    if any(tok in q for tok in ("show ", "list ", "across", "linux and windows", "windows and linux")):
        return False
    return "failed logon" in q or "failed logons" in q


def _question_implies_windows_auth(question: str) -> bool:
    q = str(question or "").strip().lower()
    return any(
        tok in q
        for tok in (
            "windows",
            "wineventlog",
            "xmlwineventlog",
            "4625",
            "4624",
            "eventcode",
            "event code",
            "event id",
            "sysmon",
        )
    )


def _is_sysmon_only_domain(domain: dict[str, Any]) -> bool:
    idx = str(domain.get("index", "")).strip().lower()
    if "sysmon" in idx:
        return True
    sourcetypes = [str(st).strip().lower() for st in domain.get("sourcetypes", []) if str(st).strip()]
    return bool(sourcetypes) and all("sysmon" in st or st == "xmlwineventlog" for st in sourcetypes)


def _has_windows_auth_domain(domains: list[dict[str, Any]]) -> bool:
    for domain in domains:
        if not _is_windows_only_domain(domain):
            continue
        if _is_sysmon_only_domain(domain):
            continue
        return True
    return False


def _should_strip_cross_platform_windows_append(domains: list[dict[str, Any]], *, question: str = "") -> bool:
    """Strip generic Windows append branches when the question targets Linux auth only."""
    if _question_requests_cross_platform_auth(question):
        return False
    if _question_implies_windows_auth(question):
        return False
    if _has_windows_auth_domain(domains):
        return False
    primary_idx = str((domains[0] if domains else {}).get("index", "")).strip().lower()
    if primary_idx == "linux" and _question_is_bare_failed_logons_phrasing(question):
        return True
    if _has_linux_only_domain(domains) and not domains[1:]:
        return True
    return False


def profile_auth_routing_intent(
    question: str,
    *,
    profile_path: str | Path = PROFILE_PATH_DEFAULT,
) -> str | None:
    """Pick auth intent from environment profile when the question is platform-agnostic."""
    from question_intelligence import infer_question_dimensions

    dims = infer_question_dimensions(question)
    platforms = set(dims.get("platforms", []))
    activities = set(dims.get("activities", []))
    if platforms != {"cross_domain"}:
        return None
    if "auth_failure" in activities:
        candidate_intent = "failed_login_activity"
        fallback_linux = "linux_auth_failures"
        fallback_windows = "windows_auth_failures"
    elif "auth_success" in activities:
        candidate_intent = "successful_login_activity"
        fallback_linux = "linux_successful_logins"
        fallback_windows = "windows_successful_logons"
    else:
        return None

    profile = load_environment_profile(profile_path)
    if not profile:
        return None

    domains = resolve_authoritative_domains_for_question(
        question,
        candidate_intent,
        profile_path=profile_path,
        max_domains=4,
    )
    if not domains:
        return None

    has_linux_only = _has_linux_only_domain(domains)
    has_windows_only = _has_windows_only_domain(domains)
    if has_linux_only and not has_windows_only:
        return fallback_linux
    if has_windows_only and not has_linux_only:
        return fallback_windows
    if has_linux_only and has_windows_only:
        primary_idx = str((domains[0] if domains else {}).get("index", "")).strip().lower()
        if (
            primary_idx == "linux"
            and _question_is_bare_failed_logons_phrasing(question)
            and not _question_implies_windows_auth(question)
        ):
            return fallback_linux
        if _question_implies_windows_auth(question):
            for domain in domains:
                if _is_windows_only_domain(domain):
                    return fallback_windows
        return candidate_intent
    return None


def _index_clause_for_domains(domains: list[dict[str, Any]]) -> str:
    indexes: list[str] = []
    for domain in domains:
        index_name = str(domain.get("index", "")).strip()
        if index_name and index_name not in indexes:
            indexes.append(index_name)
    if not indexes:
        return ""
    if len(indexes) == 1:
        return f"index={indexes[0]}"
    return "(" + " OR ".join(f"index={idx}" for idx in indexes) + ")"


def _platform_sourcetype_clause(domain: dict[str, Any], platform: str, semantics: dict[str, Any]) -> str:
    """Build a sourcetype OR-clause filtered to one platform (linux or windows)."""
    sourcetypes = [str(item).strip() for item in domain.get("sourcetypes", []) if str(item).strip()]
    platform_l = str(platform or "").strip().lower()
    selected: list[str] = []
    for st in sourcetypes:
        sem = semantics.get(st, {}) if isinstance(semantics, dict) else {}
        use_cases = {str(item).strip() for item in sem.get("use_cases", []) if str(item).strip()} if isinstance(sem, dict) else set()
        styles = _sourcetype_styles(st, sem)
        st_l = st.lower()
        if platform_l == "linux":
            linux_match = (
                {"linux_auth_failures", "linux_privilege_escalation", "linux_audit_activity"} & use_cases
                or "linux" in styles
                or any(tok in st_l for tok in ("auth.log", "linux_secure", "auditd", "linux_audit"))
                or (any(tok in st_l for tok in ("auth", "secure", "audit")) and "wineventlog" not in st_l and "sysmon" not in st_l)
            )
            if linux_match:
                selected.append(st)
        elif platform_l == "windows":
            windows_match = (
                {"windows_auth_failures", "windows_privilege_events", "windows_process_creation"} & use_cases
                or "windows" in styles
                or any(tok in st_l for tok in ("xmlwineventlog", "wineventlog", "sysmon"))
            )
            if windows_match:
                selected.append(st)
    if not selected:
        return ""
    terms = [_format_sourcetype_term(st) for st in selected[:4] if _format_sourcetype_term(st)]
    return "(" + " OR ".join(terms) + ")" if terms else ""


def _auth_sourcetype_clause(domain: dict[str, Any], semantics: dict[str, Any]) -> str:
    """Legacy combined auth clause — prefer _platform_sourcetype_clause for cross-platform queries."""
    linux_clause = _platform_sourcetype_clause(domain, "linux", semantics)
    windows_clause = _platform_sourcetype_clause(domain, "windows", semantics)
    parts = [part for part in (linux_clause, windows_clause) if part]
    if not parts:
        sourcetypes = [str(item).strip() for item in domain.get("sourcetypes", []) if str(item).strip()]
        terms = [_format_sourcetype_term(st) for st in sourcetypes[:2] if _format_sourcetype_term(st)]
        return "(" + " OR ".join(terms) + ")" if terms else ""
    if len(parts) == 1:
        return parts[0]
    inner = " OR ".join(part.strip("()") for part in parts)
    return f"({inner})"


def _rewrite_cross_platform_auth_branches(
    rendered: str,
    *,
    intent: str,
    linux_index: str,
    windows_index: str,
    linux_clause: str,
    windows_clause: str,
) -> str:
    """Rewrite Linux vs Windows branches independently in cross-platform auth queries."""
    if str(intent or "").strip() not in {"failed_login_activity", "successful_login_activity"}:
        return rendered

    if linux_clause and any(path in rendered.lower() for path in ("/var/log/auth.log", "/var/log/secure")):
        rendered = re.sub(
            r"\(source=\"/var/log/auth\.log\" OR source=\"/var/log/secure\"\)",
            linux_clause,
            rendered,
            flags=re.IGNORECASE,
        )
        rendered = re.sub(r"source=\"/var/log/auth\.log\"", linux_clause, rendered, flags=re.IGNORECASE)
        rendered = re.sub(r"source=\"/var/log/secure\"", linux_clause, rendered, flags=re.IGNORECASE)

    if linux_index:
        rendered = re.sub(r"\bindex=linux\b", f"index={linux_index}", rendered, flags=re.IGNORECASE)

    def _rewrite_append_block(match: re.Match[str]) -> str:
        inner = match.group(1)
        if windows_index:
            inner = re.sub(
                r"\(index=windows(?:\s+OR\s+index=windows_sysmon)?(?:\s+OR\s+index=winnetmon)?\)",
                f"index={windows_index}",
                inner,
                flags=re.IGNORECASE,
            )
            inner = re.sub(r"\bindex=windows_sysmon\b", f"index={windows_index}", inner, flags=re.IGNORECASE)
            inner = re.sub(r"\bindex=windows\b", f"index={windows_index}", inner, flags=re.IGNORECASE)
            inner = re.sub(r"\bindex=winnetmon\b", f"index={windows_index}", inner, flags=re.IGNORECASE)
        if windows_clause and re.search(r"\bsourcetype=XmlWinEventLog\b", inner, flags=re.IGNORECASE):
            inner = re.sub(r"\bsourcetype=XmlWinEventLog\b", windows_clause, inner, count=1, flags=re.IGNORECASE)
        elif windows_clause and re.search(r"(EventCode=462[45]|EventID=462[45])", inner, flags=re.IGNORECASE):
            if not re.search(r"\bsourcetype=", inner, flags=re.IGNORECASE):
                inner = re.sub(r"^\s*", f"{windows_clause} ", inner, count=1)
        return f"| append [ search {inner.strip()} ]"

    rendered = re.sub(
        r"\|\s*append\s*\[\s*search\s+(.*?)\s*\]",
        _rewrite_append_block,
        rendered,
        flags=re.IGNORECASE | re.DOTALL,
    )

    if windows_clause and re.search(r"\bsourcetype=XmlWinEventLog\b", rendered, flags=re.IGNORECASE):
        rendered = re.sub(r"\bsourcetype=XmlWinEventLog\b", windows_clause, rendered, count=1, flags=re.IGNORECASE)

    return rendered


def _preferred_sourcetype_for_intent(intent: str, domain: dict[str, Any]) -> str:
    sourcetypes = [str(item).strip() for item in domain.get("sourcetypes", []) if str(item).strip()]
    lowered = [(st, st.lower()) for st in sourcetypes]
    if intent == "linux_audit_activity":
        for st, st_l in lowered:
            if "auditd" in st_l or "linux_audit" in st_l:
                return st
    if intent == "aad_signin_activity":
        for st, st_l in lowered:
            if "aad" in st_l and "signin" in st_l:
                return st
        return ""
    if intent == "o365_management_activity":
        for st, st_l in lowered:
            if "o365" in st_l and "management" in st_l:
                return st
        return ""
    if intent == "aws_cloudtrail_activity":
        for st, st_l in lowered:
            if "cloudtrail" in st_l:
                return st
        return ""
    if intent == "aws_vpc_flow_activity":
        for st, st_l in lowered:
            if "vpcflow" in st_l:
                return st
        return ""
    return ""


def _sourcetype_styles(st: str, sem: dict[str, Any]) -> set[str]:
    styles: set[str] = set()
    st_l = str(st or "").lower()
    use_cases = {str(item).strip() for item in sem.get("use_cases", []) if str(item).strip()} if isinstance(sem, dict) else set()
    for use_case in use_cases:
        if use_case.startswith("linux_"):
            styles.add("linux")
        elif use_case.startswith("windows_"):
            styles.add("windows")
        elif use_case.startswith("apache_") or use_case in {"web_scanning"}:
            styles.add("web")
    if any(tok in st_l for tok in ("auth", "secure", "auditd", "linux_audit", "sudo", "su")):
        styles.add("linux")
    if any(tok in st_l for tok in ("xmlwineventlog", "wineventlog", "sysmon")):
        styles.add("windows")
    if any(tok in st_l for tok in ("access_combined", "apache", "nginx", "http")):
        styles.add("web")
    return styles


def _rank_domain_sourcetypes(
    *,
    index_name: str,
    sourcetypes: list[str],
    intent: str,
    question: str,
    semantics: dict[str, Any],
    field_inventory: dict[str, Any],
    index_sourcetype_inventory: dict[str, Any],
) -> list[str]:
    tokens = _question_tokens(question)
    target_use_cases = _intent_use_cases(intent, question)
    target_styles = _intent_style_targets(intent, question)
    ranked: list[tuple[int, int, str]] = []
    for pos, st in enumerate(sourcetypes):
        sem = semantics.get(st, {}) if isinstance(semantics, dict) else {}
        use_cases = {str(item).strip() for item in sem.get("use_cases", []) if str(item).strip()} if isinstance(sem, dict) else set()
        desc = str(sem.get("description", "")).lower() if isinstance(sem, dict) else ""
        styles = _sourcetype_styles(st, sem)
        field_meta = _domain_field_meta(
            index_name=index_name,
            sourcetype=st,
            field_inventory=field_inventory,
            index_sourcetype_inventory=index_sourcetype_inventory,
        )
        populated_fields = _field_inventory_populated_names(field_meta)
        populated_fields_l = {field.casefold() for field in populated_fields}
        st_l = st.lower()
        score = 0
        score += 18 * len(use_cases & target_use_cases)
        score += 8 * len(styles & target_styles)
        if target_styles and styles and not (styles & target_styles):
            score -= 6
        if any(token == st_l or token in st_l for token in tokens):
            score += 10
        score += 2 * sum(1 for token in tokens if token in desc)
        score += 12 * len(tokens & populated_fields_l)
        if "linux_auth_failures" in target_use_cases and {"user", "uid", "acct", "rhost", "src_ip", "addr"} & populated_fields:
            score += 5
        if "windows_auth_failures" in target_use_cases and {"TargetUserName", "SubjectUserName", "IpAddress", "Source_Network_Address"} & populated_fields:
            score += 5
        if any(use_case.startswith("apache_") for use_case in target_use_cases) and {"clientip", "src", "status", "uri", "uri_path"} & populated_fields:
            score += 5
        ranked.append((score, -pos, st))
    ranked.sort(reverse=True)
    return [st for _score, _pos, st in ranked]


def apply_environment_query_constraints(
    question: str,
    intent: str,
    query: str,
    *,
    profile_path: str | Path = PROFILE_PATH_DEFAULT,
) -> str:
    rendered = str(query or "").strip()
    if not rendered:
        return rendered
    original_indexes = re.findall(
        r"\bindex\s*=\s*([A-Za-z0-9_.*:-]+)", rendered, re.IGNORECASE
    )
    original_generic_index = bool(original_indexes) and all(
        value.casefold() in {
            "linux", "windows", "windows_sysmon", "winnetmon", "main",
            "botsv3", "soc_windows",
        }
        for value in original_indexes
    )
    intent = canonicalize_intent(intent, question)

    profile = attach_semantics(load_environment_profile(profile_path))
    rendered = normalize_query_sourcetype_identities(rendered, profile)
    # An explicit dataset pair already owns its population. Domain similarity
    # must not replace it with a template's union or attached-document indexes.
    # Conflicting model proposals remain visible to the independent validator.
    from question_intelligence import extract_explicit_dataset_locks
    locks = extract_explicit_dataset_locks(question)
    if locks.get("indexes") and locks.get("sourcetypes"):
        return rendered
    semantics = profile.get("sourcetype_semantics", {}) if isinstance(profile.get("sourcetype_semantics"), dict) else {}
    domains = resolve_authoritative_domains_for_question(question, intent, profile_path=profile_path, max_domains=4)
    if not domains:
        domains = _fallback_domains_from_profile(profile, intent, question, max_domains=4)
    if not domains:
        return rendered

    primary = domains[0]
    cross_platform_auth = str(intent or "").strip() in {"failed_login_activity", "successful_login_activity"} and _question_requests_cross_platform_auth(question)
    has_windows_auth = _has_windows_auth_domain(domains)
    windows_capable = has_windows_auth or (
        cross_platform_auth and _select_domain_by_style(domains, "windows") is not None
    )
    strip_windows_append = _should_strip_cross_platform_windows_append(domains, question=question)
    linux_domain = _select_domain_by_style(domains, "linux")
    windows_domain = _select_domain_by_style(domains, "windows") if windows_capable else None
    web_domain = _select_domain_by_style(domains, "web")
    linux_domains = _select_domains_by_style(domains, "linux")
    windows_domains = _select_domains_by_style(domains, "windows") if windows_capable else []
    web_domains = _select_domains_by_style(domains, "web")
    active_domain = primary
    if str(intent or "").startswith("linux_"):
        active_domain = linux_domain or primary
    elif str(intent or "").startswith("windows_"):
        active_domain = windows_domain or primary
    elif str(intent or "").startswith("apache_"):
        active_domain = web_domain or primary

    active_index = str((active_domain or {}).get("index", "")).strip()
    linux_bound_intent = str(intent or "").strip().startswith("linux_") or str(intent or "").strip() in {"failed_login_activity", "successful_login_activity"}
    linux_index = str(((linux_domain or {}) if linux_bound_intent else (linux_domain or active_domain or {})).get("index", "")).strip()
    windows_index = str((windows_domain or {}).get("index", "")).strip()
    linux_index_clause = _index_clause_for_domains(linux_domains if linux_domains else ([linux_domain] if linux_domain else []))
    windows_index_clause = _index_clause_for_domains(windows_domains if windows_domains else ([windows_domain] if windows_domain else []))
    web_index_clause = _index_clause_for_domains(web_domains if web_domains else ([web_domain] if web_domain else []))
    linux_auth_domain = (linux_domain or {}) if linux_bound_intent else (linux_domain or active_domain or {})
    linux_clause = _platform_sourcetype_clause(linux_auth_domain, "linux", semantics)
    windows_clause = _platform_sourcetype_clause(windows_domain or {}, "windows", semantics) if windows_domain else ""
    sourcetype_clause = linux_clause or _auth_sourcetype_clause(active_domain or {}, semantics)
    web_sourcetypes = [str(item).strip() for item in (web_domain or active_domain or {}).get("sourcetypes", []) if str(item).strip()]
    web_access = next((st for st in web_sourcetypes if any(tok in st.lower() for tok in ("access_combined", "apache:access", "nginx"))), "")
    web_error = next((st for st in web_sourcetypes if any(tok in st.lower() for tok in ("apache:error", "apache_error", "error"))), "")
    preferred_sourcetype = _preferred_sourcetype_for_intent(str(intent or "").strip(), active_domain or {})

    if linux_index and not str(intent or "").startswith("apache_"):
        rendered = re.sub(r"\bindex=linux\b", f"index={linux_index}", rendered, flags=re.IGNORECASE)
    if active_index:
        rendered = re.sub(r"\(index=main OR index=main\)", f"index={active_index}", rendered, flags=re.IGNORECASE)
        rendered = re.sub(r"\bindex=main\b", f"index={active_index}", rendered, flags=re.IGNORECASE)
    windows_intent = str(intent or "").strip().startswith("windows_")
    if windows_index_clause and (windows_capable or windows_intent):
        rendered = re.sub(
            r"\(index=windows(?:\s+OR\s+index=windows_sysmon)?(?:\s+OR\s+index=botsv3)?(?:\s+OR\s+index=soc_windows)?(?:\s+OR\s+index=winnetmon)?\)",
            windows_index_clause,
            rendered,
            flags=re.IGNORECASE,
        )
        rendered = re.sub(
            r"\(index=windows(?:\s+OR\s+index=windows_sysmon)?(?:\s+OR\s+index=winnetmon)?\)",
            windows_index_clause,
            rendered,
            flags=re.IGNORECASE,
        )
        rendered = re.sub(r"\bindex=windows_sysmon\b", windows_index_clause, rendered, flags=re.IGNORECASE)
        rendered = re.sub(r"\bindex=windows\b", windows_index_clause, rendered, flags=re.IGNORECASE)
        rendered = re.sub(r"\bindex=winnetmon\b", windows_index_clause, rendered, flags=re.IGNORECASE)
    elif windows_intent and windows_index:
        rendered = re.sub(
            r"\(index=windows(?:\s+OR\s+index=windows_sysmon)?(?:\s+OR\s+index=botsv3)?(?:\s+OR\s+index=soc_windows)?(?:\s+OR\s+index=winnetmon)?\)",
            f"index={windows_index}",
            rendered,
            flags=re.IGNORECASE,
        )
        rendered = re.sub(
            r"\(index=windows(?:\s+OR\s+index=windows_sysmon)?(?:\s+OR\s+index=winnetmon)?\)",
            f"index={windows_index}",
            rendered,
            flags=re.IGNORECASE,
        )
        rendered = re.sub(r"\bindex=windows_sysmon\b", f"index={windows_index}", rendered, flags=re.IGNORECASE)
        rendered = re.sub(r"\bindex=windows\b", f"index={windows_index}", rendered, flags=re.IGNORECASE)
        rendered = re.sub(r"\bindex=winnetmon\b", f"index={windows_index}", rendered, flags=re.IGNORECASE)
    elif str(intent or "").strip() in {"failed_login_activity", "successful_login_activity"} and strip_windows_append:
        rendered = re.sub(
            r"\|\s*append\s*\[\s*search\s+\(index=windows(?:\s+OR\s+index=windows_sysmon)?(?:\s+OR\s+index=winnetmon)?\).*?\]\s*",
            " ",
            rendered,
            flags=re.IGNORECASE,
        )
        rendered = re.sub(r"\|\s*append\s*\[\s*search\s+index=windows.*?\]\s*", " ", rendered, flags=re.IGNORECASE)
        rendered = re.sub(
            r"\s+OR\s+\(\(index=windows(?:\s+OR\s+index=windows_sysmon)?(?:\s+OR\s+index=winnetmon)?\)\s+sourcetype=XmlWinEventLog\s+\((?:EventCode=4625|EventID=4625|\"An account failed to log on\"|EventCode=4624|EventID=4624|\"An account was successfully logged on\")[^)]*\)\)\s*",
            " ",
            rendered,
            flags=re.IGNORECASE,
        )
        rendered = re.sub(
            r"\|\s*append\s*\[\s*search\s+[^\]]*(EventCode=4625|EventID=4625|An account failed to log on|EventCode=4624|EventID=4624|An account was successfully logged on)[^\]]*\]\s*",
            " ",
            rendered,
            flags=re.IGNORECASE,
        )
        rendered = re.sub(
            r"\|\s*append\s*\[\s*search\s+(?:\([^)]+\)\s+OR\s+)*\([^)]*(?:EventCode=4625|EventID=4625|EventCode=4624|EventID=4624)[^)]*\)[^\]]*\]\s*",
            " ",
            rendered,
            flags=re.IGNORECASE,
        )

    if str(intent or "").strip() in {"failed_login_activity", "successful_login_activity"}:
        rendered = _rewrite_cross_platform_auth_branches(
            rendered,
            intent=intent,
            linux_index=linux_index,
            windows_index=windows_index if windows_domain else "",
            linux_clause=linux_clause,
            windows_clause=windows_clause,
        )
    elif linux_clause and any(path in rendered.lower() for path in ("/var/log/auth.log", "/var/log/secure")):
        rendered = re.sub(
            r"\(source=\"/var/log/auth\.log\" OR source=\"/var/log/secure\"\)",
            linux_clause,
            rendered,
            flags=re.IGNORECASE,
        )
        rendered = re.sub(r"source=\"/var/log/auth\.log\"", linux_clause, rendered, flags=re.IGNORECASE)
        rendered = re.sub(r"source=\"/var/log/secure\"", linux_clause, rendered, flags=re.IGNORECASE)

    if windows_clause and str(intent or "").strip() not in {"failed_login_activity", "successful_login_activity"}:
        if re.search(r"\bsourcetype=XmlWinEventLog\b", rendered, flags=re.IGNORECASE):
            rendered = re.sub(r"\bsourcetype=XmlWinEventLog\b", windows_clause, rendered, count=1, flags=re.IGNORECASE)

    if web_domain and str(intent or "").startswith("apache_"):
        if web_index_clause:
            rendered = re.sub(r"\bindex=linux\b", web_index_clause, rendered, flags=re.IGNORECASE)
        if web_access:
            rendered = re.sub(r"\bsourcetype=access_combined\b", _format_sourcetype_term(web_access), rendered, flags=re.IGNORECASE)
        if web_error:
            rendered = re.sub(r"\bsourcetype=apache_error\b", _format_sourcetype_term(web_error), rendered, flags=re.IGNORECASE)

    if preferred_sourcetype:
        if str(intent or "").strip() == "linux_audit_activity":
            rendered = re.sub(r"\bsourcetype=linux_audit\b", _format_sourcetype_term(preferred_sourcetype), rendered, flags=re.IGNORECASE)
        elif str(intent or "").strip() in {"aad_signin_activity", "o365_management_activity", "aws_cloudtrail_activity", "aws_vpc_flow_activity"}:
            rendered = re.sub(r"\bsourcetype=[A-Za-z0-9_:.+-]+\b", _format_sourcetype_term(preferred_sourcetype), rendered, count=1, flags=re.IGNORECASE)

    if active_index and not any(idx in rendered for idx in (f"index={active_index}",)):
        q_indexes = extract_indexes_from_query(rendered)
        generic_only = q_indexes and all(
            idx in {"linux", "windows", "windows_sysmon", "winnetmon", "main", "botsv3", "soc_windows"}
            for idx in q_indexes
        )
        if generic_only:
            rendered = re.sub(
                r"\bindex=(linux|windows|windows_sysmon|winnetmon|main|botsv3|soc_windows)\b",
                f"index={active_index}",
                rendered,
                flags=re.IGNORECASE,
            )

    # A canonical query that names one observed sourcetype has stronger
    # dataset-pair evidence than a generic platform index selected from domain
    # similarity. Reconcile only generic template indexes, and never override
    # an index the analyst named explicitly.
    explicit_question_index = bool(re.search(
        r"\bindex\s*(?:=\s*|\s+)(?:[\"'][^\"']+[\"']|[A-Za-z0-9_.*:-]+)",
        str(question or ""),
        re.IGNORECASE,
    ))
    rendered_sourcetypes = {
        match.group(1) or match.group(2)
        for match in re.finditer(
            r"\bsourcetype\s*=\s*(?:[\"']([^\"']+)[\"']|([A-Za-z0-9_.:+-]+))",
            rendered,
            re.IGNORECASE,
        )
    }
    if not explicit_question_index and len(rendered_sourcetypes) == 1:
        requested_sourcetype = next(iter(rendered_sourcetypes))
        sourcetype_map = profile.get("sourcetype_to_indexes", {})
        matching_indexes = next((
            values for name, values in sourcetype_map.items()
            if str(name).casefold() == requested_sourcetype.casefold()
            and isinstance(values, list)
        ), []) if isinstance(sourcetype_map, dict) else []
        unique_indexes = list(dict.fromkeys(
            str(value).strip() for value in matching_indexes if str(value).strip()
        ))
        current_indexes = re.findall(
            r"\bindex\s*=\s*([A-Za-z0-9_.*:-]+)", rendered, re.IGNORECASE
        )
        if len(unique_indexes) == 1 and original_generic_index and len(set(current_indexes)) == 1:
            rendered = re.sub(
                rf"\bindex={re.escape(current_indexes[0])}\b",
                f"index={unique_indexes[0]}",
                rendered,
                flags=re.IGNORECASE,
            )

    rendered = re.sub(r"\(index=([A-Za-z0-9_:-]+)\s+OR\s+index=\1\)", r"index=\1", rendered, flags=re.IGNORECASE)

    def _collapse_uniform_index_or(match: re.Match[str]) -> str:
        indexes = re.findall(r"index=([^\s)]+)", match.group(0), flags=re.IGNORECASE)
        normalized = {idx.lower() for idx in indexes}
        if len(normalized) == 1 and indexes:
            return f"index={indexes[0]}"
        return match.group(0)

    rendered = re.sub(
        r"\(\s*(?:index=[^\s)]+\s*(?:OR\s*)?)+\s*\)",
        _collapse_uniform_index_or,
        rendered,
        count=1,
        flags=re.IGNORECASE,
    )

    rendered = re.sub(r"\s{2,}", " ", rendered).strip()
    return normalize_query_sourcetype_identities(rendered, profile)


def build_tag_context(
    question: str,
    *,
    profile_path: str | Path = PROFILE_PATH_DEFAULT,
    max_tags: int = 8,
    max_pairs_per_tag: int = 5,
    max_chars: int = 1200,
) -> str:
    profile = load_environment_profile(profile_path)
    if not profile:
        return ""
    tag_map = profile.get("tag_to_index_sourcetype", {})
    if not isinstance(tag_map, dict) or not tag_map:
        return ""

    q = (question or "").lower()
    tokens = {t for t in re.findall(r"[a-z0-9_]{3,}", q)}
    # Bias common SOC terms toward CIM/security tags.
    if any(t in q for t in ("failed", "login", "auth", "password", "credential")):
        tokens.update({"authentication", "failed", "error", "access"})
    if any(t in q for t in ("apache", "http", "web", "uri", "404")):
        tokens.update({"web", "http", "network"})
    if any(t in q for t in ("linux", "ssh", "sudo", "tty", "rhost")):
        tokens.update({"linux", "endpoint", "authentication"})
    if any(t in q for t in ("windows", "eventcode", "powershell", "security")):
        tokens.update({"windows", "endpoint", "process", "authentication"})

    scored: list[tuple[int, str, list[dict[str, str]]]] = []
    for tag, pairs in tag_map.items():
        if not isinstance(pairs, list):
            continue
        tag_text = str(tag).strip()
        if not tag_text:
            continue
        score = 0
        tl = tag_text.lower()
        for tok in tokens:
            if tok == tl:
                score += 4
            elif tok in tl or tl in tok:
                score += 2
        if tl in {"authentication", "endpoint", "network", "web", "risk"}:
            score += 1
        if score <= 0 and tokens:
            continue
        scored.append((score, tag_text, pairs))

    if not scored:
        # Fall back to a stable subset so writer still gets domain hints.
        for tag in sorted(tag_map.keys())[:max(1, max_tags)]:
            pairs = tag_map.get(tag, [])
            if isinstance(pairs, list):
                scored.append((0, str(tag), pairs))

    scored.sort(key=lambda x: x[0], reverse=True)
    chosen = scored[:max(1, max_tags)]
    lines: list[str] = []
    lines.append("[CIM_TAG_PROFILE]")
    lines.append("Prefer CIM-aligned filters (tag/eventtype) when they match the question and discovered domains.")
    for score, tag, pairs in chosen:
        if not isinstance(pairs, list):
            continue
        formatted: list[str] = []
        for pair in pairs[:max(1, max_pairs_per_tag)]:
            if not isinstance(pair, dict):
                continue
            idx = str(pair.get("index", "")).strip()
            st = str(pair.get("sourcetype", "")).strip()
            if idx and st:
                formatted.append(f"{idx}:{st}")
        if not formatted:
            continue
        if score > 0:
            lines.append(f"- tag={tag} (relevance={score}) domains={', '.join(formatted)}")
        else:
            lines.append(f"- tag={tag} domains={', '.join(formatted)}")

    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max_chars]
    return text


def suggest_domains_for_question(
    question: str,
    *,
    intent: str = "",
    profile_path: str | Path = PROFILE_PATH_DEFAULT,
    max_indexes: int = 5,
    max_sourcetypes_per_index: int = 5,
) -> list[dict[str, Any]]:
    profile = load_environment_profile(profile_path)
    if not profile:
        return []
    profile = attach_semantics(profile)
    indexes = profile.get("indexes", [])
    if not isinstance(indexes, list):
        return []

    q = (question or "").lower().strip()
    if not q:
        return []
    intent_canonical = canonicalize_intent(intent, question)
    internal_explicit = any(tok in q for tok in ("splunk internal", "_internal", "_audit", "splunk auth", "splunk platform"))
    semantics = profile.get("sourcetype_semantics", {}) if isinstance(profile.get("sourcetype_semantics"), dict) else {}
    field_inventory = profile.get("sourcetype_field_inventory", {}) if isinstance(profile.get("sourcetype_field_inventory"), dict) else {}
    index_sourcetype_inventory = (
        profile.get("index_sourcetype_field_inventory", {})
        if isinstance(profile.get("index_sourcetype_field_inventory"), dict)
        else {}
    )
    authoritative = (
        resolve_authoritative_domains_for_question(question, intent_canonical, profile_path=profile_path, max_domains=max_indexes)
        if intent_canonical
        else []
    )
    authoritative_by_index = {str(item.get("index", "")).strip(): item for item in authoritative if isinstance(item, dict)}

    hints_by_topic: list[tuple[str, tuple[str, ...]]] = [
        ("failed_login", ("failed", "login", "auth", "authentication")),
        ("apache", ("apache", "access", "http", "404", "user agent", "web")),
        ("linux", ("linux", "sudo", "ssh", "auth.log", "syslog", "secure")),
        ("windows", ("windows", "event", "xmlwineventlog", "winhostmon", "winnetmon")),
        ("splunk_internal", ("splunk", "scheduler", "search", "internal", "platform")),
    ]

    scored: list[tuple[int, dict[str, Any], list[str]]] = []
    for row in indexes:
        if not isinstance(row, dict):
            continue
        idx = str(row.get("index", "")).strip()
        sts = row.get("sourcetypes", [])
        if not idx or not isinstance(sts, list):
            continue
        if idx.startswith("_") and not internal_explicit:
            continue
        score = 0
        reasons: list[str] = []
        ranked_sourcetypes = [str(x).strip() for x in sts if str(x).strip()]

        q_tokens = set(re.findall(r"[a-z0-9_:.+-]+", q))

        if idx.lower() in q_tokens:
            score += 6
            reasons.append(f"question contains index '{idx}'")
        if idx in authoritative_by_index:
            score += 20
            reasons.append("authoritative-domain match")

        for st in sts:
            st_l = str(st).lower()
            if st_l and st_l in q_tokens:
                score += 5
                reasons.append(f"question contains sourcetype '{st}'")
            inventory_rows = field_inventory.get(str(st), [])
            if isinstance(inventory_rows, list):
                q_compact = re.sub(r"[^a-z0-9]", "", q)
                matched_fields = [
                    str(item.get("field", "")).strip()
                    for item in inventory_rows
                    if isinstance(item, dict)
                    and str(item.get("field", "")).strip()
                    and (
                        str(item.get("field", "")).strip().casefold() in q
                        or re.sub(
                            r"[^a-z0-9]",
                            "",
                            str(item.get("field", "")).strip().casefold(),
                        )
                        in q_compact
                    )
                ]
                if matched_fields:
                    score += 3 * min(len(matched_fields), 3)
                    reasons.append(
                        "question names fields "
                        + ",".join(matched_fields[:3])
                    )
            if "failed" in q and ("audit" in st_l or "auth" in st_l):
                score += 2
            if any(tok in q for tok in ("apache", "http", "web", "404")) and ("access" in st_l or "apache" in st_l):
                score += 2
            if any(tok in q for tok in ("windows", "event", "security")) and ("win" in st_l or "xmlwineventlog" in st_l):
                score += 2
            if "linux" in q and any(tok in st_l for tok in ("auth.log", "syslog", "secure", "sudo")):
                score += 2

        for topic, tokens in hints_by_topic:
            if any(tok in q for tok in tokens):
                if topic == "failed_login" and idx in {"linux", "windows", "windows_sysmon"}:
                    score += 2
                    reasons.append("failed-login topic weighting")
                if topic == "failed_login" and internal_explicit and idx == "_audit":
                    score += 2
                    reasons.append("explicit-splunk-internal failed-login weighting")
                elif topic == "apache" and idx in {"linux", "main"}:
                    score += 2
                    reasons.append("apache/web topic weighting")
                elif topic == "linux" and idx.startswith("linux"):
                    score += 2
                    reasons.append("linux topic weighting")
                elif topic == "windows" and idx.startswith("windows"):
                    score += 2
                    reasons.append("windows topic weighting")
                elif topic == "splunk_internal" and idx.startswith("_"):
                    score += 1
                    reasons.append("splunk-internal topic weighting")

        if score > 0:
            styles = _domain_styles(idx, ranked_sourcetypes, semantics)
            ranked_sourcetypes = _rank_domain_sourcetypes(
                index_name=idx,
                sourcetypes=ranked_sourcetypes,
                intent=intent_canonical,
                question=question,
                semantics=semantics,
                field_inventory=field_inventory,
                index_sourcetype_inventory=index_sourcetype_inventory,
            )
            ranked_row = dict(row)
            ranked_row["sourcetypes"] = ranked_sourcetypes
            ranked_row["styles"] = sorted(styles)
            scored.append((score, ranked_row, reasons))

    preferred_order = _preferred_index_order(intent_canonical, question)
    scored.sort(
        key=lambda x: (
            _index_priority_bucket(str(x[1].get("index", "")).strip(), x[1], preferred_order),
            -x[0],
            str(x[1].get("index", "")).strip(),
        )
    )
    chosen_scored: list[tuple[int, dict[str, Any], list[str]]] = []
    if preferred_order:
        used_indexes: set[str] = set()
        for bucket_idx in range(len(preferred_order)):
            for item in scored:
                idx = str(item[1].get("index", "")).strip()
                if idx in used_indexes:
                    continue
                bucket, _tie = _index_priority_bucket(idx, item[1], preferred_order)
                if bucket == bucket_idx:
                    chosen_scored.append(item)
                    used_indexes.add(idx)
                    break
        for item in scored:
            idx = str(item[1].get("index", "")).strip()
            if idx in used_indexes:
                continue
            chosen_scored.append(item)
            used_indexes.add(idx)
    else:
        chosen_scored = scored
    out: list[dict[str, Any]] = []
    for score, row, reasons in chosen_scored[:max(1, max_indexes)]:
        idx = str(row.get("index", "")).strip()
        sts = [str(x).strip() for x in row.get("sourcetypes", []) if str(x).strip()]
        out.append(
            {
                "index": idx,
                "score": score,
                "reasons": reasons[:4],
                "sourcetypes": sts[:max(1, max_sourcetypes_per_index)],
                "sourcetype_count": len(sts),
            }
        )
    return out


def _pick_canonical_index(known: set[str], candidates: tuple[str, ...]) -> str | None:
    lower_map = {name.lower(): name for name in known if name}
    for candidate in candidates:
        match = lower_map.get(candidate.lower())
        if match:
            return match
    return None


def infer_index_aliases_from_profile(profile: dict[str, Any] | None) -> dict[str, str]:
    """Derive logical index aliases from profile metadata and explicit mappings."""
    if not isinstance(profile, dict):
        return {}
    aliases: dict[str, str] = {}
    raw = profile.get("index_aliases", {})
    if isinstance(raw, dict):
        for alias, canonical in raw.items():
            alias_name = str(alias).strip().lower()
            canonical_name = str(canonical).strip()
            if alias_name and canonical_name:
                aliases[alias_name] = canonical_name

    if str((profile.get('inventory_receipt') or {}).get('version', '')).startswith('source-inventory/'):
        # Fresh request inventories never synthesize compatibility aliases from
        # names or the fact that only one index happens to be visible.
        return aliases

    known = {
        str(row.get("index", "")).strip()
        for row in profile.get("indexes", [])
        if isinstance(row, dict) and str(row.get("index", "")).strip()
    }
    if not known:
        return aliases
    known_lower = {name.casefold() for name in known}

    def set_inferred_alias(alias: str, canonical: str) -> None:
        """Never shadow a concrete index with an inferred compatibility alias."""
        if alias.casefold() not in known_lower or alias.casefold() == canonical.casefold():
            aliases.setdefault(alias, canonical)

    windows_idx = _pick_canonical_index(known, ("soc_windows", "windows", "wineventlog", "win"))
    if windows_idx:
        for legacy in ("windows", "windows_sysmon", "soc_windows", "wineventlog"):
            set_inferred_alias(legacy, windows_idx)

    linux_idx = _pick_canonical_index(known, ("soc_linux", "linux"))
    if linux_idx:
        set_inferred_alias("soc_linux", linux_idx)

    aws_idx = _pick_canonical_index(known, ("aws_cloudtrail", "aws_prod", "cloudtrail", "aws"))
    if aws_idx:
        for legacy in ("aws", "main", "cloudtrail"):
            set_inferred_alias(legacy, aws_idx)

    if len(known) == 1:
        only_index = next(iter(known))
        for legacy in ("windows", "windows_sysmon", "soc_windows", "main", "aws", "linux", "soc_linux"):
            set_inferred_alias(legacy, only_index)
    else:
        botsv3_idx = _pick_canonical_index(known, ("botsv3",))
        if botsv3_idx and not windows_idx:
            for legacy in ("windows", "windows_sysmon", "soc_windows", "main", "aws"):
                set_inferred_alias(legacy, botsv3_idx)
        if linux_idx and _pick_canonical_index(known, ("linux",)) and linux_idx.lower() != "linux":
            set_inferred_alias("linux", _pick_canonical_index(known, ("linux",)) or linux_idx)

    return aliases


def build_index_alias_map(profile: dict[str, Any] | None = None) -> dict[str, str]:
    return infer_index_aliases_from_profile(profile if isinstance(profile, dict) else {})


def normalize_query_index_aliases(query: str, profile: dict[str, Any] | None = None) -> str:
    text = str(query or "").strip()
    if not text:
        return text
    aliases = build_index_alias_map(profile)
    if not aliases:
        return text
    for alias, canonical in sorted(aliases.items(), key=lambda item: len(item[0]), reverse=True):
        if alias == canonical:
            continue
        text = re.sub(rf'index\s*=\s*"{re.escape(alias)}"', f"index={canonical}", text, flags=re.IGNORECASE)
        text = re.sub(rf"index\s*=\s*'{re.escape(alias)}'", f"index={canonical}", text, flags=re.IGNORECASE)
        text = re.sub(rf"\bindex\s*=\s*{re.escape(alias)}\b", f"index={canonical}", text, flags=re.IGNORECASE)
    return text


def extract_indexes_from_query(query: str) -> list[str]:
    q = query or ""
    # matches index=foo, index="foo", index='foo'
    matches = re.findall(r"index\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s|()]+))", q, flags=re.IGNORECASE)
    vals: list[str] = []
    for a, b, c in matches:
        v = (a or b or c or "").strip()
        if v:
            vals.append(v)
    # unique preserve order
    out: list[str] = []
    for v in vals:
        if v not in out:
            out.append(v)
    return out


def extract_sourcetypes_from_query(query: str) -> list[str]:
    q = query or ""
    matches = re.findall(r"sourcetype\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s|()]+))", q, flags=re.IGNORECASE)
    vals: list[str] = []
    for a, b, c in matches:
        v = (a or b or c or "").strip()
        if v:
            vals.append(v)
    out: list[str] = []
    for v in vals:
        if v not in out:
            out.append(v)
    return out


def _known_index_sourcetypes(
    index_name: str,
    *,
    row_sourcetypes: set[str],
    sourcetype_to_indexes: dict[str, Any],
) -> set[str]:
    idx = str(index_name or "").strip().lower()
    out = {str(item).strip() for item in row_sourcetypes if str(item).strip()}
    for sourcetype, indexes in sourcetype_to_indexes.items():
        if not isinstance(indexes, list):
            continue
        if idx in {str(item).strip().lower() for item in indexes if str(item).strip()}:
            st_name = str(sourcetype).strip()
            if st_name:
                out.add(st_name)
    if idx == "botsv3":
        out.update(BOTSV3_SOURCETYPES)
    return out


def _environment_query_segments(query: str) -> list[str]:
    text = str(query or "").strip()
    if not re.search(r"\|\s*append\s*\[", text, flags=re.IGNORECASE):
        return [text]
    segments: list[str] = []
    head = re.split(r"\|\s*append\s*\[", text, maxsplit=1, flags=re.IGNORECASE)[0].strip()
    if head:
        segments.append(head)
    for match in re.finditer(r"\|\s*append\s*\[\s*(search[^]]+)\]", text, flags=re.IGNORECASE):
        segments.append(match.group(1).strip())
    return segments or [text]


def normalize_query_sourcetype_identities(query: str, profile: dict[str, Any]) -> str:
    """Resolve spelling only against unique observed metadata identities.

    Case variants are aliases only when inventory proves a unique identity
    within the query's concrete indexes (or globally for an unscoped query);
    ambiguous case collisions and unobserved sourcetypes remain untouched.
    """
    query_indexes = extract_indexes_from_query(query)
    concrete_indexes = ({value.casefold() for value in query_indexes}
                        if query_indexes and not any("*" in value for value in query_indexes)
                        else set())
    aliases = build_index_alias_map(profile)
    concrete_indexes = {str(aliases.get(value, value)).casefold() for value in concrete_indexes}
    mapping = profile.get("sourcetype_to_indexes", {})
    names = {
        str(value) for value, indexes in mapping.items()
        if not concrete_indexes or (isinstance(indexes, list) and
            concrete_indexes.intersection(str(index).casefold() for index in indexes))
    } if isinstance(mapping, dict) else set()
    for row in profile.get("indexes", []):
        if isinstance(row, dict) and (not concrete_indexes or str(row.get("index", "")).casefold() in concrete_indexes):
            names.update(str(value) for value in row.get("sourcetypes", []))
    identities: dict[str, set[str]] = {}
    for name in names:
        identities.setdefault(name.casefold(), set()).add(name)
    def resolve(match: re.Match[str]) -> str:
        value = next(part for part in match.groups() if part is not None)
        known = identities.get(value.casefold(), set())
        if value in names or len(known) != 1:
            return match.group(0)
        canonical = next(iter(known))
        return "sourcetype=" + json.dumps(canonical)
    return re.sub(r"\bsourcetype\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s|()]+))",
                  resolve, str(query or ""), flags=re.IGNORECASE)


def _validate_environment_segment(
    segment: str,
    *,
    known_indexes: set[str],
    indexes_by_name: dict[str, set[str]],
    st_to_idx: dict[str, Any],
    aliases: dict[str, str],
) -> tuple[bool, str]:
    q_indexes = extract_indexes_from_query(segment)
    q_sourcetypes = extract_sourcetypes_from_query(segment)

    for idx in q_indexes:
        if idx in {"*", "_*"}:
            continue
        if idx in known_indexes:
            continue
        canonical = aliases.get(str(idx).strip().lower())
        if canonical and canonical in known_indexes:
            continue
        return False, f"environment_unknown_index:{idx}"

    if q_sourcetypes:
        if not q_indexes:
            for st in q_sourcetypes:
                if st in BOTSV3_SOURCETYPES:
                    continue
                if st not in st_to_idx:
                    return False, f"environment_unknown_sourcetype:{st}"
            return True, "environment_sourcetype_known_no_index_constraint"

        concrete_indexes = [i for i in q_indexes if i not in {"*", "_*"}]
        if concrete_indexes:
            for st in q_sourcetypes:
                ok_any = False
                for idx in concrete_indexes:
                    if st in indexes_by_name.get(idx, set()):
                        ok_any = True
                        break
                if not ok_any:
                    return False, f"environment_sourcetype_not_in_index:{st}"

    return True, "environment_query_ok"


def validate_query_against_environment(query_args: dict[str, Any], *, profile_path: str | Path = PROFILE_PATH_DEFAULT) -> tuple[bool, str]:
    if not isinstance(query_args, dict):
        return False, "environment_query_args_not_dict"
    query = str(query_args.get("query", "")).strip()
    if not query:
        return False, "environment_query_missing"

    profile = load_environment_profile(profile_path)
    if not profile:
        return True, "environment_profile_missing_skip"

    query = normalize_query_sourcetype_identities(normalize_query_index_aliases(query, profile), profile)
    query_args = dict(query_args)
    query_args["query"] = query

    st_to_idx = profile.get("sourcetype_to_indexes", {})
    if not isinstance(st_to_idx, dict):
        st_to_idx = {}
    indexes_by_name: dict[str, set[str]] = {}
    known_indexes: set[str] = set()
    for row in profile.get("indexes", []):
        if not isinstance(row, dict):
            continue
        idx = str(row.get("index", "")).strip()
        if idx:
            known_indexes.add(idx)
            row_sourcetypes = {str(x).strip() for x in row.get("sourcetypes", []) if str(x).strip()}
            indexes_by_name[idx] = _known_index_sourcetypes(
                idx,
                row_sourcetypes=row_sourcetypes,
                sourcetype_to_indexes=st_to_idx,
            )

    aliases = build_index_alias_map(profile)
    for segment in _environment_query_segments(query):
        ok, reason = _validate_environment_segment(
            segment,
            known_indexes=known_indexes,
            indexes_by_name=indexes_by_name,
            st_to_idx=st_to_idx,
            aliases=aliases,
        )
        if not ok:
            return False, reason

    return True, "environment_query_ok"
