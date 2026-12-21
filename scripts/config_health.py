"""Bounded, read-only checks of the active saved configuration.

No inference, downloads, searches, profile builds, shell commands, or Internet
services are used. Results contain deliberately fixed public diagnostic text.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import secrets
import json
import ssl
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from scripts.environment_freshness import DEFAULT_SETTINGS_PROFILE_MAX_MINUTES, profile_freshness

_VERSION_KEY = secrets.token_bytes(32)
CACHE_SECONDS = 120
PROBE_SECONDS = 4.0
CHECK_BUDGET_SECONDS = 12.0
MAX_RESPONSE_BYTES = 1024 * 1024
MODEL_TARGETS = {
    'OLLAMA_MODEL_QUERY_PLANNER': 'cfg-model-planner',
    'OLLAMA_MODEL_QUERY_PLANNER_FALLBACK': 'cfg-model-planner-fallback',
    'OLLAMA_MODEL_ANALYST_REVIEWER': 'cfg-model-analyst',
    'OLLAMA_MODEL_QUERY_WRITER': 'cfg-model-query-writer',
    'OLLAMA_MODEL_QUERY_REPAIR': 'cfg-model-repair',
    'OLLAMA_MODEL_EVIDENCE_REVIEWER': 'cfg-model-evidence',
    'OLLAMA_MODEL_SECURITY_REVIEWER': 'cfg-model-security',
    'OLLAMA_MODEL_PEER_REVIEWER': 'cfg-model-peer1',
    'OLLAMA_MODEL_PEER_REVIEWER_2': 'cfg-model-peer2',
    'OLLAMA_MODEL_AGENTIC_CONTINUATION_REVIEWER': 'cfg-model-continuation',
    'OLLAMA_MODEL_FINAL_SUMMARY': 'cfg-model-summary',
    'EDGE_LLM_MODEL': 'cfg-edge-model',
    'REGEX_SME_MODEL': 'cfg-model-regex-sme',
}


def target(section: str, control: str) -> str:
    return f'/configure?section={section}#{control}'


def check(check_id: str, status: str, label: str, message: str, section: str, control: str, action: str) -> dict:
    return dict(id=check_id, status=status, label=label, message=message,
                action=dict(label=action, href=target(section, control)))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward a saved bearer token to a redirected host or proxy.
        return None


def public_url(value: str) -> str:
    """Host identity for UI comparison, without inline credentials or query secrets."""
    try:
        parsed = urlsplit(value)
        host = parsed.hostname or ""
        if ":" in host:
            host = "[" + host + "]"
        netloc = host + (":" + str(parsed.port) if parsed.port else "")
        return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
    except ValueError:
        return ""


def _open(request, *, timeout):
    # Automatic health checks access only the configured LAN services. Ignore
    # ambient HTTP(S)_PROXY settings and reject redirects (including same-host).
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return opener.open(request, timeout=timeout)


def _request_json(url: str, *, payload: dict | None = None, headers: dict | None = None,
                  timeout: float = PROBE_SECONDS) -> tuple[Any, dict]:
    request = urllib.request.Request(url, data=json.dumps(payload).encode() if payload is not None else None,
                                     headers=headers or {}, method='POST' if payload is not None else 'GET')
    # Splunk's existing local deployment supports private/self-signed TLS.
    with _open(request, timeout=max(.1, timeout)) as response:
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError('response_too_large')
        response_headers = dict(response.headers)
    text = raw.decode('utf-8')
    try:
        return json.loads(text), response_headers
    except ValueError:
        # Streamable MCP implementations may return one finite SSE response.
        for line in text.splitlines():
            if line.startswith('data:'):
                value = json.loads(line[5:].strip())
                if isinstance(value, dict) and 'id' in value:
                    return value, response_headers
        raise ValueError('invalid_json_rpc_response')


def probe_host(host: str) -> dict:
    try:
        body, _headers = _request_json(host.rstrip('/') + '/api/tags')
        if not isinstance(body, dict) or not isinstance(body.get('models'), list):
            raise ValueError('invalid_model_inventory')
        names = sorted({str(row.get('name') or row.get('model') or '').strip()
                        for row in body['models'] if isinstance(row, dict)} - {''})
        return dict(status='pass', models=names)
    except (TimeoutError, OSError) as exc:
        # No exception strings, URLs, response bodies, or credentials escape.
        return dict(status='error', reason='timeout' if isinstance(exc, TimeoutError) or isinstance(getattr(exc, 'reason', None), TimeoutError) else 'unreachable', models=[])
    except Exception:
        return dict(status='error', reason='protocol', models=[])


def probe_mcp(values: dict, *, budget: float = 7.0) -> dict:
    url = str(values.get('SPLUNK_MCP_URL', '')).strip()
    token = str(values.get('SPLUNK_LAB_BEARER_TOKEN', '')).strip()
    if not url:
        return dict(status='error', reason='endpoint', message='Set the Splunk MCP endpoint.', control='cfg-splunk-mcp')
    if not token:
        return dict(status='error', reason='authentication', message='Splunk MCP needs a bearer token.', control='cfg-splunk-token')
    deadline = time.monotonic() + budget
    def remaining():
        seconds = deadline-time.monotonic()
        if seconds <= 0:
            raise TimeoutError('check_budget_exhausted')
        return min(PROBE_SECONDS, seconds)
    headers = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream',
               'Authorization': 'Bearer ' + token}
    try:
        body, response_headers = _request_json(url, headers=headers, timeout=remaining(), payload={
            'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
                'protocolVersion': '2024-11-05', 'capabilities': {},
                'clientInfo': {'name': 'legion-health', 'version': '1.0'}}})
        result = body.get('result') if isinstance(body, dict) else None
        if not isinstance(result, dict) or not isinstance(result.get('capabilities'), dict) or not result.get('protocolVersion') or body.get('error'):
            raise ValueError('invalid_initialize')
        session_id = next((value for key, value in response_headers.items() if key.lower() == 'mcp-session-id'), '')
        if session_id:
            headers['Mcp-Session-Id'] = session_id
        headers['MCP-Protocol-Version'] = str(result['protocolVersion'])
        # Initialization notification is required by session-based MCP servers.
        request = urllib.request.Request(url, data=json.dumps({'jsonrpc': '2.0', 'method': 'notifications/initialized'}).encode(), headers=headers, method='POST')
        with _open(request, timeout=remaining()) as response:
            response.read(MAX_RESPONSE_BYTES)
        body, _headers = _request_json(url, headers=headers, timeout=remaining(), payload={'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}})
        result = body.get('result') if isinstance(body, dict) else None
        tools = result.get('tools') if isinstance(result, dict) else None
        if body.get('error') or not isinstance(tools, list) or not any(isinstance(tool, dict) and str(tool.get('name', '')).startswith('splunk_') for tool in tools):
            raise ValueError('no_usable_splunk_tools')
        return dict(status='pass', message='Authenticated MCP initialization and Splunk tool discovery succeeded.', control='cfg-splunk-mcp')
    except urllib.error.HTTPError as exc:
        auth = exc.code in {401, 403}
        return dict(status='error', reason='authentication' if auth else 'protocol',
                    message='Splunk MCP rejected the saved token. Replace it and save.' if auth else 'Splunk MCP did not complete protocol validation. Check the endpoint.',
                    control='cfg-splunk-token' if auth else 'cfg-splunk-mcp')
    except (TimeoutError, OSError):
        return dict(status='error', reason='unreachable', message='Splunk MCP could not be reached within the check timeout.', control='cfg-splunk-mcp')
    except Exception:
        return dict(status='error', reason='protocol', message='Splunk MCP did not complete initialization and tool discovery.', control='cfg-splunk-mcp')


def environment_check(snapshot: dict) -> tuple[dict, dict]:
    env = dict(snapshot.get('environment', {}))
    values = snapshot['values']
    present = bool(env.get('ready') or env.get('present'))
    timestamp = str(env.get('refreshed_at') or '')
    freshness = profile_freshness(present, timestamp, env.get('profile_fresh_max_minutes', DEFAULT_SETTINGS_PROFILE_MAX_MINUTES),
                                  datetime.now(timezone.utc))
    try:
        interval = max(1, int(values.get('ENV_PROFILE_REFRESH_INTERVAL_MINUTES', '60')))
    except (TypeError, ValueError):
        interval = 60
    env.update(freshness, present=present, last_successful_refresh=timestamp,
               auto_refresh_enabled=str(values.get('ENV_PROFILE_AUTO_REFRESH_ENABLED', '1')) != '0',
               refresh_interval_minutes=interval, overdue=freshness['profile_stale'])
    state, message = {
        'not_built': ('warning', 'Build the environment profile to discover your indexes, sourcetypes, and fields.'),
        'unknown': ('unknown', 'The profile exists, but its successful publication time is unknown.'),
        'stale': ('warning', 'The last successfully published environment profile has exceeded its freshness limit.'),
        'fresh': ('pass', 'The last successfully published environment profile is fresh.'),
    }[freshness['profile_freshness']]
    if snapshot.get('initial_setup') and not present:
        state, message = 'unknown', 'After connecting Splunk, build Data Domains in Environment.'
    coverage = (env.get('discovery_coverage') or {}).get('status')
    if env.get('refresh_state') == 'error':
        state, message = 'error', 'The latest Data Domains refresh failed. ' + message
    elif coverage in {'partial', 'empty'}:
        state = 'warning'
        message += ' ' + ('Discovery coverage is partial.' if coverage == 'partial' else 'Discovery found no event sources.')
    return check('environment', state, 'Environment profile', message, 'environment', 'cfg-env-refresh', 'Build or refresh profile'), env


class ConfigHealthService:
    """One process-wide coordinator. Refreshes coalesce, including version changes.

    A fixed probe pool bounds concurrency. A coordinator publishes partial failures
    at a finite deadline and never publishes a superseded version's late results.
    """
    def __init__(self, provider: Callable[[], dict], *, host_probe=probe_host, mcp_probe=probe_mcp,
                 cache_seconds: float = CACHE_SECONDS, budget: float = CHECK_BUDGET_SECONDS):
        self.provider, self.host_probe, self.mcp_probe = provider, host_probe, mcp_probe
        self.cache_seconds, self.budget = cache_seconds, budget
        self._lock = threading.RLock()
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix='config-health-probe')
        self._thread = None
        self._target = None
        self._version = ''
        self._result = None
        self._completed = 0.0
        self._generation = 0

    @staticmethod
    def version(snapshot: dict) -> str:
        # This digest includes secret changes but never exposes the source data.
        return hmac.new(_VERSION_KEY, json.dumps(snapshot, sort_keys=True, default=str).encode(), hashlib.sha256).hexdigest()[:20]

    def get(self, force: bool = False) -> dict:
        snapshot = self.provider()
        # Profiles and scheduler settings never change provider, MCP or role evidence.
        probe_inputs = {k: v for k, v in snapshot.items() if k != 'environment'}
        probe_inputs['values'] = {k: v for k, v in snapshot['values'].items()
                                  if k not in {'ENV_PROFILE_REFRESH_INTERVAL_MINUTES', 'ENV_PROFILE_AUTO_REFRESH_ENABLED'}}
        version = self.version(probe_inputs)
        with self._lock:
            changed = version != self._version
            if changed:
                self._version, self._target = version, snapshot
                self._result = None
                self._generation += 1
            running = self._thread is not None and self._thread.is_alive()
            if not running and (changed or force or self._result is None or time.monotonic()-self._completed >= self.cache_seconds):
                self._target = snapshot
                self._thread = threading.Thread(target=self._run, name='config-health', daemon=True)
                self._thread.start()
                running = True
            result = copy.deepcopy(self._result) if self._result else dict(checks=[], models=[], hosts=[], environment={})
            result.update(config_version=self._version, checking=running,
                          stale_after_seconds=self.cache_seconds)
            env_check, result['environment'] = environment_check(snapshot)
            checks = [row for row in result['checks'] if row['id'] != 'environment'] + [env_check]
            rank = {'error': 0, 'warning': 1, 'unknown': 2, 'pass': 3}
            result['checks'] = sorted(checks, key=lambda row: rank.get(row['status'], 2))
            result['issue_count'] = sum(row['status'] in {'error', 'warning'} for row in checks)
            worst = result['checks'][0]['status']
            result['status'] = 'checking' if running else ('healthy' if worst == 'pass' else worst)
            result.setdefault('status', 'unknown')
            result.setdefault('issue_count', 0)
            result.setdefault('checked_at', '')
            return result

    def _run(self) -> None:
        while True:
            with self._lock:
                snapshot, version, generation = copy.deepcopy(self._target), self._version, self._generation
            try:
                result = self._assess(snapshot)
            except Exception:
                result = dict(status='unknown', issue_count=0, checks=[check('health', 'unknown', 'Health checks', 'Health checks could not be completed. Recheck shortly.', 'connections', 'cfg-ollama-host', 'Review connections')], models=[], hosts=[], environment={})
            with self._lock:
                if generation != self._generation:
                    continue
                result['checked_at'] = datetime.now(timezone.utc).isoformat()
                result['config_version'] = version
                self._result, self._completed = result, time.monotonic()
                # Set under the same lock as get(), avoiding a tiny completed-thread
                # race that could leave the UI polling a result with checking=true.
                self._thread = None
                return

    def _assess(self, snapshot: dict) -> dict:
        if snapshot.get('initial_setup'):
            # Implicit loopback defaults are not user-configured endpoints.
            setup = check('setup', 'unknown', 'Set up connections',
                          'Connect a model provider and Splunk to start investigating.',
                          'connections', 'cfg-ollama-host', 'Open Connections')
            return dict(status='unknown', checks=[setup], issue_count=0, hosts=[], models=[],
                        connections=[], environment={}, accuracy_validated=False)
        if snapshot.get('provider_connections') is not None:
            from scripts.model_provider_health import assess_provider_health
            return assess_provider_health(self, snapshot)
        values, assignments = snapshot['values'], snapshot['assignments']
        primary = str(values.get('OLLAMA_HOST', '')).rstrip('/')
        edge_enabled = str(values.get('EDGE_LLM_ENABLED', '0')) == '1'
        edge = str(values.get('EDGE_LLM_HOST', '')).rstrip('/') if edge_enabled else ''
        host_rows = {primary: dict(host=primary, label='Model host', required=True)}
        if edge_enabled:
            host_rows.setdefault(edge, dict(host=edge, label='Edge helper host', required=True))
        from scripts.runtime_config import regex_sme_configuration, validate_regex_sme_configuration
        try:
            validate_regex_sme_configuration(values)
            regex_role = regex_sme_configuration(values, writer_model=assignments.get('OLLAMA_MODEL_QUERY_WRITER', ''))
            if regex_role['mode'] == 'explicit':
                host_rows.setdefault(regex_role['endpoint'].rstrip('/'), dict(host=regex_role['endpoint'].rstrip('/'), label='Regex specialist host', required=True))
        except ValueError:
            regex_role = dict(role='regex_sme', mode=str(values.get('REGEX_SME_MODE', '')), model='', endpoint='', config_error=True)
        # Registry hosts are available for explicit node management; they do not
        # silently change runtime role routing, which uses OLLAMA_HOST / edge host.
        for node in snapshot.get('nodes', []):
            if node.get('enabled') and len(host_rows) < 64:
                host = str(node.get('ollama', {}).get('url', '')).rstrip('/')
                host_rows.setdefault(host, dict(host=host, label=str(node.get('display_name') or 'Inference node'), required=False))
        # Schedule the required protocol check before optional registry nodes so
        # a large node inventory cannot starve authentication validation.
        futures = {self._pool.submit(self.mcp_probe, values): ('mcp', '')}
        futures.update({self._pool.submit(self.host_probe, host): ('host', host) for host in host_rows})
        done, pending = wait(futures, timeout=self.budget)
        host_results, mcp = {}, dict(status='unknown', message='Splunk MCP validation timed out; readiness is unknown.', control='cfg-splunk-mcp')
        for future in done:
            kind, host = futures[future]
            try:
                item = future.result()
            except Exception:
                item = dict(status='unknown', models=[], message='The check did not complete.', control='cfg-splunk-mcp')
            if kind == 'host':
                host_results[host] = item
            else:
                mcp = item
        for future in pending:
            future.cancel()
        checks, hosts, models = [], [], []
        for index, (host, row) in enumerate(host_rows.items()):
            result = host_results.get(host, dict(status='unknown', reason='timeout', models=[]))
            state = result['status']
            if state == 'error' and not row['required']:
                state = 'warning'
            hosts.append({**row, **result, "host": public_url(host)})
            message = f"{row['label']} responded with its installed model inventory." if state == 'pass' else f"{row['label']} is unavailable; model availability on it is unknown." if state != 'unknown' else f"{row['label']} check timed out; model availability is unknown."
            regex_host = regex_role.get('mode') == 'explicit' and host == regex_role.get('endpoint', '').rstrip('/') and host not in {primary, edge}
            control = 'cfg-model-regex-sme' if regex_host else 'cfg-ollama-host' if host == primary else 'cfg-edge-host' if host == edge else 'cfg-inference-nodes'
            checks.append(check('host-' + str(index), state, row['label'], message, 'models' if regex_host else 'connections', control, 'Review host address'))
        active = dict(assignments)
        if edge_enabled:
            active['EDGE_LLM_MODEL'] = str(values.get('EDGE_LLM_MODEL', ''))
        for key, model in active.items():
            host = edge if key == 'EDGE_LLM_MODEL' else primary
            inventory = host_results.get(host, {})
            candidates = [item.strip() for item in model.split(',') if item.strip()] if key == 'OLLAMA_MODEL_QUERY_PLANNER_FALLBACK' else [model]
            state = 'unknown' if inventory.get('status') != 'pass' else 'available' if any(candidate in inventory.get('models', []) for candidate in candidates) else 'missing'
            models.append(dict(key=key, model=model, host=public_url(host), status=state, candidates=candidates))
            if state == 'missing':
                label = key.removeprefix('OLLAMA_MODEL_').replace('_', ' ').title()
                checks.append(check('model-' + key, 'error', label, f'The assigned {label.lower()} model is not installed on its configured host.', 'models', MODEL_TARGETS.get(key, 'cfg-model-planner'), 'Review assignment'))
        regex_inventory = host_results.get(regex_role['endpoint'].rstrip('/'), {})
        regex_status = ('missing' if regex_role.get('config_error') or not regex_role['model'] else
                        'unknown' if regex_inventory.get('status') != 'pass' else
                        'available' if regex_role['model'] in regex_inventory.get('models', []) else 'missing')
        regex_role.update(endpoint=public_url(regex_role['endpoint']), status=regex_status,
                          healthy=regex_status == 'available', health_result=regex_status)
        # Inheritance shares the writer's root-cause alert. A dedicated role has
        # its own actionable failure and never changes routing automatically.
        if regex_role.get('config_error') or (regex_role['mode'] == 'explicit' and regex_status == 'missing'):
            checks.append(check('model-REGEX_SME_MODEL', 'error', 'Regex / REX Specialist',
                                'The dedicated regex assignment is missing or invalid. Assign a model or choose Use SPL Writer model.',
                                'models', 'cfg-model-regex-sme', 'Review assignment'))
        if models and all(row['status'] == 'available' for row in models):
            checks.append(check('assigned-models', 'pass', 'Assigned models', 'All assigned models are installed on their configured hosts. Inference and SPL accuracy were not tested.', 'models', 'cfg-model-planner', 'Review assignments'))
        checks.append(check('splunk-mcp', mcp['status'], 'Splunk MCP', mcp['message'], 'connections', mcp['control'], 'Replace token' if mcp['control'] == 'cfg-splunk-token' else 'Review MCP endpoint'))
        env_check, environment = environment_check(snapshot)
        checks.append(env_check)
        issues = [row for row in checks if row['status'] in {'error', 'warning'}]
        status = 'error' if any(row['status'] == 'error' for row in issues) else 'warning' if issues else 'unknown' if any(row['status'] == 'unknown' for row in checks) else 'healthy'
        checks.sort(key=lambda row: {'error': 0, 'warning': 1, 'unknown': 2, 'pass': 3}[row['status']])
        return dict(status=status, issue_count=len(issues), checks=checks, models=models, hosts=hosts, environment=environment, regex_sme=regex_role,
                    assessment='connectivity_authentication_and_installation_only', accuracy_validated=False)
