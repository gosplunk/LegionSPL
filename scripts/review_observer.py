"""Evaluator-only passive observer around native Ollama calls and actual chat POST.

Captures live producer arguments and exact JSON passed to httpx.Client.post. Calls
original functions unchanged; inspects already-buffered response bytes without
consuming streams or making requests itself. Bounded model text stays outside retrieval.
Store captures outside application retrieval/learning, and freeze this launch file.
"""
from __future__ import annotations
import threading
import argparse, contextvars, functools, hashlib, json, os, runpy, sys, time, uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


RESPONSE_TEXT_LIMIT = 65536


def install(capture_dir, source_revision, ollama_module, httpx_module):
    directory = Path(capture_dir)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    context = contextvars.ContextVar('evaluation_packet_observer', default=None)
    original_call, original_post = ollama_module.call_ollama_json, httpx_module.Client.post
    budget_lock = threading.Lock()
    actual_calls = []
    call_cap = int(os.environ.get("SMITH_REVIEW_EXTERNAL_HTTP_CAP", "200"))
    repairs = {}
    def save(record):
        try:
            encoded = json.dumps(record, sort_keys=True, indent=2).encode()
            if len(encoded) > 2 * 1024 * 1024:
                encoded = json.dumps({key: value for key, value in record.items()
                    if key not in ('producer_arguments', 'actual_http_json')} | {'capture_omitted': 'packet_over_2MiB'}, indent=2).encode()
            target = directory / (record['id'] + '.json')
            temporary = directory / (record['id'] + '.' + uuid.uuid4().hex + '.tmp')
            temporary.write_bytes(encoded)
            temporary.chmod(0o600)
            temporary.replace(target)
        except Exception as exc:
            print('packet_observer_capture_failed:' + type(exc).__name__, file=sys.stderr)
    @functools.wraps(original_call)
    def call(*args, **kwargs):
        record = {'id': uuid.uuid4().hex, 'source_revision': source_revision,
            'capture_kind': 'passive_native_producer_actual_http_and_bounded_response',
            'observer_version': 2,
            'started_at': datetime.now(timezone.utc).isoformat(), 'status': 'started',
            'producer_arguments': {key: kwargs[key] for key in ('model', 'system_prompt', 'user_payload',
                'call_role', 'context_manifest', 'thinking_control', 'generation_options', 'response_schema') if key in kwargs}}
        try:
            record['producer_arguments'] = json.loads(json.dumps(record['producer_arguments']))
        except Exception as exc:
            record['producer_arguments'] = {}
            record['producer_capture_error_type'] = type(exc).__name__
        save(record)
        token = context.set(record)
        started = time.monotonic()
        try:
            result = original_call(*args, **kwargs)
            record['status'] = 'returned'
            return result
        except BaseException as exc:
            record['status'] = 'raised'
            record['exception_type'] = type(exc).__name__
            raise
        finally:
            record['completed_at'] = datetime.now(timezone.utc).isoformat()
            record['wall_seconds'] = time.monotonic() - started
            save(record)
            context.reset(token)
    @functools.wraps(original_post)
    def post(self, url, *args, **kwargs):
        record = context.get()
        inference_path = urlsplit(str(url)).path.rstrip('/')
        is_chat = inference_path in {'/api/chat', '/api/generate', '/api/embed', '/api/embeddings'}
        outside_wrapper = is_chat and record is None
        if outside_wrapper:
            record = {'id': uuid.uuid4().hex, 'source_revision': source_revision,
                'capture_kind': 'actual_inference_HTTP_outside_JSON_wrapper',
                'started_at': datetime.now(timezone.utc).isoformat(), 'status': 'started',
                'producer_arguments': {'call_role': 'unattributed_http', 'model': (kwargs.get('json') or {}).get('model')}}
            save(record)
        if is_chat:
            from scripts.inference_tasks import current_investigation_id
            request_id = current_investigation_id()
            role = ((record or {}).get('producer_arguments') or {}).get('call_role', '')
            with budget_lock:
                if len(actual_calls) >= call_cap:
                    if outside_wrapper:
                        record.update(status='blocked_before_HTTP', reason='external_review_HTTP_cap_exhausted', completed_at=datetime.now(timezone.utc).isoformat())
                        save(record)
                    raise RuntimeError('external_review_HTTP_cap_exhausted')
                actual_calls.append({'number': len(actual_calls)+1, 'investigation_id': request_id,
                                    'role': role, 'model': (kwargs.get('json') or {}).get('model'),
                                    'request_sha256': hashlib.sha256(json.dumps(kwargs.get('json'),sort_keys=True).encode()).hexdigest(),
                                    'actual_http_post_attempt': True, 'HTTP_path': inference_path})
                ledger = directory / 'actual_http_call_ledger.json'
                temporary = directory / ('ledger.' + uuid.uuid4().hex + '.tmp')
                temporary.write_text(json.dumps({'calls':actual_calls,'cap':call_cap,'budget_guard_not_role_substitution':True},indent=2))
                temporary.chmod(0o600); temporary.replace(ledger)
        if record is not None and is_chat:
            # Snapshot bytes through serialization, so later native mutation of
            # argument containers cannot alter the recorded actual dispatch.
            try:
                payload = json.loads(json.dumps(kwargs.get('json')))
                record['actual_http_json'] = payload
                record['actual_http_json_sha256'] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
                record['actual_http_post_count'] = record.get('actual_http_post_count', 0) + 1
                save(record)
            except Exception as exc:
                record['http_capture_error_type'] = type(exc).__name__
        try:
            response = original_post(self, url, *args, **kwargs)
        except BaseException as exc:
            if outside_wrapper:
                record.update(status='raised', exception_type=type(exc).__name__, completed_at=datetime.now(timezone.utc).isoformat())
                save(record)
            raise
        if record is not None and is_chat:
            # Client.post is non-streaming here. Read only its existing buffer;
            # do not call read(), iterate streams, or replace the response.
            try:
                response_bytes = response.content
                response_body = json.loads(response_bytes)
                terminal = {key: response_body.get(key) for key in (
                    'model', 'done', 'done_reason', 'prompt_eval_count', 'eval_count',
                    'total_duration', 'load_duration', 'prompt_eval_duration', 'eval_duration')}
                message = response_body.get('message') or {}
                content = str(message.get('content') or response_body.get('response') or '') if isinstance(message, dict) else ''
                thinking = str(message.get('thinking') or '') if isinstance(message, dict) else ''
                captured = content[:RESPONSE_TEXT_LIMIT]
                record['actual_http_response'] = {
                    'http_status': response.status_code,
                    'body_sha256': hashlib.sha256(response_bytes).hexdigest(),
                    'body_byte_count': len(response_bytes),
                    'terminal': terminal,
                    'message_content': captured,
                    'content_sha256': hashlib.sha256(content.encode()).hexdigest(),
                    'content_character_count': len(content),
                    'captured_character_count': len(captured),
                    'capture_character_limit': RESPONSE_TEXT_LIMIT,
                    'content_truncated': len(content) > len(captured),
                    'thinking_character_count': len(thinking),
                    'thinking_text_retained': False,
                }
                save(record)
            except Exception as exc:
                record['response_capture_error_type'] = type(exc).__name__
        if outside_wrapper:
            record.update(status='returned', completed_at=datetime.now(timezone.utc).isoformat())
            save(record)
        return response
    ollama_module.call_ollama_json = call
    httpx_module.Client.post = post
    return original_call, original_post



def install_mcp(capture_dir, source_revision, mcp_module, current_investigation_id):
    """Observe native tool boundaries and actual dispatch arguments, never resubmit."""
    import re, math
    directory = Path(capture_dir) / 'mcp_receipts'
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    context = contextvars.ContextVar('evaluation_mcp_observer', default=None)
    original_tool, original_transport = mcp_module._run_mcp_tool, mcp_module.mcp_call

    def save(record):
        try:
            target = directory / (record['id'] + '.json')
            temporary = target.with_suffix('.tmp')
            temporary.write_text(json.dumps(record, sort_keys=True, indent=2))
            temporary.chmod(0o600); temporary.replace(target)
        except Exception as exc:
            print('mcp_observer_capture_failed:' + type(exc).__name__, file=sys.stderr)

    def metadata(structured):
        result = {'metadata_observations': [], 'scalar_count_rows': [],
                  'row_values_retained': False, 'metadata_absent_is_unknown': True}
        def walk(value, path, depth=0):
            if depth > 5 or len(result['metadata_observations']) >= 64 or not isinstance(value, dict):
                return
            found = {'path': path}
            for key in ('truncated', 'total_rows', 'row_count', 'rows_returned', 'status_code', 'isError'):
                if key in value and isinstance(value[key], (str, int, float, bool, type(None))):
                    observed = value[key]
                    if isinstance(observed, str) and not re.fullmatch(r'[0-9]+|true|false|unknown', observed, re.I):
                        continue
                    found[key] = observed
            for key in ('results', 'rows'):
                rows = value.get(key)
                if isinstance(rows, list):
                    found[key + '_length'] = len(rows)
                    for row in rows[:8]:
                        if not isinstance(row, dict):
                            continue
                        counts = {key: number for key, number in row.items()
                            if re.fullmatch(r'_(?:cn|ns|gp|lc|ec)[A-Za-z0-9_]*', str(key))
                            and not isinstance(number, bool)
                            and (type(number) is int or type(number) is float and math.isfinite(number) or
                                 isinstance(number, str) and re.fullmatch(r'[0-9]{1,20}(?:\.[0-9]+)?', number))}
                        if counts and len(result['scalar_count_rows']) < 8:
                            result['scalar_count_rows'].append({'path': path + '.' + key, 'counts': dict(list(counts.items())[:32])})
            if len(found) > 1:
                result['metadata_observations'].append(found)
            for key in ('structuredContent', 'structured', 'content', 'data', 'result'):
                child = value.get(key)
                if isinstance(child, str) and len(child) <= 1024 * 1024:
                    try: child = json.loads(child)
                    except (ValueError, TypeError): continue
                if isinstance(child, dict): walk(child, path + '.' + key, depth + 1)
        walk(structured, '$')
        return result

    @functools.wraps(original_transport)
    def transport(client, headers, payload):
        record = context.get()
        dispatched = isinstance(payload, dict) and payload.get('method') == 'tools/call'
        if record is not None and dispatched:
            try:
                params = payload.get('params') or {}; arguments = params.get('arguments') or {}
                query = str(arguments.get('query') or '')
                endpoint = urlsplit(mcp_module.get_splunk_mcp_url())
                clean_endpoint = endpoint.scheme + '://' + (endpoint.hostname or '') + (':' + str(endpoint.port) if endpoint.port else '') + endpoint.path
                dispatch = {'tool': str(params.get('name') or ''), 'purpose': record['purpose'],
                    'query_sha256': hashlib.sha256(query.encode()).hexdigest(), 'query_character_count': len(query),
                    'arguments_sha256': hashlib.sha256(json.dumps(arguments, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
                    'endpoint_sha256': hashlib.sha256(clean_endpoint.encode()).hexdigest(),
                    'bounds_and_cap': {k: arguments[k] for k in ('earliest_time','latest_time','row_limit') if k in arguments},
                    'started_at': datetime.now(timezone.utc).isoformat(), 'status': 'dispatched'}
                # Exact execution args only for diagnostic scalar probes. Other
                # searches (including raw sample discovery) retain hashes only.
                if record['purpose'].startswith('semantic') or re.search(r'\b_(?:cn|ns|gp|lc|ec)\w*\b', query):
                    dispatch['probe_args'] = {k: arguments[k] for k in ('query','earliest_time','latest_time','row_limit') if k in arguments}
                record['dispatches'].append(dispatch); save(record)
            except Exception as exc:
                dispatch = None; record['dispatch_capture_error_type'] = type(exc).__name__
        else:
            dispatch = None
        started = time.monotonic()
        try:
            answer = original_transport(client, headers, payload)
            if dispatch is not None:
                dispatch['status'] = 'returned'
                try:
                    if isinstance(answer, tuple) and len(answer) == 2:
                        dispatch['http_status'] = answer[0]
                        dispatch['response_metadata'] = metadata(answer[1])
                except Exception as exc:
                    dispatch['response_capture_error_type'] = type(exc).__name__
            return answer
        except BaseException as exc:
            if dispatch is not None:
                dispatch['status'] = 'raised'; dispatch['exception_type'] = type(exc).__name__
            raise
        finally:
            if dispatch is not None:
                dispatch['wall_seconds'] = time.monotonic() - started
                dispatch['completed_at'] = datetime.now(timezone.utc).isoformat(); save(record)

    @functools.wraps(original_tool)
    def tool(*args, **kwargs):
        try: investigation_id = current_investigation_id()
        except Exception: investigation_id = None
        record = {'id': uuid.uuid4().hex, 'source_revision': source_revision,
            'capture_kind': 'passive_mcp_dispatch_and_scalar_result_metadata', 'observer_version': 3,
            'investigation_id': investigation_id, 'purpose': str(kwargs.get('purpose') or ''),
            'started_at': datetime.now(timezone.utc).isoformat(), 'status': 'started', 'dispatches': []}
        token = context.set(record); save(record); started = time.monotonic()
        try:
            answer = original_tool(*args, **kwargs)
            record['status'] = 'returned'
            try:
                if isinstance(answer, tuple) and len(answer) == 2:
                    record['native_return_metadata'] = metadata(answer[1])
            except Exception as exc:
                record['return_capture_error_type'] = type(exc).__name__
            return answer
        except BaseException as exc:
            record['status'] = 'raised'; record['exception_type'] = type(exc).__name__
            raise
        finally:
            record['wall_seconds'] = time.monotonic() - started
            record['completed_at'] = datetime.now(timezone.utc).isoformat(); save(record); context.reset(token)
    mcp_module._run_mcp_tool = tool; mcp_module.mcp_call = transport
    return original_tool, original_transport

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture-dir', required=True)
    parser.add_argument('--source-revision', required=True)
    parser.add_argument('--app-root', default='/app')
    parser.add_argument('native_arguments', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    root = Path(args.app_root).resolve()
    capture = Path(args.capture_dir).resolve()
    if os.getenv('AGTSMITH_SOURCE_REVISION') != args.source_revision:
        raise RuntimeError('packet_observer_image_source_mismatch')
    if capture.is_relative_to(root):
        raise RuntimeError('packet_observer_capture_must_be_outside_application_tree')
    capture.mkdir(parents=True, exist_ok=True, mode=0o700)
    sys.path[:0] = [str(root / 'scripts'), str(root)]
    import httpx
    import ollama_client
    install(capture, args.source_revision, ollama_client, httpx)
    import minimal_question_to_answer
    from scripts.inference_tasks import current_investigation_id
    install_mcp(capture, args.source_revision, minimal_question_to_answer, current_investigation_id)
    entrypoint = root / 'scripts' / 'web_ui_server.py'
    manifest = {'source_revision': args.source_revision,
                'observer_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                'native_entrypoint_sha256': hashlib.sha256(entrypoint.read_bytes()).hexdigest(),
                'capture_directory': str(capture), 'native_arguments': args.native_arguments,
                'mode': 'passive producer/provider/backend capture; explicit external campaign HTTP cap only, no repair enforcement or role substitutions'}
    (capture / 'launch_manifest.json').write_text(json.dumps(manifest, indent=2))
    native_args = args.native_arguments[1:] if args.native_arguments[:1] == ['--'] else args.native_arguments
    sys.argv = [str(entrypoint), *native_args]
    runpy.run_path(str(entrypoint), run_name='__main__')

if __name__ == '__main__':
    main()
