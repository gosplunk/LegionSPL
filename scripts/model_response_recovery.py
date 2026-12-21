"""Evidence predicates for one bounded structured-writer response recovery."""
from urllib.parse import urlsplit, urlunsplit


def safe_inference_endpoint(value: str) -> str:
    try:
        parts = urlsplit(value)
        if parts.scheme not in {'http', 'https'} or not parts.hostname:
            return ''
        host = f'[{parts.hostname}]' if ':' in parts.hostname else parts.hostname
        authority = host + (f':{parts.port}' if parts.port else '')
        return urlunsplit((parts.scheme, authority, '/api/chat', '', ''))
    except ValueError:
        return ''


def thinking_only_writer_exhaustion(body, *, role, thinking_control, options):
    """Never retry ambiguous dispatches, partial answers or explicit controls."""
    if role != 'writer' or thinking_control != 'default' or not isinstance(body, dict):
        return False
    message = body.get('message')
    if not isinstance(message, dict):
        return False
    return (
        body.get('done') is True and body.get('done_reason') == 'length'
        and not body.get('error')
        and isinstance(message.get('content'), str) and not message['content'].strip()
        and isinstance(message.get('thinking'), str) and bool(message['thinking'].strip())
        and type(body.get('eval_count')) is int
        and body['eval_count'] >= int(options['num_predict'])
        and type(body.get('prompt_eval_count')) is int
        and 0 < body['prompt_eval_count'] < int(options['num_ctx'])
    )
