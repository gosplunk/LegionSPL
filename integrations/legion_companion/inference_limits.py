"""Per-operation bounds on the existing frozen inference context, never shared settings."""
from contextlib import contextmanager
import time
from legion_companion import contracts as c


@contextmanager
def retained_review_limits(context_tokens, output_tokens, seconds=120):
    import runtime_config
    models = runtime_config._INVESTIGATION_MODELS
    deadline = runtime_config._INVESTIGATION_DEADLINE
    current = models.get()
    c.require(current is not None, 'Review requires frozen model routing.', 'unavailable', 503)
    bounded = dict(current)
    for key, maximum in [('OLLAMA_NUM_CTX', context_tokens), ('OLLAMA_NUM_PREDICT', output_tokens)]:
        bounded[key] = str(min(int(bounded.get(key, maximum)), maximum))
    for role in ['SECURITY_REVIEWER', 'EVIDENCE_REVIEWER']:
        for suffix, maximum in [('NUM_CTX', context_tokens), ('NUM_PREDICT', output_tokens)]:
            key = 'OLLAMA_' + role + '_' + suffix
            bounded[key] = str(min(int(runtime_config.get_runtime_setting(key, bounded['OLLAMA_' + suffix])), maximum))
    token = models.set(bounded)
    existing = deadline.get()
    time_token = deadline.set(min(existing, time.monotonic() + seconds) if existing else time.monotonic() + seconds)
    try: yield
    finally:
        deadline.reset(time_token)
        models.reset(token)
