"""Transport adapter for offline semantic-binding fixtures and oracle runners.

Fixture producers return an aggregate row computed from their own input data.
The adapter supplies only the transport envelope; actual field binding and
semantic approval remain in the production verifier. Existing structured
responses, including intentionally incomplete responses, pass through intact.
"""
from functools import lru_cache, wraps


@lru_cache(maxsize=None)
def complete_semantic_probe_verifier(verifier):
    if verifier is None:
        return None

    @wraps(verifier)
    def run(request):
        value = verifier(request)
        if isinstance(value, dict) and 'structured' not in value and any(
                key in value for key in ('sampled_events', 'populated_events', 'recognized_events')):
            return {'structured': {'results': [value], 'total_rows': 1, 'truncated': False}}
        return value

    return run
