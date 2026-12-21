"""Declared synthetic metadata for adapter tests; never probes live runners."""
from scripts.inference_capabilities import resolve_capabilities


def declared_ollama_capabilities(*, shared_budget=False, controls=(False, True)):
    def metadata(connection, path, **kwargs):
        if path == '/api/version':
            return {'version': 'fixture-version'}
        body = {'capabilities': ['completion', 'tools'], 'digest': 'fixture-exact-artifact'}
        if controls:
            body['thinking'] = {'values': list(controls), 'default': True if True in controls else controls[0]}
        return body
    return resolve_capabilities({'provider': 'ollama', 'runner': 'ollama',
                                 'endpoint': 'http://capability.fixture:11434'},
                                'fixture-exact-model', fetch=metadata,
                                overrides={'shared_output_budget': shared_budget}, refresh=True)
