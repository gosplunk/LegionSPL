"""Actual Legion initialization and normal-session configuration handlers."""
import os
from pathlib import Path
import threading
from urllib.parse import urlsplit
from legion_companion import contracts as c
from .configuration import Configuration
from .endpoint import Endpoint
from .exchange import Exchange
from .exporter import Exporter
from .publisher import PublisherClient
from .verifier import BrokerVerifier
from .workflow import Workflow


class Runtime:
    def __init__(self, directory, service):
        self.configuration = Configuration(directory)
        self.service = service
        self.lock = threading.RLock()
        self._endpoint = None
        self._generation = None

    def endpoint(self):
        with self.lock:
            configuration = self.configuration
            managed, settings = configuration.managed(), configuration.settings()
            if not managed or not configuration.secret('legion', settings): return None
            generation = c.digest({'managed': managed, 'settings': settings})
            if generation == self._generation: return self._endpoint
            # Capability handshakes are authenticated even while disabled. All
            # content and execution routes separately require enabled settings.
            transport_settings = dict(settings, enabled=True, api_url=settings.get('api_url', managed['api_url']))
            http = configuration.http(transport_settings)
            exchange = Exchange(configuration.root / 'exchange.sqlite', managed,
                                BrokerVerifier(http, settings.get('principal_mappings', managed['principal_mappings'])))
            exporter = Exporter(exchange, managed)
            exchange.load_local_authorized = exporter
            exchange.workflow = Workflow(exchange, exporter, self.service, managed)
            endpoint = Endpoint(exchange, configuration.secret('legion', settings))
            endpoint.public_origin = managed['legion_url']
            endpoint.enabled = lambda: configuration.settings().get('enabled') is True
            endpoint.broker_for_principal = lambda principal: PublisherClient(configuration.http(), principal)
            endpoint.configuration = configuration
            self._endpoint, self._generation = endpoint, generation
            return endpoint

    def handle(self, handler, method):
        path = urlsplit(handler.path).path
        if path.startswith('/api/config/companion'):
            if not handler._require_auth(api_mode=True) or not handler._require_admin_role({}): return True
            user = handler._authenticated_user() or {}
            c.require(user.get('username') not in [None, '', 'auth_disabled'], 'Normal admin authentication required.', 'unauthenticated', 401)
            configuration = self.configuration
            try:
                cookie = handler.headers.get('Cookie', '')
                if method == 'GET' and path == '/api/config/companion':
                    result = {'settings': configuration.public(), 'status': configuration.check(),
                              'csrf': configuration.csrf(user['username'], cookie)}
                elif method == 'POST':
                    from model_lab_ui import same_origin_mutation
                    c.require(same_origin_mutation(handler.headers), 'Same-origin JSON is required.', 'forbidden', 403)
                    configuration.verify_csrf(user['username'], cookie, handler.headers.get('X-Companion-CSRF'))
                    payload = handler._read_json_body(max_bytes=16384)
                    if path == '/api/config/companion/refresh':
                        c.fields(payload, [])
                        result = {'settings': configuration.public(), 'status': configuration.check(force=True)}
                    else:
                        c.require(path in ['/api/config/companion/test', '/api/config/companion/save'], 'Unknown configuration action.', 'not_found', 404)
                        result = configuration.update(payload, test_only=path.endswith('/test'))
                else: raise c.Error('not_found', 'Unknown configuration action.', 404)
                handler._json(200, result)
            except c.Error as exc: handler._json(exc.status, exc.body())
            return True
        if path == '/companion/link' and method == 'GET':
            if not handler._require_auth(api_mode=True): return True
            handler._json(200, {'enabled': self.configuration.settings().get('enabled') is True,
                                'origin': self.configuration.managed().get('legion_url', '')})
            return True
        if path.startswith('/api/companion/v1/') or path.startswith('/companion/'):
            try:
                endpoint = self.endpoint()
                c.require(endpoint is not None, 'Optional companion is not configured.', 'not_configured', 503)
                if path != '/api/companion/v1/capabilities':
                    c.require(endpoint.enabled(), 'Optional companion integration is disabled.', 'disabled', 503)
                handler.server.companion_endpoint = endpoint
                from .mount import handle
                return handle(handler, method)
            except c.Error as exc:
                handler._json(exc.status, exc.body()); return True
            except Exception:
                handler._json(503, c.Error('configuration', 'Companion initialization is unavailable; ordinary Investigation remains independent.', 503).body()); return True
        return False

    def local_allowed(self, user, case_id):
        # Do not require remote health to protect locally owned source cases.
        from .exporter import Exporter
        exporter = object.__new__(Exporter)
        return exporter.allowed(user, case_id)


def initialize(server, service):
    directory = os.environ.get('LEGION_COMPANION_CONFIG_DIR', '/app/config/companion')
    try:
        runtime = Runtime(directory, service)
        server.companion_runtime = runtime
        # Prepare private exchange schemas during authorized service startup,
        # rather than provisioning storage during a connection test.
        try: runtime.endpoint()
        except Exception: pass  # Configuration diagnostics remain available.
        managed = runtime.configuration.managed()
        if managed.get('tls_cert_file') and managed.get('tls_key_file'):
            import ssl
            from http.server import ThreadingHTTPServer
            parsed = urlsplit(managed['legion_url'])
            listener = ThreadingHTTPServer((managed.get('listen_address', '0.0.0.0'), parsed.port or 443), server.RequestHandlerClass)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(managed['tls_cert_file'], managed['tls_key_file'])
            listener.socket = context.wrap_socket(listener.socket, server_side=True)
            listener.tls_enabled = True
            listener.companion_runtime = runtime
            threading.Thread(target=listener.serve_forever, name='legion-companion-https', daemon=True).start()
            server.companion_tls_listener = listener
        return runtime
    except Exception:
        # Health/config failure must not prevent the required Splunk Search connection.
        print('Optional Splunk companion unavailable: inspect its private managed configuration.')
        return None
