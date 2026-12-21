#!/usr/bin/env python3
"""Scoped HTTPS front door for fixed local Splunk Web and companion API targets.

No arbitrary proxy targets, redirects to external services, access-body logging or
TLS bypass. Deploy as an unprivileged systemd user with an application CA/leaf.
"""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import ssl
from urllib.parse import urlsplit

HOP = {'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade'}
MAXIMUM = 16 * 1024 * 1024


class Gateway(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'LegionCompanionGateway/1.1'
    sys_version = ''

    def log_message(self, *args):
        pass  # Native services retain their own protected authentication diagnostics.

    def proxy(self):
        path = urlsplit(self.path)
        if path.scheme or path.netloc or not self.path.startswith('/') or self.path.startswith('//'):
            self.send_error(400); return
        if self.headers.get('Transfer-Encoding'):
            self.send_error(400); return
        try: length = int(self.headers.get('Content-Length', '0'))
        except ValueError: self.send_error(400); return
        if length < 0 or length > MAXIMUM:
            self.send_error(413); return
        if path.path.startswith('/services/'):
            if not (path.path.startswith('/services/legion_companion/v1/') or path.path in ['/services/mcp', '/services/search/parser', '/services/authentication/current-context']):
                self.send_error(404); return
            context = self.server.management_context
            connection = http.client.HTTPSConnection(self.server.options['management_tls_name'], 8089, context=context, timeout=120 if path.path=='/services/mcp' else 15)
            connection._create_connection = lambda address, timeout, *a, **kw: socket.create_connection(('127.0.0.1', 8089), timeout)
        else:
            connection = http.client.HTTPConnection('127.0.0.1', 8000, timeout=30)
        self.connection.settimeout(30)
        try:
            body = self.rfile.read(length) if length else None
            if body is not None and len(body) != length:
                self.send_error(400); return
            headers = {key: value for key, value in self.headers.items() if key.lower() not in HOP | {'host', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto'}}
            headers['Host'] = self.server.options['public_host']
            headers['X-Forwarded-Host'] = self.server.options['public_host']
            headers['X-Forwarded-Proto'] = 'https'
            headers['Connection'] = 'close'
            connection.request(self.command, self.path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read(32 * 1024 * 1024 + 1)
            if len(payload) > 32 * 1024 * 1024:
                self.send_error(502); return
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() in HOP | {'content-length', 'strict-transport-security', 'server'}: continue
                if key.lower() == 'location':
                    target = urlsplit(value)
                    if target.hostname in ['127.0.0.1', 'localhost', self.server.options['public_host'].split(':')[0]] and target.port in [8000, int(self.server.options['public_host'].rsplit(':',1)[1])]:
                        value = 'https://' + self.server.options['public_host'] + target.path + ('?' + target.query if target.query else '')
                if key.lower() == 'set-cookie' and '; secure' not in value.lower(): value += '; Secure'
                self.send_header(key, value)
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('Strict-Transport-Security', 'max-age=86400')
            self.send_header('Content-Security-Policy', 'upgrade-insecure-requests')
            self.send_header('Connection', 'close')
            self.end_headers()
            if self.command != 'HEAD': self.wfile.write(payload)
        except (OSError, ssl.SSLError, http.client.HTTPException):
            self.send_error(502, 'Configured local service is unavailable')
        finally:
            self.close_connection = True
            connection.close()

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = proxy


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', required=True)
    args = parser.parse_args()
    with open(args.config) as stream: options = json.load(stream)
    server = ThreadingHTTPServer((options.get('listen', '0.0.0.0'), options.get('port', 9444)), Gateway)
    server.options = options
    server.management_context = ssl.create_default_context(cafile=options['management_ca'])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(options['certificate'], options['private_key'])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == '__main__': main()
