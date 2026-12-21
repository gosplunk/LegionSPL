"""TLS verification including SSH-bootstrapped identity for legacy management certs."""
import hashlib
import http.client
import ssl
import urllib.request

class NamedHTTPS(http.client.HTTPSConnection):
    def __init__(self,*args,server_name=None,pin=None,**kwargs):
        self.server_name=server_name;self.pin=pin;super().__init__(*args,**kwargs)
    def connect(self):
        # Same socket handling as HTTPSConnection, with an explicit verified name.
        http.client.HTTPConnection.connect(self)
        self.sock=self._context.wrap_socket(self.sock,server_hostname=self.server_name or self.host)
        if self.pin and hashlib.sha256(self.sock.getpeercert(binary_form=True)).hexdigest()!=self.pin:
            self.sock.close();raise ssl.SSLCertVerificationError('SSH-bootstrapped leaf certificate fingerprint changed')

class NamedHandler(urllib.request.HTTPSHandler):
    def __init__(self,context,server_name,pin):
        super().__init__(context=context);self.name=server_name;self.pin=pin
    def https_open(self,req):
        def connection(*args,**kwargs):return NamedHTTPS(*args,server_name=self.name,pin=self.pin,**kwargs)
        return self.do_open(connection,req,context=self._context)

def verified_opener(ca_file,server_name=None,pin=None):
    context=ssl.create_default_context(cafile=ca_file)
    # Splunk's existing CA predates modern CA extension requirements. Certificate
    # chain, dates, hostname and an SSH-verified exact leaf pin remain mandatory.
    if server_name:
        if not pin:raise ValueError('Legacy TLS name override requires a leaf fingerprint')
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return urllib.request.build_opener(urllib.request.ProxyHandler({}),NamedHandler(context,server_name,pin))
