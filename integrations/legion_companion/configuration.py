"""Optional integration settings, encrypted credentials and bounded directional checks.

Deployment targets and trust files are installed by the operator, outside source.
An admin cannot turn this form into an arbitrary credential-bearing HTTP client.
"""
from copy import deepcopy
from pathlib import Path
from threading import RLock
import base64
import hashlib
import hmac
import json
import os
import time
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken
from legion_companion import contracts as c
from legion_companion.transport import HTTPSJSON


class Configuration:
    def __init__(self, directory, http_factory=HTTPSJSON):
        self.root = Path(directory)
        self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        c.require(self.root.stat().st_uid == os.geteuid() and self.root.stat().st_mode & 0o077 == 0,
                  'Companion settings directory must be private.', 'configuration', 503)
        self.lock = RLock()
        keyfile = self.root / 'secrets.key'
        try:
            fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(Fernet.generate_key())
                stream.flush(); os.fsync(stream.fileno())
        c.require(keyfile.stat().st_mode & 0o077 == 0, 'Secret key permissions must be 0600.', 'configuration', 503)
        self.key = keyfile.read_bytes()
        self.fernet = Fernet(self.key)
        self.http_factory = http_factory
        self.cache = None
        self.checked_at = 0
        self.last_success = self._read('last-check.json', {}).get('last_success')

    def _read(self, name, default):
        path = self.root / name
        return json.loads(path.read_text()) if path.exists() else deepcopy(default)

    def _write(self, name, value):
        target = self.root / name
        temporary = self.root / (name + '.new')
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, target)
        fd = os.open(self.root, os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)

    def managed(self):
        return self._read('managed.json', {})

    def settings(self):
        return self._read('settings.json', {'enabled': False, 'display_name': 'Legion case workspace',
            'connection_id': 'splunk-primary'})

    def secret(self, name, settings=None):
        value = (settings or self.settings()).get('secrets', {}).get(name)
        if not value: return ''
        try: return self.fernet.decrypt(value.encode()).decode()
        except (InvalidToken, ValueError):
            raise c.Error('configuration', 'A managed integration secret cannot be decrypted.', 503)

    def csrf(self, user, cookie):
        return hmac.new(self.key, (user + '\0' + cookie).encode(), hashlib.sha256).hexdigest()

    def verify_csrf(self, user, cookie, value):
        c.require(isinstance(value, str) and hmac.compare_digest(self.csrf(user, cookie), value),
                  'Refresh Configuration before changing companion settings.', 'csrf_failed', 403)

    def _origin(self, value):
        url = urlsplit(value)
        c.require(url.scheme == 'https' and url.hostname and url.path in ('', '/') and
                  not url.username and not url.password and not url.query and not url.fragment,
                  'Choose an HTTPS origin from the managed deployment targets.', 'unsafe_target')
        return value.rstrip('/')

    def candidate(self, changes):
        c.fields(changes, ['enabled', 'display_name', 'connection_id', 'api_url', 'web_url',
                          'credential', 'rotate_credential', 'principal_mappings'])
        current = self.settings()
        candidate = deepcopy(current)
        if changes.get('enabled') is False:
            candidate['enabled'] = False
            return candidate
        managed = self.managed()
        for key in ['api_url', 'web_url']:
            value = changes.get(key, current.get(key, managed.get(key, '')))
            c.require(self._origin(value) == self._origin(managed.get(key, '')),
                      'This endpoint is not an approved deployment target.', 'unsafe_target', 403)
            candidate[key] = value.rstrip('/')
        candidate['connection_id'] = changes.get('connection_id', 'splunk-primary')
        c.require(candidate['connection_id'] == 'splunk-primary', 'Select the existing Splunk Search Connection.')
        candidate['display_name'] = c.text(changes.get('display_name', current.get('display_name')), 200, 'display name')
        candidate['enabled'] = changes.get('enabled', current.get('enabled', False)) is True
        candidate['principal_mappings'] = changes.get('principal_mappings', current.get('principal_mappings', managed.get('principal_mappings', {})))
        mappings = candidate['principal_mappings']
        c.require(isinstance(mappings, dict) and 0 < len(mappings) <= 100 and len(set(mappings.values())) == len(mappings),
                  'Explicit unambiguous Splunk-to-Legion principal mappings are required.')
        for key, value in mappings.items(): c.text(key, 200); c.text(value, 200)
        # Managed execution mappings are deliberately independent of ordinary search credentials.
        c.require(set(mappings.items()) <= set(managed.get('principal_mappings', {}).items()),
                  'Principal mappings require an approved deployment identity.', 'forbidden', 403)
        if changes.get('credential'):
            c.require(changes.get('rotate_credential') is True, 'Explicit credential rotation is required.')
            c.text(changes['credential'], 4096, 'credential')
            candidate.setdefault('secrets', {})['splunk'] = self.fernet.encrypt(changes['credential'].encode()).decode()
        return candidate

    def http(self, settings=None):
        settings = settings or self.settings()
        c.require(settings.get('enabled'), 'Companion integration is disabled.', 'disabled', 503)
        return self.http_factory(settings['api_url'], self.secret('splunk', settings),
                                 ca_bundle=self.managed()['ca_bundle'], timeout=6)

    def public(self, settings=None):
        settings = settings or self.settings()
        managed = self.managed()
        return {**{k: v for k, v in settings.items() if k != 'secrets'},
            'credential_saved': bool(settings.get('secrets', {}).get('splunk')),
            'trust': 'Managed application CA; certificate chain and hostname verified',
            'workspace_id': managed.get('workspace_id'), 'instance_id': managed.get('instance_id'),
            'origin_instance_id': managed.get('origin_instance_id'),
            'approved_targets': {k: managed.get(k, '') for k in ['api_url', 'web_url']}}

    def check(self, settings=None, force=False):
        with self.lock:
            candidate = settings or self.settings()
            if not candidate.get('enabled'):
                return {'state': 'disabled' if self.managed() and candidate.get('api_url') and self.secret('splunk',candidate) else 'not_configured', 'message': 'Optional companion integration is disabled.',
                        'checked_at': c.now(), 'last_success': self.last_success, 'capabilities': {}}
            if settings is None and not force and self.cache and time.time() - self.checked_at < 30:
                return deepcopy(self.cache)
            result = {'state': 'checking', 'checked_at': c.now(), 'last_success': self.last_success,
                      'directions': {}, 'capabilities': {}}
            try:
                remote = self.http(candidate).request('GET', '/services/legion_companion/v1/capabilities')
                managed = self.managed()
                c.require(remote.get('schema_version') == c.PROTOCOL and remote.get('workspace_id') == managed['workspace_id']
                          and remote.get('instance_id') == managed['instance_id']
                          and managed['origin_instance_id'] in remote.get('origin_instances', []),
                          'Contract or workspace/instance identity differs.', 'version_mismatch', 503)
                c.require(remote.get('principal_mappings_sha256')==c.digest(candidate.get('principal_mappings',{})),
                          'Principal mappings differ between Legion and the native companion. Align the approved maps before linking.', 'permission_denied',403)
                result['principal_mapping_status']='Approved maps align; native users and access are rechecked on each operation.'
                result['directions']['legion_to_splunk'] = 'authenticated'
                reverse = remote.get('legion', {})
                linked = reverse.get('available') is True and reverse.get('workspace_id') == managed['workspace_id'] and reverse.get('origin_instance_id') == managed['origin_instance_id']
                result['directions']['splunk_to_legion'] = 'authenticated' if linked else 'unavailable'
                features = reverse.get('features', {}) if linked else {}
                permissions = set(remote.get('capabilities', []))
                publish = 'legion_case_publish' in permissions or 'legion_case_admin' in permissions
                result['capabilities'] = {'case_publish_read': publish, 'notes_import_continuation': bool(linked and features.get('import_case')),
                    'attachments': remote.get('features', {}).get('images') is True,
                    'surrounding_evidence': features.get('collect_evidence') is True,
                    'case_review': features.get('review_case') is True,
                    'image_analysis': features.get('vision') is True and features.get('analyze_attachments') is True}
                result['package_version'] = remote.get('version')
                result['contract_version'] = remote['schema_version']
                result['state'] = 'linked_available' if linked and all(result['capabilities'].values()) else 'linked_limited'
                if not linked: result['state'] = 'unreachable'
                result['message'] = 'Authenticated link; individual capabilities reflect configured readiness. Qualification receipts are reported separately.' if linked else 'Legion can reach Splunk; Splunk could not authenticate the return connection. Check its managed Legion endpoint and secret.'
                if linked:
                    self.last_success = result['checked_at']; result['last_success'] = self.last_success
            except c.Error as exc:
                result['state'] = ('authentication_failed' if exc.status == 401 else 'permission_denied' if exc.status == 403 else
                                   'tls_validation_failed' if exc.code == 'tls_validation_failed' else
                                   'incompatible_contract' if exc.code in ['version_mismatch', 'unsupported_schema'] else 'unreachable')
                result['message'] = exc.message
            result['qualification'] = self._read('qualification.json', {})
            self._write('last-check.json', result)
            if settings is None:
                self.cache = deepcopy(result); self.checked_at = time.time()
            return result

    def update(self, changes, test_only=False):
        with self.lock:
            candidate = self.candidate(changes)
            if candidate.get('enabled'):
                checked = self.check(candidate, force=True)
                c.require(checked['state'] in ['linked_available', 'linked_limited'],
                          checked['message'], checked['state'], 409)
            else:
                checked = self.check(candidate)
            if not test_only:
                self._write('settings.json', candidate)
                self.cache = None
            return {'settings': self.public(candidate), 'status': checked, 'saved': not test_only}

    def qualify(self, capability, receipt):
        with self.lock:
            qualifications = self._read('qualification.json', {})
            qualifications[capability] = {'at': c.now(), 'operation_id': receipt.get('operation_id'), 'state': receipt.get('state')}
            if capability=='image_analysis':
                c.require(receipt.get('continuation_confirmed') is True and receipt.get('native_activity_id'),
                          'Image qualification requires an imported native analysis receipt.','invalid_receipt',409)
                qualifications[capability].update({key:receipt[key] for key in
                    ['native_activity_id','native_case_key','case_revision','continuation_confirmed']})
                qualifications[capability]['actual_calls']=receipt['analysis']['actual_calls']
                qualifications[capability]['coverage']=receipt['analysis']['coverage']
            self._write('qualification.json', qualifications)
            self.cache=None
