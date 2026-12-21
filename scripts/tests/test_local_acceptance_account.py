"""Exercise the local command against the existing account/hash/persistence service."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'scripts')]
import web_ui_server as service
spec = importlib.util.spec_from_file_location('local_acceptance_account', ROOT / 'tools/local_acceptance_account.py')
admin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(admin)


class AccountCommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'ui.env'
        self.env = patch.dict(os.environ, {}, clear=True)
        self.env.start()
        self.config = patch.object(service, 'UI_ENV_PATH', self.path)
        self.config.start()
        self.existing = {'admin': {'password': service._hash_password('existing-private-password'), 'role': 'admin'}}
        service._persist_auth_users(self.existing)
        self.name = 'legion-dev-acceptance-20261024T161800Z-abcdef'
        self.password = 'only-test-password-with-more-than-32-characters'

    def tearDown(self):
        self.config.stop()
        self.env.stop()
        self.tmp.cleanup()

    def test_roundtrip_hash_and_existing_accounts_preserved(self):
        result = admin.manage_account(service, 'create', self.name, self.password)
        users = service._load_auth_users()
        self.assertEqual(users['admin'], self.existing['admin'])
        self.assertEqual(users[self.name]['role'], 'analyst')
        self.assertNotIn(self.password, self.path.read_text())
        self.assertTrue(service._password_matches(users[self.name]['password'], self.password))
        self.assertTrue(result['reload_required'])
        admin.manage_account(service, 'remove', self.name, self.password)
        self.assertEqual(service._load_auth_users(), self.existing)

    def test_refuses_existing_user_and_foreign_removal(self):
        admin.manage_account(service, 'create', self.name, self.password)
        before = self.path.read_bytes()
        for action, name, password in [('create', self.name, self.password), ('remove', self.name, 'wrong-password-longer-than-32-characters'), ('remove', 'admin', self.password)]:
            with self.assertRaises(ValueError):
                admin.manage_account(service, action, name, password)
            self.assertEqual(self.path.read_bytes(), before)

    def test_secret_permissions_and_symlinks(self):
        p = Path(self.tmp.name) / 'secret'
        p.write_text(json.dumps({'username': self.name, 'password': self.password}))
        p.chmod(0o644)
        with self.assertRaises(ValueError): admin.read_secret(p)
        p.chmod(0o600)
        self.assertEqual(admin.read_secret(p)['username'], self.name)
        link = p.with_name('link'); link.symlink_to(p)
        with self.assertRaises(ValueError): admin.read_secret(link)

    def test_role_restricted_visual_acceptance_and_owned_cleanup(self):
        for role in ('ops', 'admin'):
            result = admin.manage_account(service, 'create', self.name, self.password, role)
            self.assertEqual(result['role'], role)
            self.assertEqual(service._load_auth_users()[self.name]['role'], role)
            before = self.path.read_bytes()
            with self.assertRaises(ValueError):
                admin.manage_account(service, 'remove', self.name, self.password)
            self.assertEqual(self.path.read_bytes(), before)
            admin.manage_account(service, 'remove', self.name, self.password, role)
            self.assertEqual(service._load_auth_users(), self.existing)
        with self.assertRaises(ValueError):
            admin.manage_account(service, 'create', self.name, self.password, 'unknown')
