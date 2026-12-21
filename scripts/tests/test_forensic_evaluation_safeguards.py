"""Synthetic regressions: never read real protected evaluation material."""
from __future__ import annotations

import os
import tempfile
import unittest
import sys
from pathlib import Path
from unittest.mock import patch

from public_validation_guard import ProtectedEvaluationAccessError, protected_access_trap
from run_semantic_compositional_v2 import main, run


class ForensicEvaluationSafeguards(unittest.TestCase):
    def test_default_trap_blocks_new_holdout_locations(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for relative in (
                'benchmarks/natural_language_semantic_holdout_v1.json',
                'artifacts/protected/spl_specialization_holdout_v1/cases.jsonl',
            ):
                sentinel = root / relative
                sentinel.parent.mkdir(parents=True, exist_ok=True)
                sentinel.write_text('synthetic')
                with self.subTest(relative=relative), protected_access_trap(root=root):
                    with self.assertRaises(ProtectedEvaluationAccessError):
                        sentinel.read_text()

    def test_symlink_cannot_alias_protected_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sentinel = root / 'protected.json'
            sentinel.write_text('synthetic')
            alias = root / 'public.json'
            alias.symlink_to(sentinel)
            with protected_access_trap(root=root, protected_files=(sentinel,)):
                with self.assertRaises(ProtectedEvaluationAccessError):
                    alias.read_text()

    def test_dir_fd_cannot_rebase_protected_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sentinel = root / 'protected.json'
            sentinel.write_text('synthetic')
            descriptor = os.open(root, os.O_RDONLY)
            try:
                with protected_access_trap(root=root, protected_files=(sentinel,)):
                    with self.assertRaises(ProtectedEvaluationAccessError):
                        opened = os.open('protected.json', os.O_RDONLY, dir_fd=descriptor)
                        os.close(opened)
            finally:
                os.close(descriptor)

    def test_holdout_runner_requires_gate_before_any_read(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(Path, 'read_text', return_value='{"cases": []}') as read:
            with self.assertRaises(PermissionError):
                run(['holdout'])
            read.assert_not_called()

    def test_explicit_protected_runner_remains_available(self):
        with patch.dict(os.environ, {'AGTSMITH_PROTECTED_EVAL_ACCESS': '1'}), patch.object(Path, 'read_text', return_value='{"cases": []}') as read:
            self.assertEqual(run(['holdout'])['summary']['total'], 0)
            read.assert_called_once()

    def test_default_cli_only_selects_public(self):
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(sys, 'argv', ['semantic-eval', '--output', str(Path(temporary) / 'report.json')]), patch('run_semantic_compositional_v2.run', return_value={'summary': {'passed': 0, 'total': 0}}) as runner, patch('builtins.print'):
                self.assertEqual(main(), 0)
                runner.assert_called_once_with(['public'])

    def test_protected_directory_traversal_alias_is_blocked(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protected = root / 'artifacts/protected'
            protected.mkdir(parents=True)
            alias = root / 'public'
            alias.symlink_to(protected, target_is_directory=True)
            with protected_access_trap(root=root):
                with self.assertRaises(ProtectedEvaluationAccessError):
                    list(alias.iterdir())

    def test_open_descriptor_cannot_alias_protected_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sentinel = root / 'protected.json'
            sentinel.write_text('synthetic')
            descriptor = os.open(sentinel, os.O_RDONLY)
            try:
                with protected_access_trap(root=root, protected_files=(sentinel,)):
                    with self.assertRaises(ProtectedEvaluationAccessError):
                        open(descriptor, closefd=False)
            finally:
                os.close(descriptor)
