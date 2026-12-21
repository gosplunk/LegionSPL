#!/usr/bin/env python3
"""Run a finite verification command in a disposable Git worktree under /tmp.

The worktree is removed without force on success, failure, or timeout. If a
command leaves non-ignored changes, Git preserves the checkout for recovery and
this wrapper reports its path rather than discarding those changes.
"""
from __future__ import annotations
import argparse
import math
import os
from pathlib import Path
import signal
import subprocess
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', default='HEAD')
    parser.add_argument('--timeout', type=float, default=1800)
    parser.add_argument('--temporary-root', default='/tmp/codex-smith-verification')
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command or not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('provide a command and a positive finite timeout')
    repo = Path(subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip())
    source = subprocess.check_output(['git', 'rev-parse', '--verify', args.source + '^{commit}'], cwd=repo, text=True).strip()
    temporary_root = Path(args.temporary_root).resolve()
    if not temporary_root.is_relative_to(Path('/tmp')):
        parser.error('temporary-root must be under /tmp')
    temporary_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix=source[:12] + '-', dir=temporary_root))
    added = False
    status = 1
    try:
        subprocess.run(['git', 'worktree', 'add', '--detach', str(directory), source], cwd=repo, check=True, timeout=60)
        added = True
        print(f'Verification source: {source}; checkout: {directory}', flush=True)
        process = subprocess.Popen(command, cwd=directory, start_new_session=True)
        try:
            status = process.wait(timeout=args.timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
            print(f'Verification timed out after {args.timeout:g}s', flush=True)
            status = 124
    finally:
        if added:
            cleanup = subprocess.run(['git', 'worktree', 'remove', str(directory)], cwd=repo, timeout=60, check=False)
            if cleanup.returncode:
                print(f'Checkout retained for recovery: {directory}; inspect changes before removing', flush=True)
                if status == 0:
                    status = 1
        elif directory.exists():
            try:
                directory.rmdir()
            except OSError:
                print(f'Incomplete checkout retained for recovery: {directory}', flush=True)
    return status


if __name__ == '__main__':
    raise SystemExit(main())
