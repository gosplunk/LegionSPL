"""Private, bounded receipts for explicitly verified inference controls.

No endpoint calls, credentials, prompts, generated content or assignments are
stored. Metadata discovery must establish the complete identity before reuse.
"""
from __future__ import annotations

import hashlib
import fcntl
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading
import time

DEFAULT_DIRECTORY = Path(__file__).resolve().parent.parent / 'artifacts' / 'inference-compatibility'
MAX_RECEIPTS = 256
MAX_RECEIPT_BYTES = 16384
_HEX = re.compile(r'[a-f0-9]{64}')
_PROOF_ID = re.compile(r'[a-f0-9]{32}')
_LOCK = threading.RLock()
_REVOKED_PROOFS: set[str] = set()
_NARROWED_EXPIRIES: dict[str, float] = {}


LEGACY_TTL_SECONDS = 3600.0
PROOF_VERSION = '2.0'


def proof_ttl_seconds() -> float | None:
    """Unset means identity-bound; an explicit finite operator limit still wins."""
    from scripts.runtime_config import get_runtime_setting
    try:
        configured = get_runtime_setting('MODEL_COMPATIBILITY_PROOF_TTL_SECONDS', '')
        if configured is None or isinstance(configured, str) and not configured.strip():
            return None
        value = float(configured)
        return value if math.isfinite(value) and 60 <= value <= 86400 else LEGACY_TTL_SECONDS
    except (TypeError, ValueError):
        return LEGACY_TTL_SECONDS


def new_proof_validity(issued: float, *, identity_complete: bool) -> dict:
    ttl = proof_ttl_seconds()
    if ttl is None and not identity_complete:
        ttl = LEGACY_TTL_SECONDS
    return {'version': PROOF_VERSION,
            'proof_id': secrets.token_hex(16),
            'validity_policy': 'identity_bound' if ttl is None else 'finite_ttl',
            'validity_ttl_seconds': ttl, 'verified_at_epoch': issued,
            'expires_at_epoch': None if ttl is None else issued + ttl}


def proof_is_current(receipt: dict, *, now=None) -> bool:
    """Validate lifetime without promoting legacy receipts or refreshing age."""
    now = time.time() if now is None else now
    if not _lifetime_current(receipt, now):
        return False
    key = receipt.get('identity_sha256')
    if isinstance(key, str) and _HEX.fullmatch(key) and receipt.get('durable_receipt') is not False:
        # Another backend worker may have revoked or replaced this issuance.
        # A process-local snapshot is never sufficient for durable applicability.
        with _locked_directory() as directory:
            if directory is None:
                return False
            current = _read(directory / (key + '.json'))
            if (not current or _proof_identifier(current) != _proof_identifier(receipt)
                    or current.get('identity_sha256') != key
                    or any(current.get(name) != receipt.get(name) for name in
                           ('verification_settings', 'verified_at_epoch', 'verified_at'))
                    or not _lifetime_current(current, now)):
                return False
            narrowed = _narrow_lifetime(current)
            if narrowed != current and not _atomic_write(directory, key, narrowed):
                return False
            receipt.update({name: narrowed[name] for name in ('version', 'validity_policy',
                'validity_ttl_seconds', 'expires_at_epoch') if name in narrowed})
            return _lifetime_current(narrowed, now)
    # Incomplete identities cannot persist. Retain any stricter policy already
    # observed for their issuance across in-process copies as well.
    with _LOCK:
        narrowed = _narrow_lifetime(receipt)
        identifier = _proof_identifier(receipt)
        expiry = narrowed.get('expires_at_epoch')
        if identifier and isinstance(expiry, (int, float)):
            expiry = min(expiry, _NARROWED_EXPIRIES.get(identifier, expiry))
            _NARROWED_EXPIRIES[identifier] = expiry
        return _lifetime_current(narrowed, now) and (expiry is None or now < expiry)


def _narrow_lifetime(receipt):
    ttl = proof_ttl_seconds()
    narrowed = dict(receipt)
    if ttl is not None:
        expiry = receipt['verified_at_epoch'] + ttl
        previous = receipt.get('expires_at_epoch')
        if previous is None or expiry < previous:
            narrowed['expires_at_epoch'] = expiry
            if receipt.get('version') == PROOF_VERSION:
                narrowed.update(validity_policy='finite_ttl', validity_ttl_seconds=ttl)
    return narrowed


def _lifetime_current(receipt: dict, now) -> bool:
    issued, expires = receipt.get('verified_at_epoch'), receipt.get('expires_at_epoch')
    if any(isinstance(v, bool) or not isinstance(v, (float, int)) or not math.isfinite(v)
           for v in (issued, now)) or now < issued:
        return False
    identifier = _proof_identifier(receipt)
    if not identifier or identifier in _REVOKED_PROOFS:
        return False
    version = receipt.get('version', '1.0')
    if version == PROOF_VERSION:
        mode, ttl = receipt.get('validity_policy'), receipt.get('validity_ttl_seconds')
        if mode == 'identity_bound':
            return expires is None and ttl is None
        if (mode != 'finite_ttl' or isinstance(ttl, bool) or not isinstance(ttl, (float, int))
                or not math.isfinite(ttl) or not 60 <= ttl <= 86400):
            return False
        if expires != issued + ttl:
            return False
    elif version != '1.0':
        return False
    # Every legacy receipt retains its original finite expiry, even after the
    # default policy changes. Only another successful explicit test can renew it.
    return (not isinstance(expires, bool) and isinstance(expires, (float, int))
            and math.isfinite(expires) and issued < expires and now < expires)


def proof_uses_current_policy(receipt: dict) -> bool:
    ttl = proof_ttl_seconds()
    return (receipt.get('version') == PROOF_VERSION
            and receipt.get('validity_policy') == ('identity_bound' if ttl is None else 'finite_ttl')
            and receipt.get('validity_ttl_seconds') == ttl)


def _proof_identifier(receipt: dict) -> str | None:
    identifier = receipt.get('proof_id')
    if identifier is not None:
        return identifier if isinstance(identifier, str) and _PROOF_ID.fullmatch(identifier) else None
    # Legacy receipts had no issuance token. Include their exact bound identity
    # and verification evidence so counterevidence cannot affect another role.
    try:
        raw = {key: receipt.get(key) for key in ('identity_sha256', 'verification_settings',
                                               'verified_at_epoch', 'verified_at')}
        return hashlib.sha256(json.dumps(raw, sort_keys=True, allow_nan=False).encode()).hexdigest()
    except (ValueError, TypeError, RecursionError):
        return None


def revoke_proof(receipt: dict) -> bool:
    """Retire only this contradicted issuance, including already-held snapshots."""
    identifier = _proof_identifier(receipt)
    if not identifier:
        return False
    with _locked_directory() as directory:
        _REVOKED_PROOFS.add(identifier)
        key = receipt.get('identity_sha256')
        if isinstance(key, str) and _HEX.fullmatch(key) and directory is not None:
            path = directory / (key + '.json')
            current = _read(path)
            # A newer successful verification may already have replaced it.
            if current and _proof_identifier(current) == identifier:
                try:
                    path.unlink()
                except OSError:
                    pass  # In-process revocation still prevents reuse.
    return True


@contextmanager
def _locked_directory(*, create=False):
    """One private lock serializes compare/write/delete across backend workers."""
    with _LOCK:
        directory, fd = _directory(create=create), None
        try:
            if directory is not None:
                fd = os.open(directory / '.lock', os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise OSError('private_compatibility_lock_unavailable')
                fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            if fd is not None:
                os.close(fd)
            fd, directory = None, None
        try:
            yield directory
        finally:
            if fd is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)


def _directory(*, create=False):
    path = Path(DEFAULT_DIRECTORY)
    try:
        if create:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return None
        return path
    except OSError:
        return None


def proof_key(partition: str, identity: dict) -> str | None:
    if not _HEX.fullmatch(partition or '') or any(not identity.get(k) for k in (
            'endpoint', 'provider', 'runner', 'model_id', 'runner_version', 'model_digest', 'metadata_fingerprint')):
        return None
    return hashlib.sha256(json.dumps({'partition': partition, 'identity': identity},
        sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _read(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
        with os.fdopen(fd, 'r') as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_size > MAX_RECEIPT_BYTES):
                return None
            value = json.load(handle)
        return value if isinstance(value, dict) else None
    except (OSError, ValueError, UnicodeError, RecursionError):
        return None


def load_proof(partition: str, identity: dict, *, now=None):
    key, directory = proof_key(partition, identity), _directory()
    if not key or directory is None:
        return None
    receipt = _read(directory / (key + '.json'))
    if not receipt or receipt.get('version') not in ('1.0', PROOF_VERSION) or receipt.get('identity_sha256') != key:
        return None
    if not proof_is_current(receipt, now=now):
        return None
    return receipt


def save_proof(partition: str, identity: dict, proof: dict) -> bool:
    with _locked_directory(create=True) as directory:
        return directory is not None and _save_proof(partition, identity, proof)


def _save_proof(partition: str, identity: dict, proof: dict) -> bool:
    key, directory = proof_key(partition, identity), _directory(create=True)
    if not key or directory is None:
        return False
    receipt = {**proof, 'version': proof.get('version', '1.0'), 'identity_sha256': key}
    if not _atomic_write(directory, key, receipt):
        return False
    try:
        # Never traverse arbitrary paths or remove non-receipt files.
        candidates = []
        with os.scandir(directory) as entries:
            for ordinal, item in enumerate(entries):
                if ordinal >= MAX_RECEIPTS * 2:
                    break
                if _HEX.fullmatch(item.name.removesuffix('.json')) and item.name.endswith('.json'):
                    info = item.stat(follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode):
                        candidates.append((info.st_mtime, item.path))
        for _, filename in sorted(candidates)[:max(0, len(candidates) - MAX_RECEIPTS)]:
            os.unlink(filename)
        return True
    except OSError:
        return False


def _atomic_write(directory, key, receipt):
    try:
        raw = json.dumps(receipt, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
        if len(raw) > MAX_RECEIPT_BYTES:
            return False
        fd, temporary = tempfile.mkstemp(prefix='.proof-', dir=directory)
        try:
            with os.fdopen(fd, 'wb') as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, directory / (key + '.json'))
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return True
    except (OSError, ValueError, TypeError):
        return False
