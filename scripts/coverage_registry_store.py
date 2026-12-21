"""OS-administrator reviewed coverage store; discovery is never a trust root.

The runtime path is fixed, deliberately not controlled by environment variables,
profiles, request payloads or model output. Root and the deployed application
code are trusted. Root-owned non-writable ancestor directories and descriptor
relative, no-follow opens protect the read against path substitution.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from environment_coverage_authority import (
    CoverageCertificate, CoverageCompleteness, CoverageDataset, CoverageOrigin,
    TrustedCoverageRegistry,
)

REGISTRY_PATH = Path('/etc/agtsmith/coverage-authority.json')
MAX_REGISTRY_BYTES = 1024 * 1024


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def proposal_digest(value: object) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def certificate_to_dict(certificate: CoverageCertificate) -> dict:
    result = asdict(certificate)
    result['completeness'] = certificate.completeness.value
    result['origin'] = certificate.origin.value
    result['datasets'] = [asdict(x) for x in sorted(certificate.datasets)]
    return result


def certificate_from_dict(value: dict) -> CoverageCertificate:
    if not isinstance(value, dict):
        raise ValueError('coverage_certificate_object_required')
    data = dict(value)
    datasets = data.pop('datasets')
    if not isinstance(datasets, list):
        raise ValueError('coverage_dataset_list_required')
    data['datasets'] = tuple(sorted(CoverageDataset(**item) for item in datasets))
    data['completeness'] = CoverageCompleteness(data['completeness'])
    data['origin'] = CoverageOrigin(data['origin'])
    return CoverageCertificate(**data)


def _utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None or parsed.utcoffset().total_seconds() != 0:
        raise ValueError('coverage_review_timestamp_requires_utc')
    return parsed


@dataclass(frozen=True)
class ReviewedCoverageRecord:
    certificate: CoverageCertificate
    reviewed_at: str
    expires_at: str
    proposal_sha256: str
    reviewer_uid: int
    population_semantics: str = "exact_dataset_union"

    def to_dict(self) -> dict:
        return dict(certificate=certificate_to_dict(self.certificate),
                    reviewed_at=self.reviewed_at, expires_at=self.expires_at,
                    proposal_sha256=self.proposal_sha256, reviewer_uid=self.reviewer_uid, population_semantics=self.population_semantics)


@dataclass(frozen=True)
class ReviewedRegistryLoad:
    status: str
    reason: str
    registry: TrustedCoverageRegistry = TrustedCoverageRegistry()
    records: tuple[ReviewedCoverageRecord, ...] = ()


def parse_reviewed_registry(payload: object, *, now: datetime | None = None) -> ReviewedRegistryLoad:
    """Validate content only; this function does NOT authenticate its input."""
    now = now or datetime.now(timezone.utc)
    if not isinstance(payload, dict) or set(payload) != {'version', 'records'} or payload['version'] != '1.0':
        raise ValueError('coverage_registry_schema_invalid')
    if not isinstance(payload['records'], list) or len(payload['records']) > 256:
        raise ValueError('coverage_registry_record_limit')
    records = []
    active = []
    for raw in payload['records']:
        if not isinstance(raw, dict) or set(raw) != {'certificate', 'reviewed_at', 'expires_at', 'proposal_sha256', 'reviewer_uid', 'population_semantics'}:
            raise ValueError('coverage_review_schema_invalid')
        if raw['population_semantics'] != 'exact_dataset_union':
            raise ValueError('coverage_exact_population_review_required')
        cert = certificate_from_dict(raw['certificate'])
        if type(raw['reviewer_uid']) is not int or raw['reviewer_uid'] != 0:
            raise ValueError('coverage_review_not_administrative')
        digest = raw['proposal_sha256']
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError('coverage_review_digest_invalid')
        reviewed, expires = _utc(raw['reviewed_at']), _utc(raw['expires_at'])
        if reviewed > now or expires <= reviewed:
            raise ValueError('coverage_review_expired_or_future')
        records.append(ReviewedCoverageRecord(cert, raw['reviewed_at'], raw['expires_at'], digest, raw['reviewer_uid']))
        if expires > now:
            active.append(cert)
    # Validate identities/origins across historical and active records alike.
    TrustedCoverageRegistry(tuple(record.certificate for record in records))
    registry = TrustedCoverageRegistry(tuple(active))
    reason = 'authenticated_local_administrator_registry'
    if len(active) != len(records):
        reason += ':expired_records_inactive'
    return ReviewedRegistryLoad('available', reason, registry, tuple(records))


def _check_owner_mode(info: os.stat_result, *, directory: bool) -> None:
    if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise PermissionError('coverage_registry_untrusted_owner_or_permissions')
    if directory and not stat.S_ISDIR(info.st_mode):
        raise PermissionError('coverage_registry_parent_not_directory')
    if not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise PermissionError('coverage_registry_not_single_regular_file')


def _open_trusted_parent(path: Path) -> int:
    if not path.is_absolute() or '..' in path.parts:
        raise PermissionError('coverage_registry_absolute_path_required')
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _check_owner_mode(os.fstat(fd), directory=True)
        for component in path.parts[1:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                _check_owner_mode(os.fstat(child), directory=True)
            except Exception:
                os.close(child)
                raise
            os.close(fd)
            fd = child
        return fd
    except Exception:
        os.close(fd)
        raise


def _load_reviewed_registry(path: Path, *, now: datetime | None = None) -> ReviewedRegistryLoad:
    try:
        parent = _open_trusted_parent(path)
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            before = os.fstat(fd)
            _check_owner_mode(before, directory=False)
            if before.st_size > MAX_REGISTRY_BYTES:
                raise ValueError('coverage_registry_size_limit')
            data = bytearray()
            while len(data) <= MAX_REGISTRY_BYTES:
                chunk = os.read(fd, min(65536, MAX_REGISTRY_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            after = os.fstat(fd)
            if (before.st_mtime_ns, before.st_ctime_ns, before.st_size) != (after.st_mtime_ns, after.st_ctime_ns, after.st_size):
                raise ValueError('coverage_registry_changed_during_read')
            if len(data) > MAX_REGISTRY_BYTES:
                raise ValueError('coverage_registry_size_limit')
        finally:
            os.close(fd)
        return parse_reviewed_registry(json.loads(data), now=now)
    except FileNotFoundError:
        return ReviewedRegistryLoad('unavailable', 'coverage_registry_not_installed')
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        return ReviewedRegistryLoad('rejected', 'coverage_registry_invalid:' + type(exc).__name__)


def load_reviewed_registry() -> ReviewedRegistryLoad:
    """Only runtime entry point: read authenticated fixed deployment location."""
    return _load_reviewed_registry(REGISTRY_PATH)
