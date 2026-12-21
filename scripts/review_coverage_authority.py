#!/usr/bin/env python3
"""Inspect and install an individually reviewed coverage proposal as local root.

An administrator must independently establish COMPLETE coverage. This command
cannot establish completeness from evidence and never changes a partial or
unknown proposal to complete. No runtime caller should invoke this tool.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import secrets
from datetime import datetime, timezone

from coverage_registry_store import (
    REGISTRY_PATH, ReviewedCoverageRecord, _check_owner_mode, _open_trusted_parent,
    _utc, canonical_json, certificate_from_dict, load_reviewed_registry,
    parse_reviewed_registry, proposal_digest,
)
from environment_coverage_authority import CoverageCompleteness, CoverageOrigin


def reviewed_record(proposal: dict, *, expected_digest: str, confirm_complete: bool,
                    expires_at: str, now: datetime | None = None) -> ReviewedCoverageRecord:
    """Build a reviewed record, never derive completeness from evidence strength."""
    if os.geteuid() != 0:
        raise PermissionError('coverage_review_requires_local_root')
    if proposal_digest(proposal) != expected_digest:
        raise ValueError('coverage_proposal_digest_mismatch')
    if not isinstance(proposal, dict) or set(proposal) != {'certificate', 'evidence', 'population_semantics'}:
        raise ValueError('coverage_proposal_requires_certificate_and_evidence')
    if not isinstance(proposal['evidence'], list) or not proposal['evidence']:
        raise ValueError('coverage_proposal_requires_evidence')
    if proposal['population_semantics'] != 'exact_dataset_union':
        raise ValueError('coverage_exact_population_review_required')
    cert = certificate_from_dict(proposal['certificate'])
    if cert.origin not in (CoverageOrigin.OPERATOR_REVIEWED, CoverageOrigin.VERIFIED_ADMINISTRATION):
        raise ValueError('coverage_review_origin_required')
    if cert.completeness is CoverageCompleteness.COMPLETE and not confirm_complete:
        raise ValueError('coverage_complete_requires_explicit_confirmation')
    now = now or datetime.now(timezone.utc)
    if _utc(expires_at) <= now:
        raise ValueError("coverage_review_expiry_must_be_future")
    record = ReviewedCoverageRecord(cert, now.isoformat(), expires_at, expected_digest, 0)
    parse_reviewed_registry({'version': '1.0', 'records': [record.to_dict()]}, now=now)
    return record


def install_record(record: ReviewedCoverageRecord) -> None:
    if os.geteuid() != 0:
        raise PermissionError('coverage_review_requires_local_root')
    parent = _open_trusted_parent(REGISTRY_PATH)
    try:
        lock = os.open('.coverage-authority.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                       0o600, dir_fd=parent)
        try:
            _check_owner_mode(os.fstat(lock), directory=False)
            fcntl.flock(lock, fcntl.LOCK_EX)
            _install_record_locked(record)
        finally:
            os.close(lock)
    finally:
        os.close(parent)


def _install_record_locked(record: ReviewedCoverageRecord) -> None:
    if os.geteuid() != 0:
        raise PermissionError('coverage_review_requires_local_root')
    current = load_reviewed_registry()
    if current.status == 'rejected':
        raise ValueError('coverage_existing_registry_invalid_review_required')
    if any(item.certificate.claim_id == record.certificate.claim_id for item in current.records):
        raise ValueError('coverage_claim_id_immutable_use_new_versioned_id')
    payload = {'version': '1.0', 'records': [item.to_dict() for item in (*current.records, record)]}
    parse_reviewed_registry(payload)
    # Parent must already exist and satisfy the same OS trust checks as reads.
    parent = _open_trusted_parent(REGISTRY_PATH)
    temporary = '.coverage-authority-' + secrets.token_hex(16)
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=parent)
        try:
            data = canonical_json(payload) + b'\n'
            with os.fdopen(fd, 'wb', closefd=False) as stream:
                stream.write(data)
                stream.flush()
            os.fsync(fd)
        finally:
            os.close(fd)
        # Keep the preceding immutable registry for administrative inspection.
        # A random destination avoids overwriting any previous audit artifact.
        if current.status == 'available':
            os.link(REGISTRY_PATH.name, '.coverage-history-' + secrets.token_hex(16) + '.json',
                    src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        os.replace(temporary, REGISTRY_PATH.name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        try:
            os.unlink(temporary, dir_fd=parent)
        except FileNotFoundError:
            pass
        os.close(parent)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('proposal', help='JSON with certificate and evidence; review all content independently')
    parser.add_argument('--inspect', action='store_true', help='print canonical proposal and digest without installing')
    parser.add_argument('--expected-sha256')
    parser.add_argument('--confirm-complete', action='store_true', help='attest the union contains ALL AND ONLY events for the concept, not merely relevant datasets')
    parser.add_argument('--expires-at', help='explicit UTC ISO8601 expiry')
    args = parser.parse_args()
    with open(args.proposal, encoding='utf-8') as stream:
        proposal = json.load(stream)
    if args.inspect:
        print(json.dumps(proposal, indent=2, sort_keys=True))
        print('proposal_sha256=' + proposal_digest(proposal))
        return
    if not args.expected_sha256 or not args.expires_at:
        parser.error('installation requires --expected-sha256 and --expires-at after independent review')
    record = reviewed_record(proposal, expected_digest=args.expected_sha256,
                             confirm_complete=args.confirm_complete, expires_at=args.expires_at)
    install_record(record)
    print(json.dumps({'installed_claim_id': record.certificate.claim_id, 'path': str(REGISTRY_PATH)}))


if __name__ == '__main__':
    main()
