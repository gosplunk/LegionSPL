"""Versioned, deployment-owned dataset coverage claims, separate from discovery.

This is an interface foundation, not an inference engine or signature verifier.
Only a trusted application/configuration boundary may construct the registry.
Planner output, field profiles and observed rows are never registry inputs.
No runtime execution authorization is granted by this module alone.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class CoverageCompleteness(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class CoverageOrigin(str, Enum):
    OPERATOR_REVIEWED = "operator_reviewed"
    VERIFIED_ADMINISTRATION = "verified_administration"
    DATASET_AVAILABILITY = "dataset_availability"
    FIELD_ALIAS = "field_alias"
    PLANNER_INFERENCE = "planner_inference"


@dataclass(frozen=True, order=True)
class CoverageDataset:
    index: str
    sourcetype: str = ""
    source: str = ""
    datamodel: str = ""

    def __post_init__(self) -> None:
        if not self.index or any(not isinstance(v, str) for v in (
            self.index, self.sourcetype, self.source, self.datamodel
        )):
            raise ValueError("coverage_dataset_requires_explicit_index")
        if any('*' in v or '?' in v for v in (
            self.index, self.sourcetype, self.source, self.datamodel
        )):
            raise ValueError("coverage_dataset_wildcards_not_supported")


@dataclass(frozen=True)
class CoverageCertificate:
    claim_id: str
    concept: str
    environment_id: str
    profile_revision: str
    datasets: tuple[CoverageDataset, ...]
    completeness: CoverageCompleteness
    origin: CoverageOrigin
    issuer: str
    evidence_reference: str
    version: str = "1.0"

    def __post_init__(self) -> None:
        if self.version != "1.0":
            raise ValueError("coverage_schema_version_unsupported")
        if not all(isinstance(x, str) and x.strip() for x in (
            self.claim_id, self.concept, self.environment_id,
            self.profile_revision, self.issuer, self.evidence_reference,
        )):
            raise ValueError("coverage_identity_and_evidence_required")
        if not isinstance(self.completeness, CoverageCompleteness) or not isinstance(self.origin, CoverageOrigin):
            raise ValueError("coverage_typed_classification_required")
        if not isinstance(self.datasets, tuple) or not all(isinstance(x, CoverageDataset) for x in self.datasets):
            raise ValueError("coverage_immutable_dataset_tuple_required")
        if len(set(self.datasets)) != len(self.datasets):
            raise ValueError("coverage_duplicate_dataset")
        if self.completeness is CoverageCompleteness.COMPLETE:
            if not self.datasets:
                raise ValueError("complete_coverage_requires_datasets")
            if self.origin not in (CoverageOrigin.OPERATOR_REVIEWED, CoverageOrigin.VERIFIED_ADMINISTRATION):
                raise ValueError("availability_or_inference_cannot_establish_complete_coverage")


@dataclass(frozen=True)
class CoverageDecision:
    proven: bool
    reason: str
    claim_id: str = ""
    version: str = "1.0"


@dataclass(frozen=True)
class TrustedCoverageRegistry:
    """Explicit trust root supplied outside planner/profile/model context.

    Callers must authenticate administrative input before constructing this
    object. An issuer name or evidence URL is not cryptographic authentication.
    A candidate certificate is trusted only if its entire content equals an
    independently registered claim. Unregistered/modified claims cannot grant
    authority, even with a recognized issuer or copied claim ID.
    """
    reviewed_claims: tuple[CoverageCertificate, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.reviewed_claims, tuple) or not all(isinstance(c, CoverageCertificate) for c in self.reviewed_claims):
            raise ValueError("coverage_registry_requires_immutable_reviewed_claims")
        if len({c.claim_id for c in self.reviewed_claims}) != len(self.reviewed_claims):
            raise ValueError("coverage_registry_duplicate_claim_id")
        if any(c.origin not in (CoverageOrigin.OPERATOR_REVIEWED, CoverageOrigin.VERIFIED_ADMINISTRATION) for c in self.reviewed_claims):
            raise ValueError("coverage_registry_rejects_unreviewed_origins")

    def prove_exact_coverage(
        self, certificate: CoverageCertificate, *, concept: str,
        environment_id: str, profile_revision: str,
        datasets: tuple[CoverageDataset, ...],
    ) -> CoverageDecision:
        def reject(reason: str) -> CoverageDecision:
            return CoverageDecision(False, reason)
        if not isinstance(certificate, CoverageCertificate) or certificate not in self.reviewed_claims:
            return reject("coverage_claim_not_registered")
        if certificate.environment_id != environment_id:
            return reject("coverage_environment_mismatch")
        if certificate.profile_revision != profile_revision:
            return reject("coverage_profile_revision_mismatch")
        if certificate.concept != concept:
            return reject("coverage_concept_mismatch")
        if certificate.completeness is not CoverageCompleteness.COMPLETE:
            return reject("coverage_not_complete")
        if not isinstance(datasets, tuple) or not all(isinstance(x, CoverageDataset) for x in datasets):
            return reject("coverage_dataset_request_invalid")
        if len(set(datasets)) != len(datasets) or set(certificate.datasets) != set(datasets):
            return reject("coverage_dataset_union_mismatch")
        return CoverageDecision(True, "reviewed_exact_coverage", certificate.claim_id)
