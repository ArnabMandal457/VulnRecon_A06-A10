
from dataclasses import dataclass
from enum import Enum
from urllib.parse import urljoin

from core.models import (
    Finding,
    FindingStatus,
    Severity,
)

from core.scope import ScanScope

from modules.a06_insecure_design.models.design_finding import (
    DesignFinding,
)


class EvidenceValidationStatus(str, Enum):
    """Possible evidence validation outcomes."""

    RELEVANT = "Relevant"
    INSUFFICIENT = "Insufficient Evidence"
    MANUAL_REVIEW = "Manual Review Required"
    INVALID = "Invalid Evidence"


@dataclass(frozen=True)
class EvidenceValidationResult:
    """Immutable result of evidence validation."""

    requirement_id: str
    status: EvidenceValidationStatus
    reason: str
    unique_evidence_count: int = 0

    @property
    def is_relevant(self) -> bool:
        return (
            self.status
            == EvidenceValidationStatus.RELEVANT
        )

    @property
    def finding_status(self) -> FindingStatus:

        if self.is_relevant:
            return FindingStatus.POTENTIAL

        return FindingStatus.NOT_TESTED


class EvidenceValidator:
    """
    Performs offline evidence eligibility checks.

    This validator does not independently prove
    that a security requirement was violated.
    """

    def __init__(self, scope: ScanScope):

        if not isinstance(scope, ScanScope):
            raise TypeError(
                "scope must be a ScanScope object."
            )

        self.scope = scope

    @staticmethod
    def _count_unique_evidence(
        finding: DesignFinding,
    ) -> int:

        unique_items = {
            (
                item.source.strip(),
                item.observed_value.strip(),
            )
            for item in finding.evidence
        }

        return len(unique_items)

    def validate(
        self,
        finding: DesignFinding,
    ) -> EvidenceValidationResult:

        if not isinstance(finding, DesignFinding):
            raise TypeError(
                "finding must be a DesignFinding object."
            )

        requirement_id = finding.requirement_id

        evidence_count = (
            self._count_unique_evidence(finding)
        )

        def result(status, reason):
            return EvidenceValidationResult(
                requirement_id=requirement_id,
                status=status,
                reason=reason,
                unique_evidence_count=evidence_count,
            )

        # Reject invalid or out-of-scope finding URLs.
        if finding.affected_url:

            if (
                "#" in finding.affected_url
                or not self.scope.is_allowed(
                    finding.affected_url
                )
            ):
                return result(
                    EvidenceValidationStatus.INVALID,
                    "Finding URL is invalid or "
                    "outside the approved scope.",
                )

        # Manual requirements cannot be assessed
        # automatically by this validator.
        if finding.requirement.manual_review_required:
            return result(
                EvidenceValidationStatus.MANUAL_REVIEW,
                "The requirement needs manual review.",
            )

        if finding.status == FindingStatus.NOT_TESTED:
            return result(
                EvidenceValidationStatus.INSUFFICIENT,
                "The original assessment was not tested.",
            )

        endpoint = finding.requirement.endpoint

        if not endpoint:
            return result(
                EvidenceValidationStatus.INSUFFICIENT,
                "The requirement has no assessment endpoint.",
            )

        if "#" in endpoint:
            return result(
                EvidenceValidationStatus.INVALID,
                "Requirement endpoint contains a fragment.",
            )

        expected_url = urljoin(
            self.scope.target.base_url,
            endpoint,
        )

        if not self.scope.is_allowed(expected_url):
            return result(
                EvidenceValidationStatus.INVALID,
                "Requirement endpoint is outside "
                "the approved scope.",
            )

        if not finding.affected_url:
            return result(
                EvidenceValidationStatus.INSUFFICIENT,
                "The affected URL is missing.",
            )

        # Conservative exact URL comparison.
        if finding.affected_url != expected_url:
            return result(
                EvidenceValidationStatus.INVALID,
                "Finding URL does not match "
                "the requirement endpoint.",
            )

        if evidence_count == 0:
            return result(
                EvidenceValidationStatus.INSUFFICIENT,
                "No supporting evidence is available.",
            )

        return result(
            EvidenceValidationStatus.RELEVANT,
            "Evidence passed structural and scope checks. "
            "Detector-specific verification is required.",
        )

    def validate_all(
        self,
        findings: list[DesignFinding],
    ) -> list[EvidenceValidationResult]:

        if not isinstance(findings, list):
            raise TypeError(
                "findings must be a list."
            )

        return [
            self.validate(finding)
            for finding in findings
        ]

    def to_validated_finding(
        self,
        finding: DesignFinding,
    ) -> Finding:
        """
        Convert an assessment into a core finding
        after evidence eligibility validation.
        """

        validation = self.validate(finding)

        core_finding = finding.to_core_finding()

        core_finding.status = (
            validation.finding_status
        )

        core_finding.description += (
            f"\nEvidence validation: "
            f"{validation.status.value}"
            f"\nValidation reason: "
            f"{validation.reason}"
        )

        if not validation.is_relevant:

            core_finding.severity = Severity.INFO

            # Do not export rejected evidence.
            core_finding.evidence = []

            # Avoid exporting invalid URLs or
            # unverified observations in this case.
            core_finding.affected_url = ""

            core_finding.description = (
                f"Requirement: "
                f"{validation.requirement_id}\n"
                f"Evidence validation: "
                f"{validation.status.value}\n"
                f"Validation reason: "
                f"{validation.reason}"
            )

        return core_finding
