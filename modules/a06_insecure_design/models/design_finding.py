
from dataclasses import dataclass, field

from core.models import (
    Evidence,
    Finding,
    FindingStatus,
    Severity,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    SecurityRequirement,
)


@dataclass(frozen=True)
class DesignEvidence:
    """
    Immutable evidence collected during
    an insecure design assessment.
    """

    description: str
    source: str
    observed_value: str

    def __post_init__(self):
        for field_name in (
            "description",
            "source",
            "observed_value",
        ):
            value = getattr(self, field_name)

            if (
                not isinstance(value, str)
                or not value.strip()
            ):
                raise ValueError(
                    f"{field_name} must be a "
                    "non-empty string."
                )

    def to_core_evidence(self) -> Evidence:
        """
        Convert A06 evidence into the
        shared VulnRecon evidence format.
        """

        return Evidence(
            description=self.description,
            source=self.source,
            observed_value=self.observed_value,
        )


@dataclass(frozen=True)
class DesignFinding:
    """
    Represents an initial A06 assessment finding.

    Confirmation must be handled separately
    by the evidence validation component.
    """

    requirement: SecurityRequirement
    title: str
    observed_behavior: str
    recommendation: str

    status: FindingStatus = (
        FindingStatus.POTENTIAL
    )

    evidence: tuple[DesignEvidence, ...] = field(
        default_factory=tuple
    )

    affected_url: str = ""
    assessment_notes: str = ""

    def __post_init__(self):

        if not isinstance(
            self.requirement,
            SecurityRequirement,
        ):
            raise TypeError(
                "requirement must be a "
                "SecurityRequirement object."
            )

        for field_name in (
            "title",
            "observed_behavior",
            "recommendation",
        ):
            value = getattr(self, field_name)

            if (
                not isinstance(value, str)
                or not value.strip()
            ):
                raise ValueError(
                    f"{field_name} must be a "
                    "non-empty string."
                )

        if not isinstance(
            self.status,
            FindingStatus,
        ):
            raise TypeError(
                "status must be a FindingStatus."
            )

        if self.status == FindingStatus.CONFIRMED:
            raise ValueError(
                "Initial design findings cannot "
                "be marked as confirmed."
            )

        if not isinstance(self.evidence, tuple):
            raise TypeError(
                "Evidence must be stored in a tuple."
            )

        for item in self.evidence:
            if not isinstance(
                item,
                DesignEvidence,
            ):
                raise TypeError(
                    "Evidence items must be "
                    "DesignEvidence objects."
                )

        if not isinstance(self.affected_url, str):
            raise TypeError(
                "affected_url must be a string."
            )

        if not isinstance(
            self.assessment_notes,
            str,
        ):
            raise TypeError(
                "assessment_notes must be a string."
            )

        if (
            self.status == FindingStatus.POTENTIAL
            and not self.evidence
        ):
            raise ValueError(
                "Potential findings require "
                "supporting evidence."
            )

        if (
            self.requirement.manual_review_required
            and self.status != FindingStatus.NOT_TESTED
        ):
            raise ValueError(
                "Requirements needing manual review "
                "must initially be marked Not Tested."
            )

    @property
    def requirement_id(self) -> str:
        return self.requirement.requirement_id

    @property
    def expected_behavior(self) -> str:
        return self.requirement.expected_behavior

    @property
    def severity(self) -> Severity:

        if self.status == FindingStatus.NOT_TESTED:
            return Severity.INFO

        return self.requirement.severity

    @property
    def has_evidence(self) -> bool:
        return bool(self.evidence)

    def to_core_finding(self) -> Finding:
        """
        Convert the initial A06 finding into
        the shared VulnRecon finding format.
        """

        description = (
            f"Requirement: {self.requirement_id}\n"
            f"Expected behavior: "
            f"{self.expected_behavior}\n"
            f"Observed behavior: "
            f"{self.observed_behavior}"
        )

        if self.assessment_notes:
            description += (
                f"\nAssessment notes: "
                f"{self.assessment_notes}"
            )

        return Finding(
            module_id="A06",
            title=self.title,
            description=description,
            severity=self.severity,
            status=self.status,
            recommendation=self.recommendation,
            evidence=[
                item.to_core_evidence()
                for item in self.evidence
            ],
            affected_url=self.affected_url,
        )
