
import math

from dataclasses import dataclass
from enum import Enum
from urllib.parse import urljoin

from core.models import FindingStatus
from core.scope import ScanScope

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
)

from modules.a06_insecure_design.models.design_finding import (
    DesignEvidence,
    DesignFinding,
)


def validate_number(value, field_name):
    """Validate a finite numeric value."""

    if type(value) not in (int, float):
        raise ValueError(
            f"{field_name} must be numeric."
        )

    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(
                f"{field_name} must be finite."
            )


class BusinessDecision(str, Enum):
    """Observed application decision."""

    ACCEPTED = "Accepted"
    REJECTED = "Rejected"
    UNKNOWN = "Unknown"


class BusinessLogicStatus(str, Enum):
    """Business logic assessment outcomes."""

    POTENTIAL = "Potential Violation"
    NO_VIOLATION = "No Violation Observed"
    NOT_TESTED = "Not Tested"


@dataclass(frozen=True)
class NumericBusinessRule:
    """Defines an inclusive numeric business rule."""

    minimum: int | float
    maximum: int | float

    def __post_init__(self):

        validate_number(
            self.minimum,
            "minimum",
        )

        validate_number(
            self.maximum,
            "maximum",
        )

        if self.minimum > self.maximum:
            raise ValueError(
                "Minimum cannot exceed maximum."
            )

    def allows(self, value: int | float) -> bool:

        validate_number(value, "value")

        return self.minimum <= value <= self.maximum


@dataclass(frozen=True)
class BusinessLogicObservation:
    """Stores a controlled test observation."""

    value: int | float
    decision: BusinessDecision
    affected_url: str

    def __post_init__(self):

        validate_number(self.value, "value")

        if not isinstance(
            self.decision,
            BusinessDecision,
        ):
            raise TypeError(
                "Invalid business decision."
            )

        if not isinstance(self.affected_url, str):
            raise TypeError(
                "affected_url must be a string."
            )


@dataclass(frozen=True)
class BusinessLogicResult:
    """Stores the detector assessment result."""

    requirement_id: str
    status: BusinessLogicStatus
    reason: str
    finding: DesignFinding | None = None


class BusinessLogicDetector:
    """
    Evaluates numeric business rules using
    structured, controlled test observations.

    This detector does not perform network requests.
    """

    def __init__(self, scope: ScanScope):

        if not isinstance(scope, ScanScope):
            raise TypeError(
                "scope must be a ScanScope object."
            )

        self.scope = scope

    def assess(
        self,
        requirement: SecurityRequirement,
        rule: NumericBusinessRule,
        observation: BusinessLogicObservation,
    ) -> BusinessLogicResult:

        if not isinstance(
            requirement,
            SecurityRequirement,
        ):
            raise TypeError(
                "Invalid security requirement."
            )

        if not isinstance(rule, NumericBusinessRule):
            raise TypeError(
                "Invalid numeric business rule."
            )

        if not isinstance(
            observation,
            BusinessLogicObservation,
        ):
            raise TypeError(
                "Invalid business logic observation."
            )

        if (
            requirement.category
            != RequirementCategory.BUSINESS_LOGIC
        ):
            raise ValueError(
                "Requirement must belong to "
                "the Business Logic category."
            )

        def not_tested(reason):
            return BusinessLogicResult(
                requirement_id=requirement.requirement_id,
                status=BusinessLogicStatus.NOT_TESTED,
                reason=reason,
            )

        if requirement.manual_review_required:
            return not_tested(
                "Requirement needs manual review."
            )

        if not requirement.endpoint:
            return not_tested(
                "Requirement endpoint is missing."
            )

        if "#" in requirement.endpoint:
            return not_tested(
                "Requirement endpoint contains a fragment."
            )

        expected_url = urljoin(
            self.scope.target.base_url,
            requirement.endpoint,
        )

        if not self.scope.is_allowed(expected_url):
            return not_tested(
                "Requirement endpoint is outside scope."
            )

        if (
            "#" in observation.affected_url
            or not self.scope.is_allowed(
                observation.affected_url
            )
        ):
            return not_tested(
                "Observation URL is invalid or outside scope."
            )

        if observation.affected_url != expected_url:
            return not_tested(
                "Observation does not match the endpoint."
            )

        if observation.decision == BusinessDecision.UNKNOWN:
            return not_tested(
                "Application decision could not be established."
            )

        if rule.allows(observation.value):
            return not_tested(
                "An allowed value does not test "
                "the prohibited-value rejection rule."
            )

        if observation.decision == BusinessDecision.REJECTED:

            return BusinessLogicResult(
                requirement_id=requirement.requirement_id,
                status=BusinessLogicStatus.NO_VIOLATION,
                reason=(
                    "The prohibited value was rejected "
                    "in this observation."
                ),
            )

        evidence = DesignEvidence(
            description=(
                "Reported acceptance of a value "
                "outside the configured numeric limits."
            ),
            source="Controlled business logic observation",
            observed_value=(
                f"value={observation.value}; "
                f"minimum={rule.minimum}; "
                f"maximum={rule.maximum}; "
                f"decision={observation.decision.value}"
            ),
        )

        finding = DesignFinding(
            requirement=requirement,
            title="Potential numeric business rule violation",
            observed_behavior=(
                f"The application reportedly accepted "
                f"{observation.value}, outside the "
                f"allowed range {rule.minimum} "
                f"to {rule.maximum}."
            ),
            recommendation=(
                "Enforce the documented numeric business "
                "limits through server-side validation."
            ),
            status=FindingStatus.POTENTIAL,
            evidence=(evidence,),
            affected_url=observation.affected_url,
        )

        return BusinessLogicResult(
            requirement_id=requirement.requirement_id,
            status=BusinessLogicStatus.POTENTIAL,
            reason=(
                "A prohibited value was reportedly accepted. "
                "Independent verification is required."
            ),
            finding=finding,
        )
