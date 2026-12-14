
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


class RateLimitStatus(str, Enum):

    POTENTIAL = "Potential Violation"
    NO_VIOLATION = "No Violation Observed"
    NOT_TESTED = "Not Tested"


def validate_integer(value, name, minimum=0):

    if type(value) is not int or value < minimum:
        raise ValueError(
            f"{name} must be an integer "
            f"greater than or equal to {minimum}."
        )


def validate_duration(value, name):

    if type(value) not in (int, float):
        raise ValueError(
            f"{name} must be numeric."
        )

    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(
                f"{name} must be finite."
            )

    if value < 0:
        raise ValueError(
            f"{name} cannot be negative."
        )


@dataclass(frozen=True)
class RateLimitRule:
    """Documented application rate limit."""

    max_operations: int
    window_seconds: int

    def __post_init__(self):

        validate_integer(
            self.max_operations,
            "max_operations",
            minimum=1,
        )

        validate_integer(
            self.window_seconds,
            "window_seconds",
            minimum=1,
        )


@dataclass(frozen=True)
class RateLimitObservation:
    """
    Summary of an existing controlled observation.

    This model does not generate network traffic.
    """

    attempted: int
    accepted: int
    rejected: int
    unknown: int
    elapsed_seconds: int | float
    affected_url: str

    same_identity: bool = False
    same_operation: bool = False
    complete_observation: bool = False
    same_policy_window: bool = False

    def __post_init__(self):

        for name in (
            "attempted",
            "accepted",
            "rejected",
            "unknown",
        ):

            validate_integer(
                getattr(self, name),
                name,
            )

        if (
            self.accepted
            + self.rejected
            + self.unknown
            != self.attempted
        ):
            raise ValueError(
                "Observation counts must match "
                "the total attempted operations."
            )

        validate_duration(
            self.elapsed_seconds,
            "elapsed_seconds",
        )

        if not isinstance(self.affected_url, str):
            raise TypeError(
                "affected_url must be a string."
            )

        for name in (
            "same_identity",
            "same_operation",
            "complete_observation",
            "same_policy_window",
        ):

            if type(getattr(self, name)) is not bool:
                raise TypeError(
                    f"{name} must be a boolean."
                )


@dataclass(frozen=True)
class RateLimitResult:

    requirement_id: str
    status: RateLimitStatus
    reason: str
    finding: DesignFinding | None = None


class RateLimitDetector:
    """
    Evaluates supplied rate limit observations.

    No network requests are performed.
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
        rule: RateLimitRule,
        observation: RateLimitObservation,
    ) -> RateLimitResult:

        if not isinstance(
            requirement,
            SecurityRequirement,
        ):
            raise TypeError(
                "Invalid security requirement."
            )

        if not isinstance(rule, RateLimitRule):
            raise TypeError(
                "Invalid rate limit rule."
            )

        if not isinstance(
            observation,
            RateLimitObservation,
        ):
            raise TypeError(
                "Invalid rate limit observation."
            )

        if (
            requirement.category
            != RequirementCategory.RATE_LIMITING
        ):
            raise ValueError(
                "Expected a Rate Limiting requirement."
            )

        def not_tested(reason):

            return RateLimitResult(
                requirement_id=requirement.requirement_id,
                status=RateLimitStatus.NOT_TESTED,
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

        if not observation.same_identity:
            return not_tested(
                "Common rate limit identity was not established."
            )

        if not observation.same_operation:
            return not_tested(
                "Observations do not establish a common operation."
            )

        if not observation.complete_observation:
            return not_tested(
                "Observation is incomplete."
            )

        if not observation.same_policy_window:
            return not_tested(
                "Common rate limit window was not established."
            )

        if (
            observation.elapsed_seconds
            >= rule.window_seconds
        ):
            return not_tested(
                "Observation duration reaches or exceeds "
                "the configured time window."
            )

        if observation.unknown > 0:
            return not_tested(
                "One or more application decisions are unknown."
            )

        if observation.attempted <= rule.max_operations:
            return not_tested(
                "The documented operation limit "
                "was not challenged."
            )

        if observation.accepted <= rule.max_operations:

            return RateLimitResult(
                requirement_id=requirement.requirement_id,
                status=RateLimitStatus.NO_VIOLATION,
                reason=(
                    "No excess acceptance was observed "
                    "within the supplied observation window."
                ),
            )

        evidence = DesignEvidence(
            description=(
                "Reported accepted operations exceed "
                "the documented rate limit."
            ),
            source="Controlled rate limit observation",
            observed_value=(
                f"attempted={observation.attempted}; "
                f"accepted={observation.accepted}; "
                f"rejected={observation.rejected}; "
                f"limit={rule.max_operations}; "
                f"window_seconds={rule.window_seconds}; "
                f"elapsed_seconds={observation.elapsed_seconds}"
            ),
        )

        finding = DesignFinding(
            requirement=requirement,
            title="Potential rate limiting weakness",
            observed_behavior=(
                f"The application reportedly accepted "
                f"{observation.accepted} operations "
                f"within a documented limit of "
                f"{rule.max_operations} operations "
                f"per {rule.window_seconds} seconds."
            ),
            recommendation=(
                "Enforce documented server-side rate limits "
                "using the appropriate identity, operation "
                "and time window."
            ),
            status=FindingStatus.POTENTIAL,
            evidence=(evidence,),
            affected_url=observation.affected_url,
        )

        return RateLimitResult(
            requirement_id=requirement.requirement_id,
            status=RateLimitStatus.POTENTIAL,
            reason=(
                "Reported acceptance exceeded the configured "
                "rate limit. Independent verification is required."
            ),
            finding=finding,
        )
