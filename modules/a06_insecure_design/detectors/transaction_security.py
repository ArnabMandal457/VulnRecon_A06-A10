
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


class TransactionCheck(str, Enum):
    """Supported transaction security checks."""

    AUTHORIZATION = "Authorization"
    AMOUNT_INTEGRITY = "Amount Integrity"
    DUPLICATE_PROCESSING = "Duplicate Processing"
    APPROVAL = "Approval"


class TransactionDecision(str, Enum):
    """Observed transaction outcome."""

    COMPLETED = "Completed"
    REJECTED = "Rejected"
    UNKNOWN = "Unknown"


class TransactionStatus(str, Enum):
    """Transaction security assessment outcomes."""

    POTENTIAL = "Potential Violation"
    NO_VIOLATION = "No Violation Observed"
    NOT_TESTED = "Not Tested"


@dataclass(frozen=True)
class TransactionRule:
    """Defines a documented transaction security rule."""

    check: TransactionCheck

    def __post_init__(self):

        if not isinstance(
            self.check,
            TransactionCheck,
        ):
            raise TypeError(
                "Invalid transaction security check."
            )


@dataclass(frozen=True)
class TransactionObservation:
    """
    Structured observation of a synthetic transaction.

    Monetary amounts use integer minor units,
    such as paise or cents.
    """

    affected_url: str
    decision: TransactionDecision

    authorized: bool | None = None
    approved: bool | None = None

    expected_amount: int | None = None
    submitted_amount: int | None = None
    processed_amount: int | None = None

    previous_completions: int | None = None
    final_completions: int | None = None

    same_transaction: bool = False
    context_verified: bool = False
    complete_observation: bool = False

    def __post_init__(self):

        if not isinstance(self.affected_url, str):
            raise TypeError("Invalid affected URL.")

        if not isinstance(
            self.decision,
            TransactionDecision,
        ):
            raise TypeError(
                "Invalid transaction decision."
            )

        for field_name in (
            "authorized",
            "approved",
        ):

            value = getattr(self, field_name)

            if value is not None and type(value) is not bool:
                raise TypeError(
                    f"{field_name} must be boolean or None."
                )

        for field_name in (
            "expected_amount",
            "submitted_amount",
            "processed_amount",
            "previous_completions",
            "final_completions",
        ):

            value = getattr(self, field_name)

            if value is not None:

                if type(value) is not int or value < 0:
                    raise ValueError(
                        f"{field_name} must be a "
                        "non-negative integer or None."
                    )

        for field_name in (
            "same_transaction",
            "context_verified",
            "complete_observation",
        ):

            if type(getattr(self, field_name)) is not bool:
                raise TypeError(
                    f"{field_name} must be boolean."
                )

        if (
            self.previous_completions is not None
            and self.final_completions is not None
            and self.final_completions
            < self.previous_completions
        ):
            raise ValueError(
                "Completion count cannot decrease."
            )


@dataclass(frozen=True)
class TransactionResult:

    requirement_id: str
    status: TransactionStatus
    reason: str
    finding: DesignFinding | None = None


class TransactionSecurityDetector:
    """
    Evaluates documented transaction security rules.

    This detector is offline and does not submit
    transactions or perform network requests.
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
        rule: TransactionRule,
        observation: TransactionObservation,
    ) -> TransactionResult:

        if not isinstance(
            requirement,
            SecurityRequirement,
        ):
            raise TypeError("Invalid security requirement.")

        if not isinstance(rule, TransactionRule):
            raise TypeError("Invalid transaction rule.")

        if not isinstance(
            observation,
            TransactionObservation,
        ):
            raise TypeError(
                "Invalid transaction observation."
            )

        if (
            requirement.category
            != RequirementCategory.TRANSACTION_SECURITY
        ):
            raise ValueError(
                "Requirement must belong to "
                "the Transaction Security category."
            )

        def not_tested(reason):

            return TransactionResult(
                requirement_id=requirement.requirement_id,
                status=TransactionStatus.NOT_TESTED,
                reason=reason,
            )

        def no_violation(reason):

            return TransactionResult(
                requirement_id=requirement.requirement_id,
                status=TransactionStatus.NO_VIOLATION,
                reason=reason,
            )

        def potential(title, observed, recommendation):

            evidence = DesignEvidence(
                description=title,
                source="Controlled transaction observation",
                observed_value=observed,
            )

            finding = DesignFinding(
                requirement=requirement,
                title=title,
                observed_behavior=observed,
                recommendation=recommendation,
                status=FindingStatus.POTENTIAL,
                evidence=(evidence,),
                affected_url=observation.affected_url,
            )

            return TransactionResult(
                requirement_id=requirement.requirement_id,
                status=TransactionStatus.POTENTIAL,
                reason=(
                    "A possible transaction rule violation "
                    "was observed. Independent verification "
                    "is required."
                ),
                finding=finding,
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

        if not all((
            observation.same_transaction,
            observation.context_verified,
            observation.complete_observation,
        )):
            return not_tested(
                "Transaction context is incomplete "
                "or unverified."
            )

        if observation.decision == TransactionDecision.UNKNOWN:
            return not_tested(
                "Transaction outcome is unknown."
            )

        completed = (
            observation.decision
            == TransactionDecision.COMPLETED
        )

        if rule.check == TransactionCheck.AUTHORIZATION:

            if observation.authorized is not False:
                return not_tested(
                    "An unauthorized transaction "
                    "condition was not established."
                )

            if completed:
                return potential(
                    "Potential unauthorized transaction",
                    "A transaction reportedly completed "
                    "without the required authorization.",
                    "Enforce server-side transaction "
                    "authorization before processing.",
                )

            return no_violation(
                "The unauthorized transaction was rejected."
            )

        if rule.check == TransactionCheck.APPROVAL:

            if observation.approved is not False:
                return not_tested(
                    "A missing approval condition "
                    "was not established."
                )

            if completed:
                return potential(
                    "Potential transaction approval bypass",
                    "A transaction reportedly completed "
                    "without the required approval.",
                    "Require verified approval before "
                    "completing the transaction.",
                )

            return no_violation(
                "The unapproved transaction was rejected."
            )

        if rule.check == TransactionCheck.AMOUNT_INTEGRITY:

            expected = observation.expected_amount
            submitted = observation.submitted_amount
            processed = observation.processed_amount

            if expected is None or submitted is None:
                return not_tested(
                    "Amount context is incomplete."
                )

            if expected == submitted:
                return not_tested(
                    "No mismatched amount was submitted."
                )

            if not completed:

                if processed is not None:
                    return not_tested(
                        "Rejected transaction contains "
                        "contradictory processing evidence."
                    )

                return no_violation(
                    "The mismatched amount was rejected."
                )

            if processed is None:
                return not_tested(
                    "Processed amount is unavailable."
                )

            if processed != expected:
                return potential(
                    "Potential transaction amount violation",
                    (
                        f"Expected amount={expected}; "
                        f"submitted amount={submitted}; "
                        f"processed amount={processed}; "
                        "values expressed in minor units."
                    ),
                    "Derive transaction amounts from "
                    "trusted server-side records.",
                )

            return no_violation(
                "The approved amount was preserved."
            )

        if rule.check == TransactionCheck.DUPLICATE_PROCESSING:

            previous = observation.previous_completions
            final = observation.final_completions

            if previous is None or final is None:
                return not_tested(
                    "Completion records are incomplete."
                )

            if previous != 1:
                return not_tested(
                    "A single prior completion "
                    "was not established."
                )

            if not completed and final > previous:
                return not_tested(
                    "Transaction decision contradicts "
                    "the completion records."
                )

            if final > previous:
                return potential(
                    "Potential duplicate transaction processing",
                    (
                        f"Previous completions={previous}; "
                        f"final completions={final}."
                    ),
                    "Enforce transaction uniqueness "
                    "and server-side idempotency controls.",
                )

            return no_violation(
                "No additional transaction completion "
                "was observed."
            )

        return not_tested(
            "Unsupported transaction security check."
        )
