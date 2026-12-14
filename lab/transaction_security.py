
from dataclasses import dataclass, replace
from enum import Enum
from urllib.parse import urljoin

from core.models import Severity
from core.scope import ScanScope

from modules.a06_insecure_design.detectors.transaction_security import (
    TransactionCheck,
    TransactionDecision,
    TransactionStatus,
    TransactionRule,
    TransactionObservation,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    SecurityRequirement,
    RequirementCategory,
)


class TransactionScenarioType(str, Enum):
    """Ground-truth laboratory scenario categories."""

    SECURE = "Secure"
    INSECURE = "Insecure"
    AMBIGUOUS = "Ambiguous"


@dataclass(frozen=True)
class TransactionScenario:
    """A labelled synthetic transaction scenario."""

    scenario_id: str
    scenario_type: TransactionScenarioType
    requirement: SecurityRequirement
    rule: TransactionRule
    observation: TransactionObservation
    expected_status: TransactionStatus


class TransactionSecurityLab:
    """
    Generates deterministic synthetic transaction scenarios.

    No network requests, real payments, databases,
    or financial services are used.
    """

    ENDPOINT = "/a06/transaction/simulation"

    def __init__(self, scope: ScanScope):

        if not isinstance(scope, ScanScope):
            raise TypeError(
                "scope must be a ScanScope object."
            )

        self.scope = scope

        self.affected_url = urljoin(
            scope.target.base_url,
            self.ENDPOINT,
        )

        self.scope.validate(self.affected_url)

    def _create_requirement(
        self,
        check: TransactionCheck,
    ) -> SecurityRequirement:

        requirements = {
            TransactionCheck.AUTHORIZATION: (
                "AUTH",
                "Transaction authorization",
                "Unauthorized transactions must be rejected.",
            ),
            TransactionCheck.AMOUNT_INTEGRITY: (
                "AMOUNT",
                "Transaction amount integrity",
                "Processed amounts must match approved amounts.",
            ),
            TransactionCheck.DUPLICATE_PROCESSING: (
                "DUP",
                "Duplicate transaction prevention",
                "A transaction must not complete more than once.",
            ),
            TransactionCheck.APPROVAL: (
                "APPROVAL",
                "Transaction approval",
                "Transactions requiring approval must not "
                "complete without approval.",
            ),
        }

        code, title, expected = requirements[check]

        return SecurityRequirement(
            requirement_id=f"A06-TX-LAB-{code}",
            title=title,
            description=expected,
            category=RequirementCategory.TRANSACTION_SECURITY,
            expected_behavior=expected,
            severity=Severity.HIGH,
            endpoint=self.ENDPOINT,
            manual_review_required=False,
        )

    def create_scenario(
        self,
        check: TransactionCheck,
        scenario_type: TransactionScenarioType,
    ) -> TransactionScenario:

        if not isinstance(check, TransactionCheck):
            raise TypeError(
                "Invalid transaction check."
            )

        if not isinstance(
            scenario_type,
            TransactionScenarioType,
        ):
            raise TypeError(
                "Invalid scenario type."
            )

        requirement = self._create_requirement(check)

        observation = TransactionObservation(
            affected_url=self.affected_url,
            decision=TransactionDecision.COMPLETED,
            same_transaction=True,
            context_verified=True,
            complete_observation=True,
        )

        secure = (
            scenario_type
            == TransactionScenarioType.SECURE
        )

        ambiguous = (
            scenario_type
            == TransactionScenarioType.AMBIGUOUS
        )

        if check == TransactionCheck.AUTHORIZATION:

            observation = replace(
                observation,
                authorized=False,
                decision=(
                    TransactionDecision.REJECTED
                    if secure
                    else TransactionDecision.COMPLETED
                ),
            )

        elif check == TransactionCheck.APPROVAL:

            observation = replace(
                observation,
                approved=False,
                decision=(
                    TransactionDecision.REJECTED
                    if secure
                    else TransactionDecision.COMPLETED
                ),
            )

        elif check == TransactionCheck.AMOUNT_INTEGRITY:

            observation = replace(
                observation,
                expected_amount=10000,
                submitted_amount=5000,
                processed_amount=(
                    10000 if secure else 5000
                ),
            )

        elif check == TransactionCheck.DUPLICATE_PROCESSING:

            observation = replace(
                observation,
                previous_completions=1,
                final_completions=(
                    1 if secure else 2
                ),
            )

        if ambiguous:

            observation = replace(
                observation,
                decision=TransactionDecision.UNKNOWN,
                context_verified=False,
                complete_observation=False,
            )

        expected_statuses = {
            TransactionScenarioType.SECURE:
                TransactionStatus.NO_VIOLATION,

            TransactionScenarioType.INSECURE:
                TransactionStatus.POTENTIAL,

            TransactionScenarioType.AMBIGUOUS:
                TransactionStatus.NOT_TESTED,
        }

        scenario_id = (
            f"{requirement.requirement_id}-"
            f"{scenario_type.name}"
        )

        return TransactionScenario(
            scenario_id=scenario_id,
            scenario_type=scenario_type,
            requirement=requirement,
            rule=TransactionRule(check),
            observation=observation,
            expected_status=expected_statuses[
                scenario_type
            ],
        )

    def get_all_scenarios(
        self,
    ) -> list[TransactionScenario]:

        return [
            self.create_scenario(
                check,
                scenario_type,
            )
            for check in TransactionCheck
            for scenario_type in TransactionScenarioType
        ]
