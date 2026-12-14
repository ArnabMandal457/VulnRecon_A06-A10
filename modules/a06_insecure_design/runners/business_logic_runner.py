
from dataclasses import dataclass
from urllib.parse import urljoin

from core.http_client import HTTPClient, HTTPClientError
from core.models import Finding
from core.scope import ScopeViolationError

from core.request_policy import (
    RequestBudgetExceededError,
    ResponseTooLargeError,
)

from modules.a06_insecure_design.detectors.business_logic import (
    BusinessLogicDetector,
    BusinessLogicStatus,
    NumericBusinessRule,
)

from modules.a06_insecure_design.interpreters.business_logic_response import (
    BusinessLogicResponseInterpreter,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
)

from modules.a06_insecure_design.validators.requirement_validator import (
    RequirementValidator,
)

from modules.a06_insecure_design.validators.evidence_validator import (
    EvidenceValidator,
)


@dataclass(frozen=True)
class BusinessLogicAssessmentResult:
    """Final result of a controlled business logic assessment."""

    requirement_id: str
    tested_quantity: int
    status: BusinessLogicStatus
    reason: str
    finding: Finding | None = None
    http_status: int | None = None


class BusinessLogicRunner:
    """
    Connects the HTTP client, response interpreter,
    business logic detector and evidence validator.

    Restricted to controlled local laboratory simulations.
    """

    ALLOWED_ENDPOINTS = frozenset({
        "/a06/business/secure",
        "/a06/business/insecure",
        "/a06/business/ambiguous",
    })

    MIN_TEST_QUANTITY = -10
    MAX_TEST_QUANTITY = 10

    def __init__(self, client: HTTPClient):

        if not isinstance(client, HTTPClient):
            raise TypeError(
                "client must be an HTTPClient object."
            )

        self.client = client
        self.scope = client.scope

        self.requirement_validator = RequirementValidator(
            self.scope
        )

        self.interpreter = BusinessLogicResponseInterpreter(
            self.scope
        )

        self.detector = BusinessLogicDetector(
            self.scope
        )

        self.evidence_validator = EvidenceValidator(
            self.scope
        )

    def assess(
        self,
        requirement: SecurityRequirement,
        rule: NumericBusinessRule,
        tested_quantity: int,
    ) -> BusinessLogicAssessmentResult:

        if not isinstance(requirement, SecurityRequirement):
            raise TypeError(
                "Invalid security requirement."
            )

        if not isinstance(rule, NumericBusinessRule):
            raise TypeError(
                "Invalid numeric business rule."
            )

        if type(tested_quantity) is not int:
            raise ValueError(
                "Tested quantity must be an integer."
            )

        if (
            requirement.category
            != RequirementCategory.BUSINESS_LOGIC
        ):
            raise ValueError(
                "Expected a Business Logic requirement."
            )

        def not_tested(reason, http_status=None):

            return BusinessLogicAssessmentResult(
                requirement_id=requirement.requirement_id,
                tested_quantity=tested_quantity,
                status=BusinessLogicStatus.NOT_TESTED,
                reason=reason,
                http_status=http_status,
            )

        if not (
            self.MIN_TEST_QUANTITY
            <= tested_quantity
            <= self.MAX_TEST_QUANTITY
        ):
            return not_tested(
                "Quantity exceeds laboratory safety limits."
            )

        validation = self.requirement_validator.validate(
            requirement
        )

        if not validation.eligible_for_automation:
            return not_tested(validation.reason)

        if requirement.endpoint not in self.ALLOWED_ENDPOINTS:
            return not_tested(
                "Endpoint is not an approved laboratory simulation."
            )

        if rule.allows(tested_quantity):
            return not_tested(
                "Allowed quantity does not test "
                "the prohibited-value rejection rule."
            )

        endpoint_url = urljoin(
            self.scope.target.base_url,
            requirement.endpoint,
        )

        try:

            request_url = self.interpreter.build_request_url(
                endpoint_url,
                tested_quantity,
            )

            response = self.client.get(request_url)

        except RequestBudgetExceededError:

            return not_tested(
                "HTTP request budget exhausted."
            )

        except ResponseTooLargeError:

            return not_tested(
                "HTTP response exceeded the permitted size."
            )

        except ScopeViolationError:

            return not_tested(
                "Request was rejected by scope validation."
            )

        except HTTPClientError:

            return not_tested(
                "HTTP communication failed."
            )

        interpreted = self.interpreter.interpret(
            response,
            tested_quantity,
            endpoint_url,
        )

        if not interpreted.conclusive:
            return not_tested(
                interpreted.reason,
                response.status_code,
            )

        assessment = self.detector.assess(
            requirement,
            rule,
            interpreted.observation,
        )

        finding = None

        if assessment.finding is not None:

            finding = self.evidence_validator.to_validated_finding(
                assessment.finding
            )

            from core.models import FindingStatus

            if finding.status != FindingStatus.POTENTIAL:
                return not_tested(
                    "Finding did not pass evidence validation.",
                    response.status_code,
                )

        return BusinessLogicAssessmentResult(
            requirement_id=requirement.requirement_id,
            tested_quantity=tested_quantity,
            status=assessment.status,
            reason=assessment.reason,
            finding=finding,
            http_status=response.status_code,
        )
