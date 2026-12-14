
from dataclasses import dataclass
from enum import Enum
from urllib.parse import urljoin, urlsplit

from core.scope import ScanScope

from modules.a06_insecure_design.requirements.security_requirements import (
    SecurityRequirement,
    RequirementCatalog,
)


class ValidationStatus(str, Enum):
    """
    Possible outcomes of requirement validation.
    """

    ELIGIBLE = "Eligible"
    MANUAL_REVIEW = "Manual Review Required"
    INSUFFICIENT_CONTEXT = "Insufficient Context"
    INVALID = "Invalid"


@dataclass(frozen=True)
class RequirementValidationResult:
    """
    Stores the outcome of validating a requirement.

    Eligibility does not establish vulnerability,
    authorization, or permission to execute a test.
    """

    requirement_id: str
    status: ValidationStatus
    reason: str
    resolved_url: str = ""

    @property
    def eligible_for_automation(self) -> bool:
        return self.status == ValidationStatus.ELIGIBLE


class RequirementValidator:
    """
    Validates security requirements before they
    are passed to A06 detection components.

    This component does not send HTTP requests.
    """

    def __init__(self, scope: ScanScope):
        if not isinstance(scope, ScanScope):
            raise TypeError(
                "scope must be a ScanScope object."
            )

        self.scope = scope

    def validate(
        self,
        requirement: SecurityRequirement,
    ) -> RequirementValidationResult:

        if not isinstance(
            requirement,
            SecurityRequirement,
        ):
            return RequirementValidationResult(
                requirement_id="UNKNOWN",
                status=ValidationStatus.INVALID,
                reason=(
                    "Expected a SecurityRequirement object."
                ),
            )

        requirement_id = requirement.requirement_id
        resolved_url = ""

        # Validate the endpoint when one is provided.
        if requirement.endpoint:
            try:
                endpoint = urlsplit(
                    requirement.endpoint
                )

                # Fragments are not sent to the server.
                if "#" in requirement.endpoint:
                    return RequirementValidationResult(
                        requirement_id=requirement_id,
                        status=ValidationStatus.INVALID,
                        reason=(
                            "Endpoint fragments are not supported."
                        ),
                    )

                if endpoint.scheme or endpoint.netloc:
                    return RequirementValidationResult(
                        requirement_id=requirement_id,
                        status=ValidationStatus.INVALID,
                        reason=(
                            "Endpoint must be a relative path."
                        ),
                    )

                resolved_url = urljoin(
                    self.scope.target.base_url + "/",
                    requirement.endpoint,
                )

            except ValueError:
                return RequirementValidationResult(
                    requirement_id=requirement_id,
                    status=ValidationStatus.INVALID,
                    reason="Unable to resolve endpoint.",
                )

            if not self.scope.is_allowed(resolved_url):
                return RequirementValidationResult(
                    requirement_id=requirement_id,
                    status=ValidationStatus.INVALID,
                    reason=(
                        "Endpoint is outside the approved scope."
                    ),
                )

        # Explicit manual review takes priority over
        # automated assessment eligibility.
        if requirement.manual_review_required:
            return RequirementValidationResult(
                requirement_id=requirement_id,
                status=ValidationStatus.MANUAL_REVIEW,
                reason=(
                    "This requirement requires human review."
                ),
                resolved_url=resolved_url,
            )

        # Automated assessment requires an endpoint.
        if not resolved_url:
            return RequirementValidationResult(
                requirement_id=requirement_id,
                status=ValidationStatus.INSUFFICIENT_CONTEXT,
                reason=(
                    "An endpoint is required for "
                    "automated assessment."
                ),
            )

        return RequirementValidationResult(
            requirement_id=requirement_id,
            status=ValidationStatus.ELIGIBLE,
            reason=(
                "Basic requirement context is sufficient "
                "for further automated assessment."
            ),
            resolved_url=resolved_url,
        )

    def validate_catalog(
        self,
        catalog: RequirementCatalog,
    ) -> list[RequirementValidationResult]:
        """
        Validate every requirement in a catalog.
        """

        if not isinstance(
            catalog,
            RequirementCatalog,
        ):
            raise TypeError(
                "Expected a RequirementCatalog object."
            )

        if len(catalog) == 0:
            return [
                RequirementValidationResult(
                    requirement_id="CATALOG",
                    status=(
                        ValidationStatus.INSUFFICIENT_CONTEXT
                    ),
                    reason=(
                        "No application-specific security "
                        "requirements were provided."
                    ),
                )
            ]

        return [
            self.validate(requirement)
            for requirement in catalog.get_all()
        ]
