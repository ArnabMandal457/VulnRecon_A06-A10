
from dataclasses import dataclass
from enum import Enum

from core.models import Severity


class RequirementCategory(str, Enum):
    """Supported insecure design requirement categories."""

    BUSINESS_LOGIC = "Business Logic"
    RATE_LIMITING = "Rate Limiting"
    TRANSACTION_SECURITY = "Transaction Security"
    WORKFLOW_VALIDATION = "Workflow Validation"


@dataclass(frozen=True)
class SecurityRequirement:
    """
    Defines an expected security property of an
    application.

    A requirement describes expected behaviour.
    It does not prove that a vulnerability exists.
    """

    requirement_id: str
    title: str
    description: str
    category: RequirementCategory
    expected_behavior: str
    severity: Severity = Severity.MEDIUM
    endpoint: str = ""
    manual_review_required: bool = True

    def __post_init__(self):
        required_fields = {
            "requirement_id": self.requirement_id,
            "title": self.title,
            "description": self.description,
            "expected_behavior": self.expected_behavior,
        }

        for field_name, value in required_fields.items():
            if (
                not isinstance(value, str)
                or not value.strip()
            ):
                raise ValueError(
                    f"{field_name} must be a non-empty string."
                )

        if not isinstance(
            self.category,
            RequirementCategory,
        ):
            raise TypeError(
                "category must be a RequirementCategory."
            )

        if not isinstance(self.severity, Severity):
            raise TypeError(
                "severity must be a Severity value."
            )

        if not isinstance(self.endpoint, str):
            raise TypeError(
                "endpoint must be a string."
            )

        if self.endpoint:
            if (
                not self.endpoint.startswith("/")
                or self.endpoint.startswith("//")
                or "\\" in self.endpoint
                or any(
                    character.isspace()
                    or ord(character) < 32
                    or ord(character) == 127
                    for character in self.endpoint
                )
            ):
                raise ValueError(
                    "endpoint must be a relative URL path."
                )

        if type(self.manual_review_required) is not bool:
            raise TypeError(
                "manual_review_required must be a boolean."
            )


class RequirementCatalog:
    """
    Stores application-specific security requirements.
    """

    def __init__(self):
        self._requirements: dict[
            str, SecurityRequirement
        ] = {}

    def add(
        self,
        requirement: SecurityRequirement,
    ) -> None:
        if not isinstance(
            requirement,
            SecurityRequirement,
        ):
            raise TypeError(
                "Expected a SecurityRequirement object."
            )

        requirement_id = requirement.requirement_id

        if requirement_id in self._requirements:
            raise ValueError(
                f"Requirement '{requirement_id}' "
                "already exists."
            )

        self._requirements[requirement_id] = requirement

    def get(
        self,
        requirement_id: str,
    ) -> SecurityRequirement:
        if requirement_id not in self._requirements:
            raise KeyError(
                f"Requirement '{requirement_id}' "
                "was not found."
            )

        return self._requirements[requirement_id]

    def get_all(self) -> list[SecurityRequirement]:
        return list(self._requirements.values())

    def get_by_category(
        self,
        category: RequirementCategory,
    ) -> list[SecurityRequirement]:
        if not isinstance(
            category,
            RequirementCategory,
        ):
            raise TypeError(
                "Expected a RequirementCategory."
            )

        return [
            requirement
            for requirement in self._requirements.values()
            if requirement.category == category
        ]

    def remove(self, requirement_id: str) -> None:
        if requirement_id not in self._requirements:
            raise KeyError(
                f"Requirement '{requirement_id}' "
                "was not found."
            )

        del self._requirements[requirement_id]

    def __len__(self) -> int:
        return len(self._requirements)
