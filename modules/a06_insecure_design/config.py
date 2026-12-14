
from dataclasses import dataclass
from types import MappingProxyType

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
)

from modules.a06_insecure_design.detectors.business_logic import (
    NumericBusinessRule,
    BusinessLogicObservation,
)

from modules.a06_insecure_design.detectors.rate_limit import (
    RateLimitRule,
    RateLimitObservation,
)

from modules.a06_insecure_design.detectors.transaction_security import (
    TransactionRule,
    TransactionObservation,
)

from modules.a06_insecure_design.detectors.workflow_validation import (
    WorkflowRule,
    WorkflowObservation,
)


SupportedRule = (
    NumericBusinessRule
    | RateLimitRule
    | TransactionRule
    | WorkflowRule
)


SupportedObservation = (
    BusinessLogicObservation
    | RateLimitObservation
    | TransactionObservation
    | WorkflowObservation
)


CATEGORY_TYPES = MappingProxyType({
    RequirementCategory.BUSINESS_LOGIC: (
        NumericBusinessRule,
        BusinessLogicObservation,
    ),

    RequirementCategory.RATE_LIMITING: (
        RateLimitRule,
        RateLimitObservation,
    ),

    RequirementCategory.TRANSACTION_SECURITY: (
        TransactionRule,
        TransactionObservation,
    ),

    RequirementCategory.WORKFLOW_VALIDATION: (
        WorkflowRule,
        WorkflowObservation,
    ),
})


@dataclass(frozen=True)
class AssessmentConfig:
    """
    Configuration for one A06 security assessment.

    Missing rules or observations are permitted so that
    the scanner can explicitly report Not Tested.
    """

    assessment_id: str

    requirement: SecurityRequirement

    rule: SupportedRule | None = None

    observation: SupportedObservation | None = None

    def __post_init__(self):

        if not isinstance(self.assessment_id, str):
            raise TypeError(
                "Assessment ID must be a string."
            )

        if not self.assessment_id.strip():
            raise ValueError(
                "Assessment ID cannot be empty."
            )

        if any(
            character.isspace()
            or ord(character) < 32
            or ord(character) == 127
            for character in self.assessment_id
        ):
            raise ValueError(
                "Assessment ID contains invalid characters."
            )

        if not isinstance(
            self.requirement,
            SecurityRequirement,
        ):
            raise TypeError(
                "Invalid security requirement."
            )

        category = self.requirement.category

        if category not in CATEGORY_TYPES:
            raise ValueError(
                "Unsupported requirement category."
            )

        expected_rule, expected_observation = (
            CATEGORY_TYPES[category]
        )

        if self.rule is not None:

            if not isinstance(
                self.rule,
                expected_rule,
            ):
                raise TypeError(
                    f"Rule must be "
                    f"{expected_rule.__name__} "
                    f"for category {category.value}."
                )

        if self.observation is not None:

            if not isinstance(
                self.observation,
                expected_observation,
            ):
                raise TypeError(
                    f"Observation must be "
                    f"{expected_observation.__name__} "
                    f"for category {category.value}."
                )

    @property
    def category(self) -> RequirementCategory:

        return self.requirement.category

    @property
    def requirement_id(self) -> str:

        return self.requirement.requirement_id

    @property
    def has_rule(self) -> bool:

        return self.rule is not None

    @property
    def has_observation(self) -> bool:

        return self.observation is not None

    @property
    def has_complete_inputs(self) -> bool:

        return (
            self.has_rule
            and self.has_observation
        )

    @property
    def ready_for_validation(self) -> bool:
        """
        Indicates preliminary configuration readiness.

        This does not establish scope validity,
        evidence authenticity, or detector eligibility.
        """

        return (
            self.has_complete_inputs
            and not self.requirement.manual_review_required
        )


@dataclass(frozen=True)
class A06Config:
    """
    Immutable collection of configured A06 assessments.
    """

    assessments: tuple[AssessmentConfig, ...] = ()

    def __post_init__(self):

        if not isinstance(self.assessments, tuple):
            raise TypeError(
                "Assessments must be supplied as a tuple."
            )

        assessment_ids = set()

        requirements = {}

        for assessment in self.assessments:

            if not isinstance(
                assessment,
                AssessmentConfig,
            ):
                raise TypeError(
                    "Every assessment must be "
                    "an AssessmentConfig object."
                )

            if assessment.assessment_id in assessment_ids:
                raise ValueError(
                    "Duplicate assessment ID: "
                    f"{assessment.assessment_id}"
                )

            assessment_ids.add(
                assessment.assessment_id
            )

            requirement_id = assessment.requirement_id

            if requirement_id in requirements:

                if (
                    requirements[requirement_id]
                    != assessment.requirement
                ):
                    raise ValueError(
                        "Conflicting definitions for "
                        f"requirement {requirement_id}."
                    )

            else:

                requirements[requirement_id] = (
                    assessment.requirement
                )

    @property
    def total_assessments(self) -> int:

        return len(self.assessments)

    @property
    def is_empty(self) -> bool:

        return self.total_assessments == 0

    @property
    def ready_count(self) -> int:

        return sum(
            assessment.ready_for_validation
            for assessment in self.assessments
        )

    @property
    def incomplete_count(self) -> int:

        return sum(
            not assessment.has_complete_inputs
            for assessment in self.assessments
        )

    @property
    def manual_review_count(self) -> int:

        return sum(
            assessment.requirement.manual_review_required
            for assessment in self.assessments
        )

    def get_all(self) -> tuple[AssessmentConfig, ...]:

        return self.assessments

    def get_assessment(
        self,
        assessment_id: str,
    ) -> AssessmentConfig:

        if not isinstance(assessment_id, str):
            raise TypeError(
                "Assessment ID must be a string."
            )

        for assessment in self.assessments:

            if assessment.assessment_id == assessment_id:

                return assessment

        raise KeyError(
            f"Unknown assessment ID: {assessment_id}"
        )

    def get_by_category(
        self,
        category: RequirementCategory,
    ) -> tuple[AssessmentConfig, ...]:

        if not isinstance(
            category,
            RequirementCategory,
        ):
            raise TypeError(
                "Invalid requirement category."
            )

        return tuple(
            assessment
            for assessment in self.assessments
            if assessment.category == category
        )

    def get_ready(
        self,
    ) -> tuple[AssessmentConfig, ...]:

        return tuple(
            assessment
            for assessment in self.assessments
            if assessment.ready_for_validation
        )

    def get_incomplete(
        self,
    ) -> tuple[AssessmentConfig, ...]:

        return tuple(
            assessment
            for assessment in self.assessments
            if not assessment.has_complete_inputs
        )

    def get_manual_review(
        self,
    ) -> tuple[AssessmentConfig, ...]:

        return tuple(
            assessment
            for assessment in self.assessments
            if assessment.requirement.manual_review_required
        )
