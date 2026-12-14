
from dataclasses import dataclass, replace
from enum import Enum

from core.base_module import BaseModule

from core.models import (
    ScanContext,
    ScanResult,
    Finding,
    FindingStatus,
    Severity,
)

from core.scope import ScanScope

from modules.a06_insecure_design.config import (
    A06Config,
    AssessmentConfig,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
)

from modules.a06_insecure_design.validators.requirement_validator import (
    RequirementValidator,
)

from modules.a06_insecure_design.validators.evidence_validator import (
    EvidenceValidator,
)

from modules.a06_insecure_design.detectors.business_logic import (
    BusinessLogicDetector,
)

from modules.a06_insecure_design.detectors.rate_limit import (
    RateLimitDetector,
)

from modules.a06_insecure_design.detectors.transaction_security import (
    TransactionSecurityDetector,
)

from modules.a06_insecure_design.detectors.workflow_validation import (
    WorkflowValidationDetector,
)


class AssessmentStatus(str, Enum):

    POTENTIAL = "Potential Violation"

    NO_VIOLATION = "No Violation Observed"

    NOT_TESTED = "Not Tested"

    ERROR = "Error"


@dataclass(frozen=True)
class AssessmentOutcome:

    assessment_id: str

    requirement_id: str

    category: RequirementCategory

    status: AssessmentStatus

    reason: str

    finding: Finding | None = None


@dataclass(frozen=True)
class A06AssessmentReport:

    outcomes: tuple[AssessmentOutcome, ...] = ()

    @property
    def total(self) -> int:

        return len(self.outcomes)

    def count(
        self,
        status: AssessmentStatus,
    ) -> int:

        return sum(
            outcome.status == status
            for outcome in self.outcomes
        )

    @property
    def potential_count(self) -> int:

        return self.count(
            AssessmentStatus.POTENTIAL
        )

    @property
    def no_violation_count(self) -> int:

        return self.count(
            AssessmentStatus.NO_VIOLATION
        )

    @property
    def not_tested_count(self) -> int:

        return self.count(
            AssessmentStatus.NOT_TESTED
        )

    @property
    def error_count(self) -> int:

        return self.count(
            AssessmentStatus.ERROR
        )

    @property
    def assessed_count(self) -> int:

        return (
            self.potential_count
            + self.no_violation_count
        )

    @property
    def coverage(self) -> float:

        if self.total == 0:

            return 0.0

        return self.assessed_count / self.total


class A06Scanner(BaseModule):

    module_id = "A06"

    name = "Insecure Design"

    def __init__(
        self,
        config: A06Config | None = None,
    ):

        if (
            config is not None
            and not isinstance(config, A06Config)
        ):

            raise TypeError(
                "Config must be an A06Config object."
            )

        self.config = (
            config
            if config is not None
            else A06Config()
        )

    @staticmethod
    def _create_detectors(scope):

        return {
            RequirementCategory.BUSINESS_LOGIC:
                BusinessLogicDetector(scope),

            RequirementCategory.RATE_LIMITING:
                RateLimitDetector(scope),

            RequirementCategory.TRANSACTION_SECURITY:
                TransactionSecurityDetector(scope),

            RequirementCategory.WORKFLOW_VALIDATION:
                WorkflowValidationDetector(scope),
        }

    @staticmethod
    def _outcome(
        assessment,
        status,
        reason,
        finding=None,
    ):

        return AssessmentOutcome(
            assessment_id=assessment.assessment_id,
            requirement_id=assessment.requirement_id,
            category=assessment.category,
            status=status,
            reason=reason,
            finding=finding,
        )

    def _assess(
        self,
        assessment: AssessmentConfig,
        detectors,
        requirement_validator,
        evidence_validator,
    ):

        requirement = assessment.requirement

        validation = requirement_validator.validate(
            requirement
        )

        if not validation.eligible_for_automation:

            return self._outcome(
                assessment,
                AssessmentStatus.NOT_TESTED,
                validation.reason,
            )

        if not assessment.has_rule:

            return self._outcome(
                assessment,
                AssessmentStatus.NOT_TESTED,
                "Security rule is missing.",
            )

        if not assessment.has_observation:

            return self._outcome(
                assessment,
                AssessmentStatus.NOT_TESTED,
                "Application observation is missing.",
            )

        detector = detectors[assessment.category]

        result = detector.assess(
            requirement,
            assessment.rule,
            assessment.observation,
        )

        if result.requirement_id != requirement.requirement_id:

            raise ValueError(
                "Detector returned an incorrect requirement ID."
            )

        status = AssessmentStatus(
            result.status.value
        )

        if status == AssessmentStatus.POTENTIAL:

            if result.finding is None:

                raise ValueError(
                    "Potential result has no finding."
                )

            if result.finding.requirement != requirement:

                raise ValueError(
                    "Finding requirement does not match assessment."
                )

            finding = evidence_validator.to_validated_finding(
                result.finding
            )

            if finding.status != FindingStatus.POTENTIAL:

                return self._outcome(
                    assessment,
                    AssessmentStatus.NOT_TESTED,
                    "Finding did not pass evidence validation.",
                )

            if finding.module_id != self.module_id:

                raise ValueError(
                    "Finding has an incorrect module ID."
                )

            finding = replace(
                finding,
                description=(
                    f"Assessment ID: "
                    f"{assessment.assessment_id}\n"
                    f"{finding.description}"
                ),
            )

            return self._outcome(
                assessment,
                AssessmentStatus.POTENTIAL,
                result.reason,
                finding,
            )

        if result.finding is not None:

            raise ValueError(
                "Non-potential result contains an unexpected finding."
            )

        return self._outcome(
            assessment,
            status,
            result.reason,
        )

    def assess_all(
        self,
        context: ScanContext,
    ) -> A06AssessmentReport:

        if not isinstance(context, ScanContext):

            raise TypeError(
                "Context must be a ScanContext object."
            )

        scope = ScanScope(context.target)

        requirement_validator = RequirementValidator(
            scope
        )

        evidence_validator = EvidenceValidator(
            scope
        )

        detectors = self._create_detectors(scope)

        outcomes = []

        for assessment in self.config.get_all():

            try:

                outcome = self._assess(
                    assessment,
                    detectors,
                    requirement_validator,
                    evidence_validator,
                )

            except Exception as error:

                outcome = self._outcome(
                    assessment,
                    AssessmentStatus.ERROR,
                    (
                        "Assessment execution failed: "
                        f"{type(error).__name__}."
                    ),
                )

            outcomes.append(outcome)

        return A06AssessmentReport(
            outcomes=tuple(outcomes)
        )

    def _not_tested_finding(
        self,
        outcome: AssessmentOutcome,
    ) -> Finding:

        return Finding(
            module_id=self.module_id,
            title="A06 requirement not assessed",
            description=(
                f"Assessment ID: {outcome.assessment_id}\n"
                f"Requirement ID: {outcome.requirement_id}\n"
                f"Category: {outcome.category.value}\n"
                f"Reason: {outcome.reason}"
            ),
            severity=Severity.INFO,
            status=FindingStatus.NOT_TESTED,
            recommendation=(
                "Provide sufficient verified context "
                "or perform an authorized manual review."
            ),
        )

    def scan(
        self,
        context: ScanContext,
    ) -> ScanResult:

        report = self.assess_all(context)

        findings = []

        errors = []

        if report.total == 0:

            findings.append(
                Finding(
                    module_id=self.module_id,
                    title="A06 assessment not configured",
                    description=(
                        "No security assessments were supplied. "
                        "Insecure Design has not been evaluated."
                    ),
                    severity=Severity.INFO,
                    status=FindingStatus.NOT_TESTED,
                    recommendation=(
                        "Supply documented security requirements, "
                        "rules and verified observations."
                    ),
                )
            )

        for outcome in report.outcomes:

            if outcome.status == AssessmentStatus.POTENTIAL:

                findings.append(outcome.finding)

            elif outcome.status == AssessmentStatus.NOT_TESTED:

                findings.append(
                    self._not_tested_finding(outcome)
                )

            elif outcome.status == AssessmentStatus.ERROR:

                errors.append(
                    f"{outcome.assessment_id}: "
                    f"{outcome.reason}"
                )

                findings.append(
                    self._not_tested_finding(outcome)
                )

        return ScanResult(
            module_id=self.module_id,
            findings=findings,
            errors=errors,
            completed=not errors,
        )
