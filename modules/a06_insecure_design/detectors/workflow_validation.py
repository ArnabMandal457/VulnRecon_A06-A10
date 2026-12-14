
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


class WorkflowCheck(str, Enum):
    """Supported workflow security checks."""

    MANDATORY_STEPS = "Mandatory Steps"
    STEP_ORDER = "Step Order"
    STATE_TRANSITIONS = "State Transitions"
    REPEATED_STEPS = "Repeated Steps"
    COMPLETION = "Completion Prerequisites"


class WorkflowDecision(str, Enum):
    """Observed application decision."""

    ACCEPTED = "Accepted"
    REJECTED = "Rejected"
    UNKNOWN = "Unknown"


class WorkflowStatus(str, Enum):
    """Workflow assessment outcomes."""

    POTENTIAL = "Potential Violation"
    NO_VIOLATION = "No Violation Observed"
    NOT_TESTED = "Not Tested"


def validate_steps(steps, field_name):
    """Validate an immutable collection of step names."""

    if not isinstance(steps, tuple):
        raise TypeError(
            f"{field_name} must be a tuple."
        )

    for step in steps:
        if not isinstance(step, str) or not step.strip():
            raise ValueError(
                f"{field_name} contains an invalid step."
            )


def validate_transitions(transitions, field_name):
    """Validate state transition pairs."""

    if not isinstance(transitions, tuple):
        raise TypeError(
            f"{field_name} must be a tuple."
        )

    for transition in transitions:

        if (
            not isinstance(transition, tuple)
            or len(transition) != 2
        ):
            raise ValueError(
                "Each transition must contain two states."
            )

        validate_steps(
            transition,
            field_name,
        )


@dataclass(frozen=True)
class WorkflowRule:
    """Defines documented workflow restrictions."""

    check: WorkflowCheck

    required_steps: tuple[str, ...] = ()

    allowed_transitions: tuple[
        tuple[str, str], ...
    ] = ()

    non_repeatable_steps: tuple[str, ...] = ()

    def __post_init__(self):

        if not isinstance(self.check, WorkflowCheck):
            raise TypeError("Invalid workflow check.")

        validate_steps(
            self.required_steps,
            "required_steps",
        )

        validate_steps(
            self.non_repeatable_steps,
            "non_repeatable_steps",
        )

        validate_transitions(
            self.allowed_transitions,
            "allowed_transitions",
        )

        for collection in (
            self.required_steps,
            self.non_repeatable_steps,
            self.allowed_transitions,
        ):
            if len(collection) != len(set(collection)):
                raise ValueError(
                    "Workflow rules cannot contain duplicates."
                )

        if self.check in (
            WorkflowCheck.MANDATORY_STEPS,
            WorkflowCheck.STEP_ORDER,
            WorkflowCheck.COMPLETION,
        ):
            if not self.required_steps:
                raise ValueError(
                    "Required workflow steps are missing."
                )

        if self.check == WorkflowCheck.STEP_ORDER:
            if len(self.required_steps) < 2:
                raise ValueError(
                    "Step ordering requires at least two steps."
                )

        if self.check == WorkflowCheck.STATE_TRANSITIONS:
            if not self.allowed_transitions:
                raise ValueError(
                    "Allowed transitions are missing."
                )

        if self.check == WorkflowCheck.REPEATED_STEPS:
            if not self.non_repeatable_steps:
                raise ValueError(
                    "Non-repeatable steps are missing."
                )


@dataclass(frozen=True)
class WorkflowObservation:
    """Stores a controlled workflow observation."""

    affected_url: str
    decision: WorkflowDecision

    attempted_steps: tuple[str, ...] = ()

    attempted_transitions: tuple[
        tuple[str, str], ...
    ] = ()

    completion_attempted: bool = False

    completed: bool | None = None

    same_workflow: bool = False

    context_verified: bool = False

    complete_observation: bool = False

    def __post_init__(self):

        if not isinstance(self.affected_url, str):
            raise TypeError("Invalid affected URL.")

        if not isinstance(
            self.decision,
            WorkflowDecision,
        ):
            raise TypeError(
                "Invalid workflow decision."
            )

        validate_steps(
            self.attempted_steps,
            "attempted_steps",
        )

        validate_transitions(
            self.attempted_transitions,
            "attempted_transitions",
        )

        for field_name in (
            "completion_attempted",
            "same_workflow",
            "context_verified",
            "complete_observation",
        ):

            if type(getattr(self, field_name)) is not bool:
                raise TypeError(
                    f"{field_name} must be boolean."
                )

        if (
            self.completed is not None
            and type(self.completed) is not bool
        ):
            raise TypeError(
                "completed must be boolean or None."
            )


@dataclass(frozen=True)
class WorkflowResult:
    """Stores the workflow assessment result."""

    requirement_id: str
    status: WorkflowStatus
    reason: str
    finding: DesignFinding | None = None


class WorkflowValidationDetector:
    """
    Evaluates documented workflow restrictions.

    This detector operates offline and does not
    execute workflows or perform network requests.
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
        rule: WorkflowRule,
        observation: WorkflowObservation,
    ) -> WorkflowResult:

        if not isinstance(
            requirement,
            SecurityRequirement,
        ):
            raise TypeError(
                "Invalid security requirement."
            )

        if not isinstance(rule, WorkflowRule):
            raise TypeError("Invalid workflow rule.")

        if not isinstance(
            observation,
            WorkflowObservation,
        ):
            raise TypeError(
                "Invalid workflow observation."
            )

        if (
            requirement.category
            != RequirementCategory.WORKFLOW_VALIDATION
        ):
            raise ValueError(
                "Requirement must belong to "
                "the Workflow Validation category."
            )

        def not_tested(reason):

            return WorkflowResult(
                requirement_id=requirement.requirement_id,
                status=WorkflowStatus.NOT_TESTED,
                reason=reason,
            )

        def no_violation(reason):

            return WorkflowResult(
                requirement_id=requirement.requirement_id,
                status=WorkflowStatus.NO_VIOLATION,
                reason=reason,
            )

        def potential(title, observed, recommendation):

            evidence = DesignEvidence(
                description=title,
                source="Controlled workflow observation",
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

            return WorkflowResult(
                requirement_id=requirement.requirement_id,
                status=WorkflowStatus.POTENTIAL,
                reason=(
                    "A possible workflow rule violation "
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
            observation.same_workflow,
            observation.context_verified,
            observation.complete_observation,
        )):
            return not_tested(
                "Workflow context is incomplete or unverified."
            )

        if observation.decision == WorkflowDecision.UNKNOWN:
            return not_tested(
                "Workflow decision is unknown."
            )

        accepted = (
            observation.decision
            == WorkflowDecision.ACCEPTED
        )

        if observation.completed is True:

            if (
                not observation.completion_attempted
                or not accepted
            ):
                return not_tested(
                    "Workflow completion evidence "
                    "is contradictory."
                )

        steps = observation.attempted_steps

        missing_steps = tuple(
            step
            for step in rule.required_steps
            if step not in steps
        )

        if rule.check in (
            WorkflowCheck.MANDATORY_STEPS,
            WorkflowCheck.COMPLETION,
        ):

            if not observation.completion_attempted:
                return not_tested(
                    "Workflow completion was not attempted."
                )

            if not missing_steps:
                return not_tested(
                    "No missing prerequisite was established."
                )

            if observation.completed is None:
                return not_tested(
                    "Workflow completion outcome is unavailable."
                )

            if observation.completed:

                return potential(
                    "Potential workflow prerequisite bypass",
                    (
                        f"Required steps={rule.required_steps}; "
                        f"attempted steps={steps}; "
                        f"missing steps={missing_steps}; "
                        "workflow reportedly completed."
                    ),
                    (
                        "Enforce mandatory workflow "
                        "prerequisites on the server before "
                        "allowing completion."
                    ),
                )

            if not accepted:
                return no_violation(
                    "Completion with missing prerequisites "
                    "was rejected."
                )

            return not_tested(
                "The request was accepted but workflow "
                "completion was not established."
            )

        if rule.check == WorkflowCheck.STEP_ORDER:

            if missing_steps:
                return not_tested(
                    "Required steps are missing; "
                    "ordering cannot be isolated."
                )

            if any(
                steps.count(step) != 1
                for step in rule.required_steps
            ):
                return not_tested(
                    "Repeated required steps make "
                    "ordering ambiguous."
                )

            positions = tuple(
                steps.index(step)
                for step in rule.required_steps
            )

            if positions == tuple(sorted(positions)):
                return not_tested(
                    "No prohibited step order was attempted."
                )

            if accepted:
                return potential(
                    "Potential workflow step ordering violation",
                    (
                        f"Required order={rule.required_steps}; "
                        f"attempted order={steps}; "
                        "invalid sequence reportedly accepted."
                    ),
                    (
                        "Enforce server-side workflow "
                        "step ordering."
                    ),
                )

            return no_violation(
                "The prohibited step order was rejected."
            )

        if rule.check == WorkflowCheck.STATE_TRANSITIONS:

            transitions = observation.attempted_transitions

            if not transitions:
                return not_tested(
                    "State transition records are missing."
                )

            for previous, current in zip(
                transitions,
                transitions[1:],
            ):
                if previous[1] != current[0]:
                    return not_tested(
                        "State transition records "
                        "are discontinuous."
                    )

            prohibited = tuple(
                transition
                for transition in transitions
                if transition not in rule.allowed_transitions
            )

            if not prohibited:
                return not_tested(
                    "No prohibited transition was attempted."
                )

            if accepted:
                return potential(
                    "Potential prohibited state transition",
                    (
                        f"Allowed transitions="
                        f"{rule.allowed_transitions}; "
                        f"prohibited transitions={prohibited}; "
                        "invalid transition reportedly accepted."
                    ),
                    (
                        "Enforce an explicit server-side "
                        "state transition policy."
                    ),
                )

            return no_violation(
                "The prohibited state transition was rejected."
            )

        if rule.check == WorkflowCheck.REPEATED_STEPS:

            repeated = tuple(
                step
                for step in rule.non_repeatable_steps
                if steps.count(step) > 1
            )

            if not repeated:
                return not_tested(
                    "No prohibited repetition was attempted."
                )

            if accepted:
                return potential(
                    "Potential prohibited workflow repetition",
                    (
                        f"Non-repeatable steps="
                        f"{rule.non_repeatable_steps}; "
                        f"attempted steps={steps}; "
                        f"repeated steps={repeated}; "
                        "repetition reportedly accepted."
                    ),
                    (
                        "Enforce non-repeatable workflow "
                        "operations using server-side "
                        "state and idempotency controls."
                    ),
                )

            return no_violation(
                "The prohibited repetition was rejected."
            )

        return not_tested(
            "Unsupported workflow security check."
        )
