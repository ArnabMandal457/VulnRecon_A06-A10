
from dataclasses import replace

import pytest

from core.models import (
    ScanTarget,
    Severity,
    FindingStatus,
)

from core.scope import ScanScope

from lab.workflow_validation import (
    WorkflowLabMode,
    LAB_ENDPOINT,
    LAB_URL,
    simulate_workflow,
)

from modules.a06_insecure_design.detectors.workflow_validation import (
    WorkflowCheck,
    WorkflowDecision,
    WorkflowStatus,
    WorkflowRule,
    WorkflowValidationDetector,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
)

from modules.a06_insecure_design.validators.evidence_validator import (
    EvidenceValidator,
)


@pytest.fixture
def scope():

    return ScanScope(
        ScanTarget("http://127.0.0.1:5000")
    )


@pytest.fixture
def detector(scope):

    return WorkflowValidationDetector(scope)


@pytest.fixture
def requirement():

    return SecurityRequirement(
        requirement_id="A06-WF-LAB-001",
        title="Document approval workflow",
        description="Evaluate fictional workflow restrictions.",
        category=RequirementCategory.WORKFLOW_VALIDATION,
        expected_behavior="Reject prohibited workflow behavior.",
        severity=Severity.HIGH,
        endpoint=LAB_ENDPOINT,
        manual_review_required=False,
    )


def make_scenario(check):

    if check == WorkflowCheck.STATE_TRANSITIONS:

        rule = WorkflowRule(
            check=check,
            allowed_transitions=(
                ("Draft", "Reviewed"),
                ("Reviewed", "Completed"),
            ),
        )

        arguments = {
            "transitions": (
                ("Draft", "Completed"),
            ),
        }

    elif check == WorkflowCheck.REPEATED_STEPS:

        rule = WorkflowRule(
            check=check,
            non_repeatable_steps=("Approve",),
        )

        arguments = {
            "steps": (
                "Create",
                "Verify",
                "Approve",
                "Approve",
            ),
        }

    elif check == WorkflowCheck.STEP_ORDER:

        rule = WorkflowRule(
            check=check,
            required_steps=(
                "Create",
                "Verify",
                "Approve",
            ),
        )

        arguments = {
            "steps": (
                "Create",
                "Approve",
                "Verify",
            ),
        }

    else:

        rule = WorkflowRule(
            check=check,
            required_steps=(
                "Create",
                "Verify",
                "Approve",
            ),
        )

        arguments = {
            "steps": (
                "Create",
                "Approve",
            ),
            "completion_attempted": True,
        }

    return rule, arguments


@pytest.mark.parametrize(
    "mode",
    [None, "Secure", 123, True],
)
def test_invalid_mode(mode):

    with pytest.raises(TypeError):
        simulate_workflow(mode)


@pytest.mark.parametrize(
    "value",
    [None, 1, "True"],
)
def test_invalid_completion_flag(value):

    with pytest.raises(TypeError):

        simulate_workflow(
            WorkflowLabMode.SECURE,
            completion_attempted=value,
        )


@pytest.mark.parametrize(
    "steps",
    [
        ["Create"],
        ("",),
        (None,),
    ],
)
def test_invalid_steps(steps):

    with pytest.raises((TypeError, ValueError)):

        simulate_workflow(
            WorkflowLabMode.SECURE,
            steps=steps,
        )


@pytest.mark.parametrize(
    "transitions",
    [
        [("Draft", "Reviewed")],
        (("Draft",),),
        (("Draft", None),),
    ],
)
def test_invalid_transitions(transitions):

    with pytest.raises((TypeError, ValueError)):

        simulate_workflow(
            WorkflowLabMode.SECURE,
            transitions=transitions,
        )


@pytest.mark.parametrize(
    "mode",
    list(WorkflowLabMode),
)
def test_observation_context(mode):

    observation = simulate_workflow(mode)

    assert observation.affected_url == LAB_URL
    assert observation.same_workflow is True
    assert observation.context_verified is True
    assert observation.complete_observation is True


@pytest.mark.parametrize(
    "check",
    list(WorkflowCheck),
)
@pytest.mark.parametrize(
    "mode,expected",
    [
        (
            WorkflowLabMode.SECURE,
            WorkflowDecision.REJECTED,
        ),
        (
            WorkflowLabMode.INSECURE,
            WorkflowDecision.ACCEPTED,
        ),
        (
            WorkflowLabMode.AMBIGUOUS,
            WorkflowDecision.UNKNOWN,
        ),
    ],
)
def test_application_decisions(
    check,
    mode,
    expected,
):

    _, arguments = make_scenario(check)

    observation = simulate_workflow(
        mode,
        **arguments,
    )

    assert observation.decision == expected


@pytest.mark.parametrize(
    "mode,expected_decision,expected_completed",
    [
        (
            WorkflowLabMode.SECURE,
            WorkflowDecision.ACCEPTED,
            True,
        ),
        (
            WorkflowLabMode.INSECURE,
            WorkflowDecision.ACCEPTED,
            True,
        ),
        (
            WorkflowLabMode.AMBIGUOUS,
            WorkflowDecision.UNKNOWN,
            None,
        ),
    ],
)
def test_valid_workflow(
    mode,
    expected_decision,
    expected_completed,
):

    observation = simulate_workflow(
        mode,
        steps=("Create", "Verify", "Approve"),
        transitions=(
            ("Draft", "Reviewed"),
            ("Reviewed", "Completed"),
        ),
        completion_attempted=True,
    )

    assert observation.decision == expected_decision

    assert observation.completed == expected_completed


@pytest.mark.parametrize(
    "steps",
    [
        (),
        ("Create",),
        ("Create", "Verify"),
        ("Create", "Approve"),
        ("Approve", "Verify", "Create"),
    ],
)
def test_secure_incomplete_workflow(steps):

    observation = simulate_workflow(
        WorkflowLabMode.SECURE,
        steps=steps,
        completion_attempted=True,
    )

    assert observation.decision == WorkflowDecision.REJECTED
    assert observation.completed is False


def test_secure_partial_progress():

    observation = simulate_workflow(
        WorkflowLabMode.SECURE,
        steps=("Create", "Verify"),
    )

    assert observation.decision == WorkflowDecision.ACCEPTED
    assert observation.completed is False


def test_secure_unknown_step():

    observation = simulate_workflow(
        WorkflowLabMode.SECURE,
        steps=("Create", "Unexpected"),
    )

    assert observation.decision == WorkflowDecision.REJECTED


def test_secure_discontinuous_transition():

    observation = simulate_workflow(
        WorkflowLabMode.SECURE,
        transitions=(
            ("Draft", "Reviewed"),
            ("Draft", "Completed"),
        ),
    )

    assert observation.decision == WorkflowDecision.REJECTED


def test_secure_incomplete_state_at_completion():

    observation = simulate_workflow(
        WorkflowLabMode.SECURE,
        steps=("Create", "Verify", "Approve"),
        transitions=(
            ("Draft", "Reviewed"),
        ),
        completion_attempted=True,
    )

    assert observation.decision == WorkflowDecision.REJECTED
    assert observation.completed is False


@pytest.mark.parametrize(
    "check",
    list(WorkflowCheck),
)
@pytest.mark.parametrize(
    "mode,expected",
    [
        (
            WorkflowLabMode.SECURE,
            WorkflowStatus.NO_VIOLATION,
        ),
        (
            WorkflowLabMode.INSECURE,
            WorkflowStatus.POTENTIAL,
        ),
        (
            WorkflowLabMode.AMBIGUOUS,
            WorkflowStatus.NOT_TESTED,
        ),
    ],
)
def test_detector_lab_integration(
    detector,
    requirement,
    check,
    mode,
    expected,
):

    rule, arguments = make_scenario(check)

    observation = simulate_workflow(
        mode,
        **arguments,
    )

    result = detector.assess(
        requirement,
        rule,
        observation,
    )

    assert result.status == expected

    if expected == WorkflowStatus.POTENTIAL:

        assert result.finding is not None

        assert result.finding.status == (
            FindingStatus.POTENTIAL
        )

        assert result.finding.evidence

    else:

        assert result.finding is None


@pytest.mark.parametrize(
    "check",
    list(WorkflowCheck),
)
def test_valid_behavior_not_security_violation(
    detector,
    requirement,
    check,
):

    rule, _ = make_scenario(check)

    observation = simulate_workflow(
        WorkflowLabMode.SECURE,
        steps=("Create", "Verify", "Approve"),
        transitions=(
            ("Draft", "Reviewed"),
            ("Reviewed", "Completed"),
        ),
        completion_attempted=True,
    )

    result = detector.assess(
        requirement,
        rule,
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


@pytest.mark.parametrize(
    "field",
    [
        "same_workflow",
        "context_verified",
        "complete_observation",
    ],
)
def test_unverified_lab_context(
    detector,
    requirement,
    field,
):

    rule, arguments = make_scenario(
        WorkflowCheck.COMPLETION
    )

    observation = simulate_workflow(
        WorkflowLabMode.INSECURE,
        **arguments,
    )

    observation = replace(
        observation,
        **{field: False},
    )

    result = detector.assess(
        requirement,
        rule,
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED

    assert result.finding is None


@pytest.mark.parametrize(
    "check",
    list(WorkflowCheck),
)
def test_lab_evidence_validation(
    scope,
    detector,
    requirement,
    check,
):

    rule, arguments = make_scenario(check)

    observation = simulate_workflow(
        WorkflowLabMode.INSECURE,
        **arguments,
    )

    result = detector.assess(
        requirement,
        rule,
        observation,
    )

    validator = EvidenceValidator(scope)

    validation = validator.validate(
        result.finding
    )

    assert validation.is_relevant

    finding = validator.to_validated_finding(
        result.finding
    )

    assert finding.module_id == "A06"
    assert finding.status == FindingStatus.POTENTIAL
    assert finding.affected_url == LAB_URL
    assert finding.evidence


def test_simulation_is_deterministic():

    arguments = {
        "steps": ("Create", "Approve"),
        "completion_attempted": True,
    }

    first = simulate_workflow(
        WorkflowLabMode.SECURE,
        **arguments,
    )

    second = simulate_workflow(
        WorkflowLabMode.SECURE,
        **arguments,
    )

    assert first == second


def test_lab_does_not_send_requests(monkeypatch):

    def blocked_request(*args, **kwargs):

        pytest.fail(
            "Workflow laboratory attempted network access."
        )

    monkeypatch.setattr(
        "requests.sessions.Session.request",
        blocked_request,
    )

    monkeypatch.setattr(
        "socket.socket.connect",
        blocked_request,
    )

    for mode in WorkflowLabMode:

        for check in WorkflowCheck:

            _, arguments = make_scenario(check)

            observation = simulate_workflow(
                mode,
                **arguments,
            )

            assert observation is not None
