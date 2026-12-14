
from dataclasses import FrozenInstanceError, replace

import pytest

from core.models import (
    ScanTarget,
    Severity,
    FindingStatus,
)

from core.scope import ScanScope

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
)

from modules.a06_insecure_design.detectors.workflow_validation import (
    WorkflowCheck,
    WorkflowDecision,
    WorkflowStatus,
    WorkflowRule,
    WorkflowObservation,
    WorkflowValidationDetector,
)

from modules.a06_insecure_design.validators.evidence_validator import (
    EvidenceValidator,
)


BASE_URL = "http://127.0.0.1:5000"

ENDPOINT = "/a06/workflow/simulation"

AFFECTED_URL = BASE_URL + ENDPOINT


@pytest.fixture
def scope():
    return ScanScope(
        ScanTarget(BASE_URL)
    )


@pytest.fixture
def detector(scope):
    return WorkflowValidationDetector(scope)


@pytest.fixture
def requirement():
    return SecurityRequirement(
        requirement_id="A06-WF-001",
        title="Workflow restrictions",
        description="Validate documented workflow rules.",
        category=RequirementCategory.WORKFLOW_VALIDATION,
        expected_behavior="Reject prohibited workflow behavior.",
        severity=Severity.HIGH,
        endpoint=ENDPOINT,
        manual_review_required=False,
    )


def make_rule(check):

    if check == WorkflowCheck.STATE_TRANSITIONS:
        return WorkflowRule(
            check=check,
            allowed_transitions=(
                ("Draft", "Reviewed"),
                ("Reviewed", "Completed"),
            ),
        )

    if check == WorkflowCheck.REPEATED_STEPS:
        return WorkflowRule(
            check=check,
            non_repeatable_steps=("Approve",),
        )

    return WorkflowRule(
        check=check,
        required_steps=(
            "Create",
            "Verify",
            "Approve",
        ),
    )


def make_observation(
    check,
    decision=WorkflowDecision.ACCEPTED,
):

    common = {
        "affected_url": AFFECTED_URL,
        "decision": decision,
        "same_workflow": True,
        "context_verified": True,
        "complete_observation": True,
    }

    if check == WorkflowCheck.STATE_TRANSITIONS:

        return WorkflowObservation(
            **common,
            attempted_transitions=(
                ("Draft", "Completed"),
            ),
        )

    if check == WorkflowCheck.REPEATED_STEPS:

        return WorkflowObservation(
            **common,
            attempted_steps=(
                "Create",
                "Approve",
                "Approve",
            ),
        )

    if check == WorkflowCheck.STEP_ORDER:

        return WorkflowObservation(
            **common,
            attempted_steps=(
                "Create",
                "Approve",
                "Verify",
            ),
        )

    return WorkflowObservation(
        **common,
        attempted_steps=(
            "Create",
            "Approve",
        ),
        completion_attempted=True,
        completed=(
            decision == WorkflowDecision.ACCEPTED
        ),
    )


@pytest.mark.parametrize(
    "check",
    list(WorkflowCheck),
)
def test_rule_creation(check):

    rule = make_rule(check)

    assert rule.check == check


@pytest.mark.parametrize(
    "check",
    [None, "Step Order", 123, True],
)
def test_invalid_rule_check(check):

    with pytest.raises(TypeError):
        WorkflowRule(check=check)


@pytest.mark.parametrize(
    "check",
    list(WorkflowCheck),
)
def test_missing_rule_context(check):

    with pytest.raises(ValueError):
        WorkflowRule(check=check)


@pytest.mark.parametrize(
    "steps",
    [
        ("",),
        ("   ",),
        (123,),
        (None,),
        ("Verify", "Verify"),
    ],
)
def test_invalid_required_steps(steps):

    with pytest.raises(ValueError):

        WorkflowRule(
            check=WorkflowCheck.MANDATORY_STEPS,
            required_steps=steps,
        )


def test_required_steps_must_be_tuple():

    with pytest.raises(TypeError):

        WorkflowRule(
            check=WorkflowCheck.MANDATORY_STEPS,
            required_steps=["Verify"],
        )


def test_order_requires_two_steps():

    with pytest.raises(ValueError):

        WorkflowRule(
            check=WorkflowCheck.STEP_ORDER,
            required_steps=("Verify",),
        )


@pytest.mark.parametrize(
    "transitions",
    [
        (("Draft",),),
        (("Draft", "Reviewed", "Completed"),),
        (("Draft", ""),),
        (("Draft", None),),
        ("Draft",),
        (
            ("Draft", "Reviewed"),
            ("Draft", "Reviewed"),
        ),
    ],
)
def test_invalid_allowed_transitions(transitions):

    with pytest.raises(ValueError):

        WorkflowRule(
            check=WorkflowCheck.STATE_TRANSITIONS,
            allowed_transitions=transitions,
        )


def test_rule_immutable():

    rule = make_rule(
        WorkflowCheck.MANDATORY_STEPS
    )

    with pytest.raises(FrozenInstanceError):
        rule.required_steps = ()


def test_observation_creation():

    observation = make_observation(
        WorkflowCheck.MANDATORY_STEPS
    )

    assert observation.affected_url == AFFECTED_URL
    assert observation.completed is True
    assert observation.context_verified is True


@pytest.mark.parametrize(
    "decision",
    [None, "Accepted", 123, True],
)
def test_invalid_decision(decision):

    with pytest.raises(TypeError):

        WorkflowObservation(
            affected_url=AFFECTED_URL,
            decision=decision,
        )


@pytest.mark.parametrize(
    "field_name",
    [
        "completion_attempted",
        "same_workflow",
        "context_verified",
        "complete_observation",
    ],
)
@pytest.mark.parametrize(
    "value",
    [None, 1, "True"],
)
def test_invalid_context_flags(
    field_name,
    value,
):

    with pytest.raises(TypeError):

        WorkflowObservation(
            affected_url=AFFECTED_URL,
            decision=WorkflowDecision.ACCEPTED,
            **{field_name: value},
        )


@pytest.mark.parametrize(
    "value",
    [1, "True", [], {}],
)
def test_invalid_completed_value(value):

    with pytest.raises(TypeError):

        WorkflowObservation(
            affected_url=AFFECTED_URL,
            decision=WorkflowDecision.ACCEPTED,
            completed=value,
        )


def test_invalid_observation_url_type():

    with pytest.raises(TypeError):

        WorkflowObservation(
            affected_url=None,
            decision=WorkflowDecision.ACCEPTED,
        )


def test_default_context_is_unverified():

    observation = WorkflowObservation(
        affected_url=AFFECTED_URL,
        decision=WorkflowDecision.UNKNOWN,
    )

    assert observation.same_workflow is False
    assert observation.context_verified is False
    assert observation.complete_observation is False
    assert observation.completed is None


def test_observation_immutable():

    observation = make_observation(
        WorkflowCheck.MANDATORY_STEPS
    )

    with pytest.raises(FrozenInstanceError):
        observation.completed = False


def test_detector_initialization(scope):

    detector = WorkflowValidationDetector(scope)

    assert detector.scope is scope


@pytest.mark.parametrize(
    "scope",
    [None, "invalid", 123],
)
def test_invalid_scope(scope):

    with pytest.raises(TypeError):
        WorkflowValidationDetector(scope)


@pytest.mark.parametrize(
    "argument",
    [
        "requirement",
        "rule",
        "observation",
    ],
)
def test_invalid_assessment_argument(
    detector,
    requirement,
    argument,
):

    arguments = {
        "requirement": requirement,
        "rule": make_rule(
            WorkflowCheck.MANDATORY_STEPS
        ),
        "observation": make_observation(
            WorkflowCheck.MANDATORY_STEPS
        ),
    }

    arguments[argument] = None

    with pytest.raises(TypeError):
        detector.assess(**arguments)


def test_wrong_requirement_category(
    detector,
    requirement,
):

    requirement = replace(
        requirement,
        category=RequirementCategory.BUSINESS_LOGIC,
    )

    with pytest.raises(ValueError):

        detector.assess(
            requirement,
            make_rule(
                WorkflowCheck.MANDATORY_STEPS
            ),
            make_observation(
                WorkflowCheck.MANDATORY_STEPS
            ),
        )


@pytest.mark.parametrize(
    "check",
    list(WorkflowCheck),
)
@pytest.mark.parametrize(
    "decision,expected",
    [
        (
            WorkflowDecision.ACCEPTED,
            WorkflowStatus.POTENTIAL,
        ),
        (
            WorkflowDecision.REJECTED,
            WorkflowStatus.NO_VIOLATION,
        ),
        (
            WorkflowDecision.UNKNOWN,
            WorkflowStatus.NOT_TESTED,
        ),
    ],
)
def test_assessment_outcomes(
    detector,
    requirement,
    check,
    decision,
    expected,
):

    result = detector.assess(
        requirement,
        make_rule(check),
        make_observation(check, decision),
    )

    assert result.status == expected

    if expected == WorkflowStatus.POTENTIAL:

        assert result.finding is not None

        assert (
            result.finding.status
            == FindingStatus.POTENTIAL
        )

        assert result.finding.evidence

    else:

        assert result.finding is None


@pytest.mark.parametrize(
    "check",
    list(WorkflowCheck),
)
def test_valid_behavior_not_violation_test(
    detector,
    requirement,
    check,
):

    observation = replace(
        make_observation(check),
        attempted_steps=(
            "Create",
            "Verify",
            "Approve",
        ),
        attempted_transitions=(
            ("Draft", "Reviewed"),
            ("Reviewed", "Completed"),
        ),
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


@pytest.mark.parametrize(
    "field_name",
    [
        "same_workflow",
        "context_verified",
        "complete_observation",
    ],
)
def test_missing_context(
    detector,
    requirement,
    field_name,
):

    check = WorkflowCheck.MANDATORY_STEPS

    observation = replace(
        make_observation(check),
        **{field_name: False},
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


@pytest.mark.parametrize(
    "url",
    [
        "",
        "/a06/workflow/simulation",
        "https://example.com/workflow",
        "http://127.0.0.1:9000/workflow",
        BASE_URL + "/different",
        AFFECTED_URL + "#fragment",
        AFFECTED_URL + "?mode=other",
    ],
)
def test_invalid_observation_endpoint(
    detector,
    requirement,
    url,
):

    check = WorkflowCheck.MANDATORY_STEPS

    observation = replace(
        make_observation(check),
        affected_url=url,
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


@pytest.mark.parametrize(
    "endpoint",
    ["", ENDPOINT + "#fragment"],
)
def test_invalid_requirement_endpoint(
    detector,
    requirement,
    endpoint,
):

    requirement = replace(
        requirement,
        endpoint=endpoint,
    )

    check = WorkflowCheck.MANDATORY_STEPS

    result = detector.assess(
        requirement,
        make_rule(check),
        make_observation(check),
    )

    assert result.status == WorkflowStatus.NOT_TESTED


def test_manual_review(
    detector,
    requirement,
):

    requirement = replace(
        requirement,
        manual_review_required=True,
    )

    check = WorkflowCheck.MANDATORY_STEPS

    result = detector.assess(
        requirement,
        make_rule(check),
        make_observation(check),
    )

    assert result.status == WorkflowStatus.NOT_TESTED
    assert result.finding is None


@pytest.mark.parametrize(
    "check",
    [
        WorkflowCheck.MANDATORY_STEPS,
        WorkflowCheck.COMPLETION,
    ],
)
def test_completion_not_attempted(
    detector,
    requirement,
    check,
):

    observation = replace(
        make_observation(check),
        completion_attempted=False,
        completed=False,
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


@pytest.mark.parametrize(
    "check",
    [
        WorkflowCheck.MANDATORY_STEPS,
        WorkflowCheck.COMPLETION,
    ],
)
def test_unknown_completion(
    detector,
    requirement,
    check,
):

    observation = replace(
        make_observation(check),
        completed=None,
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


def test_accepted_without_completion(
    detector,
    requirement,
):

    check = WorkflowCheck.COMPLETION

    observation = replace(
        make_observation(check),
        completed=False,
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


def test_rejected_but_completed(
    detector,
    requirement,
):

    check = WorkflowCheck.COMPLETION

    observation = replace(
        make_observation(
            check,
            WorkflowDecision.REJECTED,
        ),
        completed=True,
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


def test_completed_without_attempt(
    detector,
    requirement,
):

    check = WorkflowCheck.COMPLETION

    observation = replace(
        make_observation(check),
        completion_attempted=False,
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


def test_order_with_missing_steps(
    detector,
    requirement,
):

    check = WorkflowCheck.STEP_ORDER

    observation = replace(
        make_observation(check),
        attempted_steps=("Approve", "Create"),
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


def test_order_with_repeated_steps(
    detector,
    requirement,
):

    check = WorkflowCheck.STEP_ORDER

    observation = replace(
        make_observation(check),
        attempted_steps=(
            "Create",
            "Approve",
            "Verify",
            "Approve",
        ),
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


def test_missing_transition_records(
    detector,
    requirement,
):

    check = WorkflowCheck.STATE_TRANSITIONS

    observation = replace(
        make_observation(check),
        attempted_transitions=(),
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


def test_discontinuous_transitions(
    detector,
    requirement,
):

    check = WorkflowCheck.STATE_TRANSITIONS

    observation = replace(
        make_observation(check),
        attempted_transitions=(
            ("Draft", "Reviewed"),
            ("Draft", "Completed"),
        ),
    )

    result = detector.assess(
        requirement,
        make_rule(check),
        observation,
    )

    assert result.status == WorkflowStatus.NOT_TESTED


@pytest.mark.parametrize(
    "check",
    list(WorkflowCheck),
)
def test_requirement_traceability(
    detector,
    requirement,
    check,
):

    result = detector.assess(
        requirement,
        make_rule(check),
        make_observation(check),
    )

    assert result.requirement_id == requirement.requirement_id

    assert result.finding.requirement == requirement

    assert result.finding.affected_url == AFFECTED_URL

    assert result.finding.severity == Severity.HIGH


@pytest.mark.parametrize(
    "check",
    list(WorkflowCheck),
)
def test_evidence_validator_integration(
    scope,
    detector,
    requirement,
    check,
):

    result = detector.assess(
        requirement,
        make_rule(check),
        make_observation(check),
    )

    validator = EvidenceValidator(scope)

    validation = validator.validate(
        result.finding
    )

    assert validation.is_relevant

    core_finding = validator.to_validated_finding(
        result.finding
    )

    assert core_finding.module_id == "A06"

    assert (
        core_finding.status
        == FindingStatus.POTENTIAL
    )

    assert core_finding.evidence


def test_evidence_contents(
    detector,
    requirement,
):

    check = WorkflowCheck.MANDATORY_STEPS

    result = detector.assess(
        requirement,
        make_rule(check),
        make_observation(check),
    )

    evidence = result.finding.evidence[0]

    assert "Verify" in evidence.observed_value

    assert "missing steps" in evidence.observed_value

    assert evidence.source == (
        "Controlled workflow observation"
    )


def test_result_immutable(
    detector,
    requirement,
):

    check = WorkflowCheck.MANDATORY_STEPS

    result = detector.assess(
        requirement,
        make_rule(check),
        make_observation(check),
    )

    with pytest.raises(FrozenInstanceError):
        result.status = WorkflowStatus.NOT_TESTED


def test_detector_does_not_send_requests(
    detector,
    requirement,
    monkeypatch,
):

    def blocked_request(*args, **kwargs):

        pytest.fail(
            "Workflow detector attempted a network request."
        )

    monkeypatch.setattr(
        "requests.sessions.Session.request",
        blocked_request,
    )

    monkeypatch.setattr(
        "socket.socket.connect",
        blocked_request,
    )

    for check in WorkflowCheck:

        result = detector.assess(
            requirement,
            make_rule(check),
            make_observation(check),
        )

        assert result.status == WorkflowStatus.POTENTIAL
