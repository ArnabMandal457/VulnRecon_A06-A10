
from dataclasses import FrozenInstanceError, replace

import pytest

from core.models import Severity

from modules.a06_insecure_design.config import (
    AssessmentConfig,
    A06Config,
    CATEGORY_TYPES,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
)

from modules.a06_insecure_design.detectors.business_logic import (
    NumericBusinessRule,
    BusinessLogicObservation,
    BusinessDecision,
)

from modules.a06_insecure_design.detectors.rate_limit import (
    RateLimitRule,
    RateLimitObservation,
)

from modules.a06_insecure_design.detectors.transaction_security import (
    TransactionRule,
    TransactionObservation,
    TransactionCheck,
    TransactionDecision,
)

from modules.a06_insecure_design.detectors.workflow_validation import (
    WorkflowRule,
    WorkflowObservation,
    WorkflowCheck,
    WorkflowDecision,
)


BASE_URL = "http://127.0.0.1:5000"

BUSINESS = RequirementCategory.BUSINESS_LOGIC

RATE = RequirementCategory.RATE_LIMITING

TRANSACTION = RequirementCategory.TRANSACTION_SECURITY

WORKFLOW = RequirementCategory.WORKFLOW_VALIDATION


CATEGORIES = [
    BUSINESS,
    RATE,
    TRANSACTION,
    WORKFLOW,
]


def make_requirement(
    category=BUSINESS,
    requirement_id="REQ-001",
    manual_review=False,
):

    return SecurityRequirement(
        requirement_id=requirement_id,
        title="Controlled security requirement",
        description="Evaluate documented security behavior.",
        category=category,
        expected_behavior="Reject prohibited behavior.",
        severity=Severity.HIGH,
        endpoint="/simulation",
        manual_review_required=manual_review,
    )


def make_inputs(category):

    affected_url = BASE_URL + "/simulation"

    if category == BUSINESS:

        return (
            NumericBusinessRule(
                minimum=1,
                maximum=5,
            ),

            BusinessLogicObservation(
                value=6,
                decision=BusinessDecision.ACCEPTED,
                affected_url=affected_url,
            ),
        )

    if category == RATE:

        return (
            RateLimitRule(
                max_operations=5,
                window_seconds=60,
            ),

            RateLimitObservation(
                attempted=7,
                accepted=7,
                rejected=0,
                unknown=0,
                elapsed_seconds=6,
                affected_url=affected_url,
                same_identity=True,
                same_operation=True,
                complete_observation=True,
                same_policy_window=True,
            ),
        )

    if category == TRANSACTION:

        return (
            TransactionRule(
                TransactionCheck.AUTHORIZATION
            ),

            TransactionObservation(
                affected_url=affected_url,
                decision=TransactionDecision.COMPLETED,
                authorized=False,
                same_transaction=True,
                context_verified=True,
                complete_observation=True,
            ),
        )

    if category == WORKFLOW:

        return (
            WorkflowRule(
                check=WorkflowCheck.COMPLETION,
                required_steps=(
                    "Create",
                    "Verify",
                    "Approve",
                ),
            ),

            WorkflowObservation(
                affected_url=affected_url,
                decision=WorkflowDecision.ACCEPTED,
                attempted_steps=(
                    "Create",
                    "Approve",
                ),
                completion_attempted=True,
                completed=True,
                same_workflow=True,
                context_verified=True,
                complete_observation=True,
            ),
        )

    raise ValueError("Unsupported test category.")


def make_assessment(
    category=BUSINESS,
    assessment_id="ASSESS-001",
    requirement_id="REQ-001",
    manual_review=False,
):

    rule, observation = make_inputs(category)

    return AssessmentConfig(
        assessment_id=assessment_id,
        requirement=make_requirement(
            category=category,
            requirement_id=requirement_id,
            manual_review=manual_review,
        ),
        rule=rule,
        observation=observation,
    )


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_valid_assessment(category):

    assessment = make_assessment(category)

    assert assessment.category == category

    assert assessment.has_rule

    assert assessment.has_observation

    assert assessment.has_complete_inputs

    assert assessment.ready_for_validation


@pytest.mark.parametrize(
    "assessment_id",
    [None, 123, True, [], {}],
)
def test_invalid_assessment_id_type(assessment_id):

    with pytest.raises(TypeError):

        make_assessment(
            assessment_id=assessment_id
        )


@pytest.mark.parametrize(
    "assessment_id",
    [
        "",
        " ",
        "   ",
        "ASSESS 001",
        "ASSESS\t001",
        "ASSESS\n001",
        "ASSESS\r001",
        "ASSESS\x00",
        "ASSESS\x7f",
    ],
)
def test_invalid_assessment_id_value(assessment_id):

    with pytest.raises(ValueError):

        make_assessment(
            assessment_id=assessment_id
        )


@pytest.mark.parametrize(
    "requirement",
    [None, "invalid", 123, {}],
)
def test_invalid_requirement(requirement):

    with pytest.raises(TypeError):

        AssessmentConfig(
            assessment_id="ASSESS-001",
            requirement=requirement,
        )


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
@pytest.mark.parametrize(
    "other_category",
    CATEGORIES,
)
def test_rule_category_mapping(
    category,
    other_category,
):

    requirement = make_requirement(category)

    rule, _ = make_inputs(other_category)

    _, observation = make_inputs(category)

    if category == other_category:

        assessment = AssessmentConfig(
            assessment_id="ASSESS-001",
            requirement=requirement,
            rule=rule,
            observation=observation,
        )

        assert assessment.has_rule

    else:

        with pytest.raises(TypeError):

            AssessmentConfig(
                assessment_id="ASSESS-001",
                requirement=requirement,
                rule=rule,
                observation=observation,
            )


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
@pytest.mark.parametrize(
    "other_category",
    CATEGORIES,
)
def test_observation_category_mapping(
    category,
    other_category,
):

    requirement = make_requirement(category)

    rule, _ = make_inputs(category)

    _, observation = make_inputs(other_category)

    if category == other_category:

        assessment = AssessmentConfig(
            assessment_id="ASSESS-001",
            requirement=requirement,
            rule=rule,
            observation=observation,
        )

        assert assessment.has_observation

    else:

        with pytest.raises(TypeError):

            AssessmentConfig(
                assessment_id="ASSESS-001",
                requirement=requirement,
                rule=rule,
                observation=observation,
            )


@pytest.mark.parametrize(
    "value",
    ["invalid", 123, True, {}, []],
)
def test_invalid_rule(value):

    with pytest.raises(TypeError):

        replace(
            make_assessment(),
            rule=value,
        )


@pytest.mark.parametrize(
    "value",
    ["invalid", 123, True, {}, []],
)
def test_invalid_observation(value):

    with pytest.raises(TypeError):

        replace(
            make_assessment(),
            observation=value,
        )


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_missing_rule(category):

    assessment = replace(
        make_assessment(category),
        rule=None,
    )

    assert not assessment.has_rule

    assert assessment.has_observation

    assert not assessment.has_complete_inputs

    assert not assessment.ready_for_validation


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_missing_observation(category):

    assessment = replace(
        make_assessment(category),
        observation=None,
    )

    assert assessment.has_rule

    assert not assessment.has_observation

    assert not assessment.has_complete_inputs

    assert not assessment.ready_for_validation


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_missing_both_inputs(category):

    assessment = AssessmentConfig(
        assessment_id="ASSESS-001",
        requirement=make_requirement(category),
    )

    assert not assessment.has_rule

    assert not assessment.has_observation

    assert not assessment.has_complete_inputs

    assert not assessment.ready_for_validation


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_manual_review_assessment(category):

    assessment = make_assessment(
        category=category,
        manual_review=True,
    )

    assert assessment.has_complete_inputs

    assert not assessment.ready_for_validation


def test_requirement_traceability():

    assessment = make_assessment(
        requirement_id="REQ-TRACE-001"
    )

    assert assessment.requirement_id == (
        "REQ-TRACE-001"
    )


def test_assessment_immutable():

    assessment = make_assessment()

    with pytest.raises(FrozenInstanceError):

        assessment.assessment_id = "OTHER"


def test_category_mapping_immutable():

    with pytest.raises(TypeError):

        CATEGORY_TYPES[BUSINESS] = (
            TransactionRule,
            TransactionObservation,
        )


def test_category_mapping_complete():

    assert set(CATEGORY_TYPES) == set(CATEGORIES)


def test_empty_configuration():

    config = A06Config()

    assert config.is_empty

    assert config.total_assessments == 0

    assert config.ready_count == 0

    assert config.incomplete_count == 0

    assert config.manual_review_count == 0

    assert config.get_all() == ()

    assert config.get_ready() == ()

    assert config.get_incomplete() == ()

    assert config.get_manual_review() == ()


def test_single_assessment_configuration():

    assessment = make_assessment()

    config = A06Config(
        assessments=(assessment,)
    )

    assert not config.is_empty

    assert config.total_assessments == 1

    assert config.ready_count == 1

    assert config.get_all() == (assessment,)


def test_multiple_assessment_configuration():

    assessments = tuple(
        make_assessment(
            category=category,
            assessment_id=f"ASSESS-{index}",
            requirement_id=f"REQ-{index}",
        )
        for index, category in enumerate(CATEGORIES)
    )

    config = A06Config(
        assessments=assessments
    )

    assert config.total_assessments == 4

    assert config.ready_count == 4

    assert config.get_all() == assessments


@pytest.mark.parametrize(
    "assessments",
    [None, [], {}, "invalid", 123],
)
def test_invalid_configuration_container(
    assessments,
):

    with pytest.raises(TypeError):

        A06Config(
            assessments=assessments
        )


@pytest.mark.parametrize(
    "assessment",
    [None, "invalid", 123, {}, []],
)
def test_invalid_configuration_item(assessment):

    with pytest.raises(TypeError):

        A06Config(
            assessments=(assessment,)
        )


def test_duplicate_assessment_id():

    first = make_assessment()

    second = replace(
        first,
        observation=None,
    )

    with pytest.raises(ValueError):

        A06Config(
            assessments=(first, second)
        )


def test_repeated_requirement_allowed():

    first = make_assessment()

    second = replace(
        first,
        assessment_id="ASSESS-002",
    )

    config = A06Config(
        assessments=(first, second)
    )

    assert config.total_assessments == 2

    assert first.requirement_id == (
        second.requirement_id
    )


def test_conflicting_requirement_definitions():

    first = make_assessment()

    second = replace(
        first,
        assessment_id="ASSESS-002",
        requirement=replace(
            first.requirement,
            expected_behavior="Different requirement.",
        ),
    )

    with pytest.raises(ValueError):

        A06Config(
            assessments=(first, second)
        )


def test_configuration_immutable():

    config = A06Config()

    with pytest.raises(FrozenInstanceError):

        config.assessments = (
            make_assessment(),
        )


def test_get_assessment():

    assessment = make_assessment()

    config = A06Config(
        assessments=(assessment,)
    )

    assert config.get_assessment(
        "ASSESS-001"
    ) is assessment


def test_get_unknown_assessment():

    config = A06Config()

    with pytest.raises(KeyError):

        config.get_assessment(
            "UNKNOWN"
        )


@pytest.mark.parametrize(
    "assessment_id",
    [None, 123, True, {}],
)
def test_invalid_assessment_lookup(assessment_id):

    config = A06Config()

    with pytest.raises(TypeError):

        config.get_assessment(
            assessment_id
        )


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_get_by_category(category):

    assessments = tuple(
        make_assessment(
            category=item,
            assessment_id=f"ASSESS-{index}",
            requirement_id=f"REQ-{index}",
        )
        for index, item in enumerate(CATEGORIES)
    )

    config = A06Config(
        assessments=assessments
    )

    selected = config.get_by_category(category)

    assert len(selected) == 1

    assert selected[0].category == category


@pytest.mark.parametrize(
    "category",
    [None, "Business Logic", 123, True],
)
def test_invalid_category_lookup(category):

    config = A06Config()

    with pytest.raises(TypeError):

        config.get_by_category(category)


def test_category_without_assessments():

    config = A06Config(
        assessments=(make_assessment(),)
    )

    assert config.get_by_category(RATE) == ()


def test_configuration_readiness_counts():

    ready = make_assessment(
        assessment_id="READY",
        requirement_id="REQ-READY",
    )

    missing_rule = replace(
        make_assessment(
            assessment_id="NO-RULE",
            requirement_id="REQ-NO-RULE",
        ),
        rule=None,
    )

    missing_observation = replace(
        make_assessment(
            assessment_id="NO-OBS",
            requirement_id="REQ-NO-OBS",
        ),
        observation=None,
    )

    manual = make_assessment(
        assessment_id="MANUAL",
        requirement_id="REQ-MANUAL",
        manual_review=True,
    )

    config = A06Config(
        assessments=(
            ready,
            missing_rule,
            missing_observation,
            manual,
        )
    )

    assert config.total_assessments == 4

    assert config.ready_count == 1

    assert config.incomplete_count == 2

    assert config.manual_review_count == 1

    assert config.get_ready() == (ready,)

    assert config.get_incomplete() == (
        missing_rule,
        missing_observation,
    )

    assert config.get_manual_review() == (
        manual,
    )


def test_manual_review_and_missing_inputs():

    assessment = AssessmentConfig(
        assessment_id="MANUAL-INCOMPLETE",
        requirement=make_requirement(
            manual_review=True
        ),
    )

    config = A06Config(
        assessments=(assessment,)
    )

    assert config.ready_count == 0

    assert config.incomplete_count == 1

    assert config.manual_review_count == 1


def test_configuration_preserves_order():

    first = make_assessment(
        assessment_id="Z-FIRST"
    )

    second = make_assessment(
        assessment_id="A-SECOND"
    )

    config = A06Config(
        assessments=(first, second)
    )

    assert config.get_all() == (
        first,
        second,
    )

    assert config.get_ready() == (
        first,
        second,
    )


def test_configuration_does_not_send_requests(
    monkeypatch,
):

    def blocked_request(*args, **kwargs):

        pytest.fail(
            "Configuration attempted network access."
        )

    monkeypatch.setattr(
        "requests.sessions.Session.request",
        blocked_request,
    )

    monkeypatch.setattr(
        "socket.socket.connect",
        blocked_request,
    )

    assessments = tuple(
        make_assessment(
            category=category,
            assessment_id=f"ASSESS-{index}",
            requirement_id=f"REQ-{index}",
        )
        for index, category in enumerate(CATEGORIES)
    )

    config = A06Config(
        assessments=assessments
    )

    assert config.ready_count == 4
