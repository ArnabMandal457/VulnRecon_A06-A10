
from dataclasses import replace, FrozenInstanceError
from unittest.mock import patch

import pytest

from core.models import (
    ScanTarget,
    Severity,
    FindingStatus,
)

from core.scope import ScanScope

from modules.a06_insecure_design.detectors.transaction_security import (
    TransactionCheck,
    TransactionDecision,
    TransactionStatus,
    TransactionRule,
    TransactionObservation,
    TransactionSecurityDetector,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    SecurityRequirement,
    RequirementCategory,
)

from modules.a06_insecure_design.validators.evidence_validator import (
    EvidenceValidator,
)


BASE_URL = "http://127.0.0.1:5000"
ENDPOINT = "/a06/transaction/simulation"
URL = BASE_URL + ENDPOINT

COMPLETED = TransactionDecision.COMPLETED
REJECTED = TransactionDecision.REJECTED
UNKNOWN = TransactionDecision.UNKNOWN

POTENTIAL = TransactionStatus.POTENTIAL
NO_VIOLATION = TransactionStatus.NO_VIOLATION
NOT_TESTED = TransactionStatus.NOT_TESTED


@pytest.fixture
def scope():

    return ScanScope(ScanTarget(BASE_URL))


@pytest.fixture
def detector(scope):

    return TransactionSecurityDetector(scope)


@pytest.fixture
def requirement():

    return SecurityRequirement(
        requirement_id="A06-TX-001",
        title="Transaction security requirement",
        description="Enforce documented transaction rules.",
        category=RequirementCategory.TRANSACTION_SECURITY,
        expected_behavior="Enforce the configured security rule.",
        severity=Severity.HIGH,
        endpoint=ENDPOINT,
        manual_review_required=False,
    )


@pytest.fixture
def observation():

    return TransactionObservation(
        affected_url=URL,
        decision=COMPLETED,
        authorized=False,
        approved=False,
        expected_amount=10000,
        submitted_amount=5000,
        processed_amount=5000,
        previous_completions=1,
        final_completions=2,
        same_transaction=True,
        context_verified=True,
        complete_observation=True,
    )


def assess(
    detector,
    requirement,
    observation,
    check,
):

    return detector.assess(
        requirement,
        TransactionRule(check),
        observation,
    )


@pytest.mark.parametrize(
    "check",
    list(TransactionCheck),
)
def test_rule_creation(check):

    assert TransactionRule(check).check == check


@pytest.mark.parametrize(
    "check",
    [None, "Authorization", 123, True],
)
def test_invalid_rule(check):

    with pytest.raises(TypeError):

        TransactionRule(check)


def test_rule_immutable():

    rule = TransactionRule(
        TransactionCheck.AUTHORIZATION
    )

    with pytest.raises(FrozenInstanceError):

        rule.check = TransactionCheck.APPROVAL


def test_observation_creation(observation):

    assert observation.expected_amount == 10000
    assert observation.submitted_amount == 5000
    assert observation.same_transaction is True


@pytest.mark.parametrize(
    "field",
    [
        "expected_amount",
        "submitted_amount",
        "processed_amount",
        "previous_completions",
        "final_completions",
    ],
)
@pytest.mark.parametrize(
    "value",
    [-1, True, 1.5, "100"],
)
def test_invalid_numeric_fields(
    observation,
    field,
    value,
):

    with pytest.raises(ValueError):

        replace(observation, **{field: value})


@pytest.mark.parametrize(
    "field",
    ["authorized", "approved"],
)
@pytest.mark.parametrize(
    "value",
    [0, 1, "True"],
)
def test_invalid_optional_flags(
    observation,
    field,
    value,
):

    with pytest.raises(TypeError):

        replace(observation, **{field: value})


@pytest.mark.parametrize(
    "field",
    [
        "same_transaction",
        "context_verified",
        "complete_observation",
    ],
)
def test_invalid_context_flags(observation, field):

    with pytest.raises(TypeError):

        replace(observation, **{field: 1})


def test_invalid_url_type(observation):

    with pytest.raises(TypeError):

        replace(observation, affected_url=None)


def test_invalid_decision(observation):

    with pytest.raises(TypeError):

        replace(observation, decision="Completed")


def test_decreasing_completion_count(observation):

    with pytest.raises(ValueError):

        replace(
            observation,
            previous_completions=2,
            final_completions=1,
        )


def test_default_context_unverified():

    observation = TransactionObservation(
        affected_url=URL,
        decision=COMPLETED,
    )

    assert observation.same_transaction is False
    assert observation.context_verified is False
    assert observation.complete_observation is False


def test_observation_immutable(observation):

    with pytest.raises(FrozenInstanceError):

        observation.authorized = True


def test_invalid_scope():

    with pytest.raises(TypeError):

        TransactionSecurityDetector(None)


@pytest.mark.parametrize(
    "check,field",
    [
        (
            TransactionCheck.AUTHORIZATION,
            "authorized",
        ),
        (
            TransactionCheck.APPROVAL,
            "approved",
        ),
    ],
)
@pytest.mark.parametrize(
    "flag,decision,expected",
    [
        (False, COMPLETED, POTENTIAL),
        (False, REJECTED, NO_VIOLATION),
        (False, UNKNOWN, NOT_TESTED),
        (True, COMPLETED, NOT_TESTED),
        (None, COMPLETED, NOT_TESTED),
    ],
)
def test_authorization_and_approval(
    detector,
    requirement,
    observation,
    check,
    field,
    flag,
    decision,
    expected,
):

    updated = replace(
        observation,
        decision=decision,
        **{field: flag},
    )

    result = assess(
        detector,
        requirement,
        updated,
        check,
    )

    assert result.status == expected

    assert (result.finding is not None) == (
        expected == POTENTIAL
    )


@pytest.mark.parametrize(
    "approved,submitted,processed,decision,expected",
    [
        (10000, 5000, 5000, COMPLETED, POTENTIAL),
        (10000, 15000, 15000, COMPLETED, POTENTIAL),
        (10000, 5000, 10000, COMPLETED, NO_VIOLATION),
        (10000, 5000, None, REJECTED, NO_VIOLATION),
        (10000, 5000, None, COMPLETED, NOT_TESTED),
        (10000, 5000, 5000, REJECTED, NOT_TESTED),
        (10000, 10000, 10000, COMPLETED, NOT_TESTED),
        (None, 5000, 5000, COMPLETED, NOT_TESTED),
        (10000, None, 5000, COMPLETED, NOT_TESTED),
        (10000, 5000, None, UNKNOWN, NOT_TESTED),
        (10000, 5000, 0, COMPLETED, POTENTIAL),
    ],
)
def test_amount_integrity(
    detector,
    requirement,
    observation,
    approved,
    submitted,
    processed,
    decision,
    expected,
):

    updated = replace(
        observation,
        expected_amount=approved,
        submitted_amount=submitted,
        processed_amount=processed,
        decision=decision,
    )

    result = assess(
        detector,
        requirement,
        updated,
        TransactionCheck.AMOUNT_INTEGRITY,
    )

    assert result.status == expected

    assert (result.finding is not None) == (
        expected == POTENTIAL
    )


@pytest.mark.parametrize(
    "previous,final,decision,expected",
    [
        (1, 2, COMPLETED, POTENTIAL),
        (1, 3, COMPLETED, POTENTIAL),
        (1, 1, REJECTED, NO_VIOLATION),
        (1, 1, COMPLETED, NO_VIOLATION),
        (1, 2, REJECTED, NOT_TESTED),
        (0, 1, COMPLETED, NOT_TESTED),
        (2, 3, COMPLETED, NOT_TESTED),
        (None, 2, COMPLETED, NOT_TESTED),
        (1, None, COMPLETED, NOT_TESTED),
        (1, 2, UNKNOWN, NOT_TESTED),
    ],
)
def test_duplicate_processing(
    detector,
    requirement,
    observation,
    previous,
    final,
    decision,
    expected,
):

    updated = replace(
        observation,
        previous_completions=previous,
        final_completions=final,
        decision=decision,
    )

    result = assess(
        detector,
        requirement,
        updated,
        TransactionCheck.DUPLICATE_PROCESSING,
    )

    assert result.status == expected

    assert (result.finding is not None) == (
        expected == POTENTIAL
    )


@pytest.mark.parametrize(
    "field",
    [
        "same_transaction",
        "context_verified",
        "complete_observation",
    ],
)
def test_missing_context(
    detector,
    requirement,
    observation,
    field,
):

    result = assess(
        detector,
        requirement,
        replace(observation, **{field: False}),
        TransactionCheck.AUTHORIZATION,
    )

    assert result.status == NOT_TESTED
    assert result.finding is None


@pytest.mark.parametrize(
    "url",
    [
        "",
        "/transaction",
        "https://example.com/transaction",
        "http://127.0.0.1:9000/transaction",
        BASE_URL + "/different",
        URL + "#fragment",
        URL + "?mode=other",
    ],
)
def test_invalid_observation_url(
    detector,
    requirement,
    observation,
    url,
):

    result = assess(
        detector,
        requirement,
        replace(observation, affected_url=url),
        TransactionCheck.AUTHORIZATION,
    )

    assert result.status == NOT_TESTED


@pytest.mark.parametrize(
    "endpoint",
    ["", ENDPOINT + "#fragment"],
)
def test_invalid_requirement_endpoint(
    detector,
    requirement,
    observation,
    endpoint,
):

    result = assess(
        detector,
        replace(requirement, endpoint=endpoint),
        observation,
        TransactionCheck.AUTHORIZATION,
    )

    assert result.status == NOT_TESTED


def test_manual_review(
    detector,
    requirement,
    observation,
):

    result = assess(
        detector,
        replace(
            requirement,
            manual_review_required=True,
        ),
        observation,
        TransactionCheck.AUTHORIZATION,
    )

    assert result.status == NOT_TESTED


def test_wrong_requirement_category(
    detector,
    requirement,
    observation,
):

    with pytest.raises(ValueError):

        assess(
            detector,
            replace(
                requirement,
                category=RequirementCategory.BUSINESS_LOGIC,
            ),
            observation,
            TransactionCheck.AUTHORIZATION,
        )


def test_invalid_requirement(detector, observation):

    with pytest.raises(TypeError):

        assess(
            detector,
            None,
            observation,
            TransactionCheck.AUTHORIZATION,
        )


def test_invalid_rule_argument(
    detector,
    requirement,
    observation,
):

    with pytest.raises(TypeError):

        detector.assess(
            requirement,
            None,
            observation,
        )


def test_invalid_observation(detector, requirement):

    with pytest.raises(TypeError):

        assess(
            detector,
            requirement,
            None,
            TransactionCheck.AUTHORIZATION,
        )


@pytest.mark.parametrize(
    "check",
    list(TransactionCheck),
)
def test_evidence_validator_integration(
    detector,
    scope,
    requirement,
    observation,
    check,
):

    result = assess(
        detector,
        requirement,
        observation,
        check,
    )

    assert result.status == POTENTIAL

    finding = EvidenceValidator(
        scope
    ).to_validated_finding(result.finding)

    assert finding.status == FindingStatus.POTENTIAL
    assert finding.module_id == "A06"
    assert finding.severity == Severity.HIGH
    assert finding.affected_url == URL
    assert len(finding.evidence) == 1

    assert requirement.requirement_id in (
        finding.description
    )


def test_amount_evidence(
    detector,
    requirement,
    observation,
):

    result = assess(
        detector,
        requirement,
        observation,
        TransactionCheck.AMOUNT_INTEGRITY,
    )

    evidence = result.finding.evidence[0]

    assert "10000" in evidence.observed_value
    assert "5000" in evidence.observed_value


def test_result_immutable(
    detector,
    requirement,
    observation,
):

    result = assess(
        detector,
        requirement,
        observation,
        TransactionCheck.AUTHORIZATION,
    )

    with pytest.raises(FrozenInstanceError):

        result.status = NO_VIOLATION


def test_detector_does_not_send_requests(
    detector,
    requirement,
    observation,
):

    with patch(
        "requests.sessions.Session.request"
    ) as mock_request:

        for check in TransactionCheck:

            assess(
                detector,
                requirement,
                observation,
                check,
            )

        mock_request.assert_not_called()
