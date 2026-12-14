
from dataclasses import replace, FrozenInstanceError
from unittest.mock import patch

import pytest

from core.models import (
    FindingStatus,
    ScanTarget,
    Severity,
)

from core.scope import ScanScope

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
)

from modules.a06_insecure_design.validators.evidence_validator import (
    EvidenceValidator,
    EvidenceValidationStatus,
)

from modules.a06_insecure_design.detectors.business_logic import (
    NumericBusinessRule,
    BusinessDecision,
    BusinessLogicObservation,
    BusinessLogicStatus,
    BusinessLogicDetector,
)


BASE_URL = "http://127.0.0.1:5000"
ENDPOINT = f"{BASE_URL}/checkout"


@pytest.fixture
def scope():
    return ScanScope(
        ScanTarget(BASE_URL)
    )


@pytest.fixture
def detector(scope):
    return BusinessLogicDetector(scope)


@pytest.fixture
def requirement():
    return SecurityRequirement(
        requirement_id="A06-BL-001",
        title="Purchase quantity limits",
        description="Enforce numeric purchase limits.",
        category=RequirementCategory.BUSINESS_LOGIC,
        expected_behavior="Reject quantities outside 1 to 5.",
        severity=Severity.HIGH,
        endpoint="/checkout",
        manual_review_required=False,
    )


@pytest.fixture
def rule():
    return NumericBusinessRule(
        minimum=1,
        maximum=5,
    )


@pytest.fixture
def observation():
    return BusinessLogicObservation(
        value=6,
        decision=BusinessDecision.ACCEPTED,
        affected_url=ENDPOINT,
    )


def test_rule_creation(rule):
    assert rule.minimum == 1
    assert rule.maximum == 5


@pytest.mark.parametrize(
    "value",
    [1, 2, 3, 4, 5],
)
def test_allowed_values(rule, value):
    assert rule.allows(value) is True


@pytest.mark.parametrize(
    "value",
    [-1, 0, 6, 10],
)
def test_prohibited_values(rule, value):
    assert rule.allows(value) is False


def test_equal_limits():
    rule = NumericBusinessRule(5, 5)

    assert rule.allows(5) is True
    assert rule.allows(6) is False


def test_decimal_limits():
    rule = NumericBusinessRule(0.5, 2.5)

    assert rule.allows(1.5) is True
    assert rule.allows(2.6) is False


def test_reversed_limits():
    with pytest.raises(ValueError):
        NumericBusinessRule(5, 1)


@pytest.mark.parametrize(
    "value",
    [
        None,
        "5",
        True,
        float("inf"),
        float("-inf"),
        float("nan"),
    ],
)
def test_invalid_minimum(value):
    with pytest.raises(ValueError):
        NumericBusinessRule(value, 5)


@pytest.mark.parametrize(
    "value",
    [
        None,
        "5",
        True,
        float("inf"),
        float("-inf"),
        float("nan"),
    ],
)
def test_invalid_maximum(value):
    with pytest.raises(ValueError):
        NumericBusinessRule(1, value)


def test_rule_is_immutable(rule):
    with pytest.raises(FrozenInstanceError):
        rule.maximum = 10


def test_invalid_observed_value(rule):
    with pytest.raises(ValueError):
        rule.allows(True)


def test_observation_creation(observation):
    assert observation.value == 6

    assert observation.decision == (
        BusinessDecision.ACCEPTED
    )

    assert observation.affected_url == ENDPOINT


@pytest.mark.parametrize(
    "value",
    [None, "6", True, float("nan")],
)
def test_invalid_observation_value(
    observation,
    value,
):
    with pytest.raises(ValueError):
        replace(observation, value=value)


def test_invalid_observation_decision(observation):
    with pytest.raises(TypeError):
        replace(
            observation,
            decision="Accepted",
        )


def test_invalid_observation_url_type(observation):
    with pytest.raises(TypeError):
        replace(
            observation,
            affected_url=None,
        )


def test_observation_is_immutable(observation):
    with pytest.raises(FrozenInstanceError):
        observation.value = 10


def test_detector_initialization(detector, scope):
    assert detector.scope is scope


def test_invalid_detector_scope():
    with pytest.raises(TypeError):
        BusinessLogicDetector(None)


def test_invalid_requirement(
    detector,
    rule,
    observation,
):
    with pytest.raises(TypeError):
        detector.assess(None, rule, observation)


def test_invalid_rule(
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


def test_invalid_observation(
    detector,
    requirement,
    rule,
):
    with pytest.raises(TypeError):
        detector.assess(
            requirement,
            rule,
            None,
        )


def test_wrong_requirement_category(
    detector,
    requirement,
    rule,
    observation,
):
    updated = replace(
        requirement,
        category=RequirementCategory.RATE_LIMITING,
    )

    with pytest.raises(ValueError):
        detector.assess(
            updated,
            rule,
            observation,
        )


@pytest.mark.parametrize(
    "value",
    [-1, 0, 6, 10],
)
def test_prohibited_value_accepted(
    detector,
    requirement,
    rule,
    observation,
    value,
):
    updated = replace(
        observation,
        value=value,
    )

    result = detector.assess(
        requirement,
        rule,
        updated,
    )

    assert result.status == (
        BusinessLogicStatus.POTENTIAL
    )

    assert result.finding is not None

    assert result.finding.status == (
        FindingStatus.POTENTIAL
    )


@pytest.mark.parametrize(
    "value",
    [-1, 0, 6, 10],
)
def test_prohibited_value_rejected(
    detector,
    requirement,
    rule,
    observation,
    value,
):
    updated = replace(
        observation,
        value=value,
        decision=BusinessDecision.REJECTED,
    )

    result = detector.assess(
        requirement,
        rule,
        updated,
    )

    assert result.status == (
        BusinessLogicStatus.NO_VIOLATION
    )

    assert result.finding is None


@pytest.mark.parametrize(
    "value",
    [1, 3, 5],
)
def test_allowed_value_is_not_violation_test(
    detector,
    requirement,
    rule,
    observation,
    value,
):
    updated = replace(
        observation,
        value=value,
    )

    result = detector.assess(
        requirement,
        rule,
        updated,
    )

    assert result.status == (
        BusinessLogicStatus.NOT_TESTED
    )

    assert result.finding is None


def test_unknown_application_decision(
    detector,
    requirement,
    rule,
    observation,
):
    updated = replace(
        observation,
        decision=BusinessDecision.UNKNOWN,
    )

    result = detector.assess(
        requirement,
        rule,
        updated,
    )

    assert result.status == (
        BusinessLogicStatus.NOT_TESTED
    )

    assert result.finding is None


@pytest.mark.parametrize(
    "url",
    [
        "",
        "/checkout",
        "https://example.com/checkout",
        "http://127.0.0.1:9000/checkout",
        f"{BASE_URL}/different",
        f"{ENDPOINT}#fragment",
    ],
)
def test_invalid_observation_endpoint(
    detector,
    requirement,
    rule,
    observation,
    url,
):
    updated = replace(
        observation,
        affected_url=url,
    )

    result = detector.assess(
        requirement,
        rule,
        updated,
    )

    assert result.status == (
        BusinessLogicStatus.NOT_TESTED
    )

    assert result.finding is None


def test_manual_review_requirement(
    detector,
    requirement,
    rule,
    observation,
):
    updated = replace(
        requirement,
        manual_review_required=True,
    )

    result = detector.assess(
        updated,
        rule,
        observation,
    )

    assert result.status == (
        BusinessLogicStatus.NOT_TESTED
    )


def test_missing_requirement_endpoint(
    detector,
    requirement,
    rule,
    observation,
):
    updated = replace(
        requirement,
        endpoint="",
    )

    result = detector.assess(
        updated,
        rule,
        observation,
    )

    assert result.status == (
        BusinessLogicStatus.NOT_TESTED
    )


def test_requirement_traceability(
    detector,
    requirement,
    rule,
    observation,
):
    result = detector.assess(
        requirement,
        rule,
        observation,
    )

    assert result.requirement_id == (
        requirement.requirement_id
    )

    assert result.finding.requirement_id == (
        requirement.requirement_id
    )


def test_evidence_contains_observed_value(
    detector,
    requirement,
    rule,
    observation,
):
    result = detector.assess(
        requirement,
        rule,
        observation,
    )

    evidence = result.finding.evidence[0]

    assert "value=6" in evidence.observed_value
    assert "minimum=1" in evidence.observed_value
    assert "maximum=5" in evidence.observed_value
    assert "decision=Accepted" in evidence.observed_value


def test_result_is_immutable(
    detector,
    requirement,
    rule,
    observation,
):
    result = detector.assess(
        requirement,
        rule,
        observation,
    )

    with pytest.raises(FrozenInstanceError):
        result.reason = "Modified"


def test_evidence_validator_integration(
    scope,
    detector,
    requirement,
    rule,
    observation,
):
    result = detector.assess(
        requirement,
        rule,
        observation,
    )

    validator = EvidenceValidator(scope)

    validation = validator.validate(
        result.finding
    )

    assert validation.status == (
        EvidenceValidationStatus.RELEVANT
    )

    core_finding = validator.to_validated_finding(
        result.finding
    )

    assert core_finding.module_id == "A06"

    assert core_finding.status == (
        FindingStatus.POTENTIAL
    )

    assert core_finding.severity == Severity.HIGH


def test_detector_does_not_send_requests(
    detector,
    requirement,
    rule,
    observation,
):
    with patch(
        "requests.sessions.Session.request"
    ) as mock_request:

        detector.assess(
            requirement,
            rule,
            observation,
        )

        mock_request.assert_not_called()
