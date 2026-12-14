
from dataclasses import replace, FrozenInstanceError
from unittest.mock import patch

import pytest

from core.models import (
    ScanTarget,
    Severity,
    FindingStatus,
)

from core.scope import ScanScope

from modules.a06_insecure_design.detectors.rate_limit import (
    RateLimitRule,
    RateLimitObservation,
    RateLimitDetector,
    RateLimitStatus,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    SecurityRequirement,
    RequirementCategory,
)

from modules.a06_insecure_design.validators.evidence_validator import (
    EvidenceValidator,
)


BASE_URL = "http://127.0.0.1:5000"

ENDPOINT = "/a06/rate/simulation"

URL = f"{BASE_URL}{ENDPOINT}"


@pytest.fixture
def scope():

    return ScanScope(
        ScanTarget(BASE_URL)
    )


@pytest.fixture
def detector(scope):

    return RateLimitDetector(scope)


@pytest.fixture
def rule():

    return RateLimitRule(
        max_operations=5,
        window_seconds=60,
    )


@pytest.fixture
def requirement():

    return SecurityRequirement(
        requirement_id="A06-RL-001",
        title="Operation rate limit",
        description="Enforce the documented operation limit.",
        category=RequirementCategory.RATE_LIMITING,
        expected_behavior=(
            "Accept no more than five operations "
            "within a 60-second policy window."
        ),
        severity=Severity.HIGH,
        endpoint=ENDPOINT,
        manual_review_required=False,
    )


@pytest.fixture
def observation():

    return RateLimitObservation(
        attempted=7,
        accepted=7,
        rejected=0,
        unknown=0,
        elapsed_seconds=10,
        affected_url=URL,
        same_identity=True,
        same_operation=True,
        complete_observation=True,
        same_policy_window=True,
    )


def test_rule_creation(rule):

    assert rule.max_operations == 5
    assert rule.window_seconds == 60


@pytest.mark.parametrize(
    "field",
    ["max_operations", "window_seconds"],
)
@pytest.mark.parametrize(
    "value",
    [0, -1, True, 1.5, "5", None],
)
def test_invalid_rule(rule, field, value):

    with pytest.raises(ValueError):

        replace(
            rule,
            **{field: value},
        )


def test_rule_immutable(rule):

    with pytest.raises(FrozenInstanceError):

        rule.max_operations = 10


def test_observation_creation(observation):

    assert observation.attempted == 7
    assert observation.accepted == 7
    assert observation.elapsed_seconds == 10


@pytest.mark.parametrize(
    "field",
    ["attempted", "accepted", "rejected", "unknown"],
)
@pytest.mark.parametrize(
    "value",
    [-1, True, 1.5, "7", None],
)
def test_invalid_counts(
    observation,
    field,
    value,
):

    with pytest.raises(ValueError):

        replace(
            observation,
            **{field: value},
        )


def test_inconsistent_counts(observation):

    with pytest.raises(ValueError):

        replace(
            observation,
            accepted=6,
        )


@pytest.mark.parametrize(
    "duration",
    [-1, True, "10", None, float("inf"), float("nan")],
)
def test_invalid_duration(
    observation,
    duration,
):

    with pytest.raises(ValueError):

        replace(
            observation,
            elapsed_seconds=duration,
        )


@pytest.mark.parametrize(
    "field",
    [
        "same_identity",
        "same_operation",
        "complete_observation",
        "same_policy_window",
    ],
)
def test_invalid_context_flag(
    observation,
    field,
):

    with pytest.raises(TypeError):

        replace(
            observation,
            **{field: "True"},
        )


def test_default_context_is_unverified():

    observation = RateLimitObservation(
        attempted=7,
        accepted=7,
        rejected=0,
        unknown=0,
        elapsed_seconds=10,
        affected_url=URL,
    )

    assert observation.same_identity is False
    assert observation.same_operation is False
    assert observation.complete_observation is False
    assert observation.same_policy_window is False


def test_observation_immutable(observation):

    with pytest.raises(FrozenInstanceError):

        observation.accepted = 5


def test_invalid_observation_url_type(observation):

    with pytest.raises(TypeError):

        replace(
            observation,
            affected_url=None,
        )


def test_detector_initialization(detector, scope):

    assert detector.scope is scope


def test_invalid_scope():

    with pytest.raises(TypeError):

        RateLimitDetector(None)


def test_invalid_requirement(
    detector,
    rule,
    observation,
):

    with pytest.raises(TypeError):

        detector.assess(
            None,
            rule,
            observation,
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


def test_invalid_observation_argument(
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
        category=RequirementCategory.BUSINESS_LOGIC,
    )

    with pytest.raises(ValueError):

        detector.assess(
            updated,
            rule,
            observation,
        )


@pytest.mark.parametrize(
    "attempted,accepted,rejected,unknown,expected",
    [
        (7, 7, 0, 0, RateLimitStatus.POTENTIAL),
        (7, 6, 1, 0, RateLimitStatus.POTENTIAL),
        (7, 5, 2, 0, RateLimitStatus.NO_VIOLATION),
        (7, 0, 7, 0, RateLimitStatus.NO_VIOLATION),
        (5, 5, 0, 0, RateLimitStatus.NOT_TESTED),
        (3, 3, 0, 0, RateLimitStatus.NOT_TESTED),
        (0, 0, 0, 0, RateLimitStatus.NOT_TESTED),
        (7, 5, 1, 1, RateLimitStatus.NOT_TESTED),
        (7, 6, 0, 1, RateLimitStatus.NOT_TESTED),
    ],
)
def test_assessment_outcomes(
    detector,
    requirement,
    rule,
    observation,
    attempted,
    accepted,
    rejected,
    unknown,
    expected,
):

    updated = replace(
        observation,
        attempted=attempted,
        accepted=accepted,
        rejected=rejected,
        unknown=unknown,
    )

    result = detector.assess(
        requirement,
        rule,
        updated,
    )

    assert result.status == expected

    if expected == RateLimitStatus.POTENTIAL:

        assert result.finding is not None

        assert result.finding.status == (
            FindingStatus.POTENTIAL
        )

    else:

        assert result.finding is None


@pytest.mark.parametrize(
    "duration,expected",
    [
        (59.9, RateLimitStatus.POTENTIAL),
        (60, RateLimitStatus.NOT_TESTED),
        (61, RateLimitStatus.NOT_TESTED),
    ],
)
def test_time_window_boundary(
    detector,
    requirement,
    rule,
    observation,
    duration,
    expected,
):

    updated = replace(
        observation,
        elapsed_seconds=duration,
    )

    result = detector.assess(
        requirement,
        rule,
        updated,
    )

    assert result.status == expected


@pytest.mark.parametrize(
    "field",
    [
        "same_identity",
        "same_operation",
        "complete_observation",
        "same_policy_window",
    ],
)
def test_missing_context(
    detector,
    requirement,
    rule,
    observation,
    field,
):

    updated = replace(
        observation,
        **{field: False},
    )

    result = detector.assess(
        requirement,
        rule,
        updated,
    )

    assert result.status == RateLimitStatus.NOT_TESTED
    assert result.finding is None


@pytest.mark.parametrize(
    "url",
    [
        "",
        "/a06/rate/simulation",
        "https://example.com/rate",
        f"{BASE_URL}/different",
        f"{URL}#fragment",
        f"{URL}?mode=other",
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

    assert result.status == RateLimitStatus.NOT_TESTED


@pytest.mark.parametrize(
    "endpoint",
    ["", "/a06/rate/simulation#fragment"],
)
def test_invalid_requirement_endpoint(
    detector,
    requirement,
    rule,
    observation,
    endpoint,
):

    updated = replace(
        requirement,
        endpoint=endpoint,
    )

    result = detector.assess(
        updated,
        rule,
        observation,
    )

    assert result.status == RateLimitStatus.NOT_TESTED


def test_manual_review(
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

    assert result.status == RateLimitStatus.NOT_TESTED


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

    assert result.finding.requirement is requirement

    assert result.finding.affected_url == URL

    assert result.finding.severity == Severity.HIGH


def test_evidence_contents(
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

    assert "accepted=7" in evidence.observed_value
    assert "limit=5" in evidence.observed_value
    assert "window_seconds=60" in evidence.observed_value


def test_evidence_validator_integration(
    detector,
    scope,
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

    finding = validator.to_validated_finding(
        result.finding
    )

    assert finding.module_id == "A06"
    assert finding.status == FindingStatus.POTENTIAL
    assert finding.severity == Severity.HIGH


def test_result_immutable(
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
