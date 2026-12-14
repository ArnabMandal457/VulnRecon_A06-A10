
from unittest.mock import patch

import pytest

from lab.rate_limit_simulator import (
    RateLimitSimulator,
    SimulationMode,
    OperationDecision,
)

from core.models import (
    ScanTarget,
    Severity,
    FindingStatus,
)

from core.scope import ScanScope

from modules.a06_insecure_design.detectors.rate_limit import (
    RateLimitDetector,
    RateLimitRule,
    RateLimitStatus,
)

from modules.a06_insecure_design.collectors.rate_limit_collector import (
    RateLimitCollector,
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
URL = BASE_URL + ENDPOINT


@pytest.fixture
def simulator():

    return RateLimitSimulator(5, 60)


@pytest.fixture
def scope():

    return ScanScope(ScanTarget(BASE_URL))


@pytest.fixture
def requirement():

    return SecurityRequirement(
        requirement_id="A06-RL-LAB-001",
        title="Synthetic operation rate limit",
        description="Enforce the operation limit.",
        category=RequirementCategory.RATE_LIMITING,
        expected_behavior=(
            "Accept at most five operations "
            "per 60-second fixed window."
        ),
        severity=Severity.HIGH,
        endpoint=ENDPOINT,
        manual_review_required=False,
    )


@pytest.mark.parametrize(
    "attempts",
    [6, 7, 8, 10],
)
def test_secure_simulation(simulator, attempts):

    result = simulator.simulate(
        SimulationMode.SECURE,
        attempts,
    )

    accepted = sum(
        record.decision == OperationDecision.ACCEPTED
        for record in result.records
    )

    assert accepted == 5
    assert result.expected_violation is False


@pytest.mark.parametrize(
    "attempts",
    [6, 7, 8, 10],
)
def test_insecure_simulation(simulator, attempts):

    result = simulator.simulate(
        SimulationMode.INSECURE,
        attempts,
    )

    assert all(
        record.decision == OperationDecision.ACCEPTED
        for record in result.records
    )

    assert result.expected_violation is True


def test_ambiguous_simulation(simulator):

    result = simulator.simulate(
        SimulationMode.AMBIGUOUS
    )

    assert result.expected_violation is None

    assert all(
        record.decision == OperationDecision.UNKNOWN
        for record in result.records
    )


@pytest.mark.parametrize(
    "attempts",
    [0, -1, 21, True, "7", None],
)
def test_invalid_attempts(simulator, attempts):

    with pytest.raises(ValueError):

        simulator.simulate(
            SimulationMode.SECURE,
            attempts,
        )


@pytest.mark.parametrize(
    "interval",
    [0, -1, True, 1.5, None],
)
def test_invalid_interval(simulator, interval):

    with pytest.raises(ValueError):

        simulator.simulate(
            SimulationMode.SECURE,
            interval_seconds=interval,
        )


@pytest.mark.parametrize(
    "limit,window",
    [
        (0, 60),
        (-1, 60),
        (True, 60),
        (5, 0),
        (5, -1),
        (5, True),
    ],
)
def test_invalid_configuration(limit, window):

    with pytest.raises(ValueError):

        RateLimitSimulator(limit, window)


def test_invalid_mode(simulator):

    with pytest.raises(TypeError):

        simulator.simulate("Secure")


def test_deterministic_simulation(simulator):

    first = simulator.simulate(
        SimulationMode.SECURE
    )

    second = simulator.simulate(
        SimulationMode.SECURE
    )

    assert first == second


def test_window_reset(simulator):

    result = simulator.simulate(
        SimulationMode.SECURE,
        attempts=8,
        interval_seconds=10,
    )

    assert result.records[5].decision == (
        OperationDecision.REJECTED
    )

    assert result.records[6].window_id == 1

    assert result.records[6].decision == (
        OperationDecision.ACCEPTED
    )


@pytest.mark.parametrize(
    "mode,expected",
    [
        (
            SimulationMode.SECURE,
            RateLimitStatus.NO_VIOLATION,
        ),
        (
            SimulationMode.INSECURE,
            RateLimitStatus.POTENTIAL,
        ),
        (
            SimulationMode.AMBIGUOUS,
            RateLimitStatus.NOT_TESTED,
        ),
    ],
)
@pytest.mark.parametrize(
    "attempts",
    [6, 7, 8, 10],
)
def test_complete_detection_pipeline(
    simulator,
    scope,
    requirement,
    mode,
    expected,
    attempts,
):

    simulation = simulator.simulate(
        mode,
        attempts,
    )

    collector = RateLimitCollector()

    observation = collector.collect(
        simulation.records,
        URL,
        expected_attempts=attempts,
        window_seconds=60,
    )

    detector = RateLimitDetector(scope)

    result = detector.assess(
        requirement,
        RateLimitRule(5, 60),
        observation,
    )

    assert result.status == expected

    if expected == RateLimitStatus.POTENTIAL:

        assert simulation.expected_violation is True
        assert result.finding is not None

        validator = EvidenceValidator(scope)

        finding = validator.to_validated_finding(
            result.finding
        )

        assert finding.status == FindingStatus.POTENTIAL
        assert finding.module_id == "A06"

    elif expected == RateLimitStatus.NO_VIOLATION:

        assert simulation.expected_violation is False
        assert result.finding is None

    else:

        assert simulation.expected_violation is None
        assert result.finding is None


def test_multiple_windows_not_tested(
    simulator,
    scope,
    requirement,
):

    simulation = simulator.simulate(
        SimulationMode.SECURE,
        attempts=8,
        interval_seconds=10,
    )

    observation = RateLimitCollector().collect(
        simulation.records,
        URL,
        expected_attempts=8,
        window_seconds=60,
    )

    result = RateLimitDetector(scope).assess(
        requirement,
        RateLimitRule(5, 60),
        observation,
    )

    assert result.status == RateLimitStatus.NOT_TESTED


def test_simulation_does_not_send_requests(
    simulator,
):

    with patch(
        "requests.sessions.Session.request"
    ) as mock_request:

        simulator.simulate(
            SimulationMode.INSECURE
        )

        mock_request.assert_not_called()
