
from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from core.models import (
    ScanTarget,
    FindingStatus,
    Severity,
)

from core.scope import ScanScope

from lab.transaction_security import (
    TransactionScenarioType,
    TransactionScenario,
    TransactionSecurityLab,
)

from modules.a06_insecure_design.detectors.transaction_security import (
    TransactionCheck,
    TransactionStatus,
    TransactionDecision,
    TransactionSecurityDetector,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
)

from modules.a06_insecure_design.validators.evidence_validator import (
    EvidenceValidator,
)


BASE_URL = "http://127.0.0.1:5000"

SECURE = TransactionScenarioType.SECURE
INSECURE = TransactionScenarioType.INSECURE
AMBIGUOUS = TransactionScenarioType.AMBIGUOUS

POTENTIAL = TransactionStatus.POTENTIAL
NO_VIOLATION = TransactionStatus.NO_VIOLATION
NOT_TESTED = TransactionStatus.NOT_TESTED


@pytest.fixture
def scope():

    return ScanScope(
        ScanTarget(BASE_URL)
    )


@pytest.fixture
def laboratory(scope):

    return TransactionSecurityLab(scope)


@pytest.fixture
def detector(scope):

    return TransactionSecurityDetector(scope)


def evaluate(detector, scenario):

    return detector.assess(
        scenario.requirement,
        scenario.rule,
        scenario.observation,
    )


def test_lab_initialization(laboratory):

    assert laboratory.affected_url == (
        BASE_URL
        + "/a06/transaction/simulation"
    )


@pytest.mark.parametrize(
    "scope",
    [None, "invalid", 123],
)
def test_invalid_scope(scope):

    with pytest.raises(TypeError):

        TransactionSecurityLab(scope)


@pytest.mark.parametrize(
    "check",
    [None, "Authorization", 123],
)
def test_invalid_check(laboratory, check):

    with pytest.raises(TypeError):

        laboratory.create_scenario(
            check,
            SECURE,
        )


@pytest.mark.parametrize(
    "scenario_type",
    [None, "Secure", 123],
)
def test_invalid_scenario_type(
    laboratory,
    scenario_type,
):

    with pytest.raises(TypeError):

        laboratory.create_scenario(
            TransactionCheck.AUTHORIZATION,
            scenario_type,
        )


def test_total_scenario_count(laboratory):

    assert len(
        laboratory.get_all_scenarios()
    ) == 12


def test_unique_scenario_ids(laboratory):

    scenarios = laboratory.get_all_scenarios()

    identifiers = {
        scenario.scenario_id
        for scenario in scenarios
    }

    assert len(identifiers) == 12


@pytest.mark.parametrize(
    "scenario_type",
    list(TransactionScenarioType),
)
def test_balanced_scenarios(
    laboratory,
    scenario_type,
):

    scenarios = [
        scenario
        for scenario in laboratory.get_all_scenarios()
        if scenario.scenario_type == scenario_type
    ]

    assert len(scenarios) == 4


@pytest.mark.parametrize(
    "check",
    list(TransactionCheck),
)
def test_check_coverage(laboratory, check):

    scenarios = [
        scenario
        for scenario in laboratory.get_all_scenarios()
        if scenario.rule.check == check
    ]

    assert len(scenarios) == 3


@pytest.mark.parametrize(
    "check",
    list(TransactionCheck),
)
@pytest.mark.parametrize(
    "scenario_type,expected",
    [
        (SECURE, NO_VIOLATION),
        (INSECURE, POTENTIAL),
        (AMBIGUOUS, NOT_TESTED),
    ],
)
def test_scenario_classification(
    laboratory,
    detector,
    check,
    scenario_type,
    expected,
):

    scenario = laboratory.create_scenario(
        check,
        scenario_type,
    )

    result = evaluate(detector, scenario)

    assert scenario.expected_status == expected
    assert result.status == expected

    assert result.requirement_id == (
        scenario.requirement.requirement_id
    )


@pytest.mark.parametrize(
    "check",
    list(TransactionCheck),
)
def test_secure_scenarios_no_findings(
    laboratory,
    detector,
    check,
):

    scenario = laboratory.create_scenario(
        check,
        SECURE,
    )

    result = evaluate(detector, scenario)

    assert result.status == NO_VIOLATION
    assert result.finding is None


@pytest.mark.parametrize(
    "check",
    list(TransactionCheck),
)
def test_insecure_scenarios_have_evidence(
    laboratory,
    detector,
    check,
):

    scenario = laboratory.create_scenario(
        check,
        INSECURE,
    )

    result = evaluate(detector, scenario)

    assert result.status == POTENTIAL
    assert result.finding is not None
    assert result.finding.has_evidence
    assert len(result.finding.evidence) == 1


@pytest.mark.parametrize(
    "check",
    list(TransactionCheck),
)
def test_ambiguous_scenarios_not_tested(
    laboratory,
    detector,
    check,
):

    scenario = laboratory.create_scenario(
        check,
        AMBIGUOUS,
    )

    result = evaluate(detector, scenario)

    assert result.status == NOT_TESTED
    assert result.finding is None

    assert scenario.observation.decision == (
        TransactionDecision.UNKNOWN
    )


@pytest.mark.parametrize(
    "check",
    list(TransactionCheck),
)
def test_evidence_validator_integration(
    laboratory,
    detector,
    scope,
    check,
):

    scenario = laboratory.create_scenario(
        check,
        INSECURE,
    )

    result = evaluate(detector, scenario)

    finding = EvidenceValidator(
        scope
    ).to_validated_finding(
        result.finding
    )

    assert finding.module_id == "A06"

    assert finding.status == (
        FindingStatus.POTENTIAL
    )

    assert finding.severity == Severity.HIGH

    assert finding.affected_url == (
        scenario.observation.affected_url
    )

    assert len(finding.evidence) == 1

    assert scenario.requirement.requirement_id in (
        finding.description
    )


def test_requirements_have_correct_category(
    laboratory,
):

    for scenario in laboratory.get_all_scenarios():

        assert scenario.requirement.category == (
            RequirementCategory.TRANSACTION_SECURITY
        )


def test_all_scenarios_within_scope(
    laboratory,
    scope,
):

    for scenario in laboratory.get_all_scenarios():

        assert scope.is_allowed(
            scenario.observation.affected_url
        )


def test_scenario_immutable(laboratory):

    scenario = laboratory.create_scenario(
        TransactionCheck.AUTHORIZATION,
        SECURE,
    )

    assert isinstance(
        scenario,
        TransactionScenario,
    )

    with pytest.raises(FrozenInstanceError):

        scenario.scenario_type = INSECURE


def test_scenario_generation_deterministic(
    laboratory,
):

    first = laboratory.get_all_scenarios()
    second = laboratory.get_all_scenarios()

    assert first == second
    assert first is not second


def test_scenario_generation_independent(
    laboratory,
):

    first = laboratory.get_all_scenarios()

    first.clear()

    second = laboratory.get_all_scenarios()

    assert len(second) == 12


def test_no_network_requests(
    laboratory,
    detector,
):

    with patch(
        "requests.sessions.Session.request"
    ) as mock_request:

        for scenario in laboratory.get_all_scenarios():

            evaluate(detector, scenario)

        mock_request.assert_not_called()


def test_lab_classification_metrics(
    laboratory,
    detector,
):

    true_positive = 0
    true_negative = 0
    false_positive = 0
    false_negative = 0

    ambiguous_total = 0
    ambiguous_correct = 0
    abstentions = 0
    correct = 0

    scenarios = laboratory.get_all_scenarios()

    for scenario in scenarios:

        result = evaluate(detector, scenario)

        actual = result.status

        if actual == scenario.expected_status:
            correct += 1

        if scenario.scenario_type == AMBIGUOUS:

            ambiguous_total += 1

            if actual == NOT_TESTED:
                ambiguous_correct += 1

            continue

        if actual == NOT_TESTED:

            abstentions += 1
            continue

        if scenario.scenario_type == INSECURE:

            if actual == POTENTIAL:
                true_positive += 1
            else:
                false_negative += 1

        elif scenario.scenario_type == SECURE:

            if actual == POTENTIAL:
                false_positive += 1
            else:
                true_negative += 1

    assert true_positive == 4
    assert true_negative == 4
    assert false_positive == 0
    assert false_negative == 0

    assert abstentions == 0

    assert ambiguous_total == 4
    assert ambiguous_correct == 4

    precision = true_positive / (
        true_positive + false_positive
    )

    recall = true_positive / (
        true_positive + false_negative
    )

    false_positive_rate = false_positive / (
        false_positive + true_negative
    )

    accuracy = correct / len(scenarios)

    coverage = (
        true_positive
        + true_negative
        + false_positive
        + false_negative
    ) / 8

    assert precision == 1.0
    assert recall == 1.0
    assert false_positive_rate == 0.0
    assert accuracy == 1.0
    assert coverage == 1.0

    print("\nTransaction Security Laboratory Metrics")

    print(f"True positives: {true_positive}")
    print(f"True negatives: {true_negative}")
    print(f"False positives: {false_positive}")
    print(f"False negatives: {false_negative}")
    print(f"Unexpected abstentions: {abstentions}")

    print(
        f"Ambiguous correctly handled: "
        f"{ambiguous_correct}/{ambiguous_total}"
    )

    print(f"Precision: {precision:.2%}")
    print(f"Recall: {recall:.2%}")
    print(f"Accuracy: {accuracy:.2%}")
    print(f"Coverage: {coverage:.2%}")

    print(
        f"False positive rate: "
        f"{false_positive_rate:.2%}"
    )
