
from dataclasses import FrozenInstanceError, replace

import pytest

from core.models import (
    ScanTarget,
    ScanContext,
    Severity,
    FindingStatus,
)

from modules.a06_insecure_design.config import (
    AssessmentConfig,
)

from modules.a06_insecure_design.scanner import (
    A06Scanner,
    A06AssessmentReport,
    AssessmentStatus,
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

from modules.a06_insecure_design.evaluation.metrics import (
    GroundTruth,
)

from modules.a06_insecure_design.evaluation.benchmark import (
    BenchmarkScenario,
    BenchmarkOutcome,
    BenchmarkReport,
    A06Benchmark,
)


BASE_URL = "http://127.0.0.1:5000"

ENDPOINT = "/a06/business/simulation"

CATEGORY = RequirementCategory.BUSINESS_LOGIC


@pytest.fixture
def context():

    return ScanContext(
        target=ScanTarget(BASE_URL),
        scan_id="A06-BENCHMARK-TEST",
    )


def create_scenario(
    scenario_id="CASE-001",
    expected=GroundTruth.VULNERABLE,
    decision=BusinessDecision.ACCEPTED,
):

    requirement = SecurityRequirement(
        requirement_id="A06-BENCHMARK-BL",
        title="Quantity restriction",
        description="Enforce permitted quantities.",
        category=CATEGORY,
        expected_behavior=(
            "Quantities outside 1 to 5 must be rejected."
        ),
        severity=Severity.HIGH,
        endpoint=ENDPOINT,
        manual_review_required=False,
    )

    assessment = AssessmentConfig(
        assessment_id=scenario_id,
        requirement=requirement,
        rule=NumericBusinessRule(
            minimum=1,
            maximum=5,
        ),
        observation=BusinessLogicObservation(
            value=6,
            decision=decision,
            affected_url=BASE_URL + ENDPOINT,
        ),
    )

    return BenchmarkScenario(
        assessment=assessment,
        expected=expected,
    )


@pytest.fixture
def scenarios():

    return (
        create_scenario(
            "VULNERABLE-001",
            GroundTruth.VULNERABLE,
            BusinessDecision.ACCEPTED,
        ),

        create_scenario(
            "SECURE-001",
            GroundTruth.SECURE,
            BusinessDecision.REJECTED,
        ),

        create_scenario(
            "AMBIGUOUS-001",
            GroundTruth.AMBIGUOUS,
            BusinessDecision.UNKNOWN,
        ),
    )


def test_scenario_creation():

    scenario = create_scenario()

    assert scenario.scenario_id == "CASE-001"

    assert scenario.category == CATEGORY

    assert scenario.expected == GroundTruth.VULNERABLE


@pytest.mark.parametrize(
    "value",
    [None, 123, True, "invalid", {}],
)
def test_invalid_assessment(value):

    with pytest.raises(TypeError):

        BenchmarkScenario(
            assessment=value,
            expected=GroundTruth.VULNERABLE,
        )


@pytest.mark.parametrize(
    "value",
    [None, 123, True, "Vulnerable"],
)
def test_invalid_ground_truth(value):

    with pytest.raises(TypeError):

        BenchmarkScenario(
            assessment=create_scenario().assessment,
            expected=value,
        )


def test_scenario_immutable():

    scenario = create_scenario()

    with pytest.raises(FrozenInstanceError):

        scenario.expected = GroundTruth.SECURE


@pytest.mark.parametrize(
    "value",
    [None, 123, True, "invalid", {}],
)
def test_invalid_context(value, scenarios):

    with pytest.raises(TypeError):

        A06Benchmark().run(value, scenarios)


@pytest.mark.parametrize(
    "value",
    [None, [], {}, 123, "invalid"],
)
def test_invalid_scenario_container(context, value):

    with pytest.raises(TypeError):

        A06Benchmark().run(context, value)


@pytest.mark.parametrize(
    "value",
    [None, 123, True, "invalid"],
)
def test_invalid_scenario_item(context, value):

    with pytest.raises(TypeError):

        A06Benchmark().run(context, (value,))


def test_empty_benchmark(context):

    with pytest.raises(ValueError):

        A06Benchmark().run(context, ())


def test_duplicate_scenario_ids(context):

    scenario = create_scenario()

    with pytest.raises(ValueError):

        A06Benchmark().run(
            context,
            (scenario, scenario),
        )


def test_actual_scanner_execution(context, scenarios):

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    assert isinstance(report, BenchmarkReport)

    assert report.total == 3

    assert report.correct_count == 3

    assert report.incorrect_count == 0


@pytest.mark.parametrize(
    "index, expected_status",
    [
        (0, AssessmentStatus.POTENTIAL),
        (1, AssessmentStatus.NO_VIOLATION),
        (2, AssessmentStatus.NOT_TESTED),
    ],
)
def test_expected_classification(
    context,
    scenarios,
    index,
    expected_status,
):

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    outcome = report.outcomes[index]

    assert isinstance(outcome, BenchmarkOutcome)

    assert outcome.outcome.status == expected_status

    assert outcome.correct is True


def test_combined_metrics(context, scenarios):

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    metrics = report.metrics

    assert metrics.true_positives == 1

    assert metrics.true_negatives == 1

    assert metrics.false_positives == 0

    assert metrics.false_negatives == 0

    assert metrics.ambiguous_correct == 1

    assert metrics.errors == 0

    assert metrics.coverage == 1.0

    assert metrics.overall_correctness == 1.0


def test_category_metrics(context, scenarios):

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    metrics = report.metrics_for_category(CATEGORY)

    assert metrics == report.metrics


def test_missing_category(context, scenarios):

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    metrics = report.metrics_for_category(
        RequirementCategory.RATE_LIMITING
    )

    assert metrics.total == 0

    assert metrics.accuracy is None


@pytest.mark.parametrize(
    "value",
    [None, 123, True, "Business Logic"],
)
def test_invalid_category(context, scenarios, value):

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    with pytest.raises(TypeError):

        report.metrics_for_category(value)


def test_false_positive(context):

    scenario = create_scenario(
        expected=GroundTruth.SECURE,
        decision=BusinessDecision.ACCEPTED,
    )

    report = A06Benchmark().run(
        context,
        (scenario,),
    )

    assert report.metrics.false_positives == 1

    assert report.incorrect_count == 1

    assert len(report.get_incorrect()) == 1


def test_false_negative(context):

    scenario = create_scenario(
        expected=GroundTruth.VULNERABLE,
        decision=BusinessDecision.REJECTED,
    )

    report = A06Benchmark().run(
        context,
        (scenario,),
    )

    assert report.metrics.false_negatives == 1

    assert report.correct_count == 0


def test_unexpected_abstention(context):

    scenario = create_scenario(
        expected=GroundTruth.VULNERABLE,
        decision=BusinessDecision.UNKNOWN,
    )

    report = A06Benchmark().run(
        context,
        (scenario,),
    )

    assert report.metrics.vulnerable_abstentions == 1

    assert report.metrics.coverage == 0.0

    assert report.metrics.overall_detection_rate == 0.0


def test_ambiguous_incorrect(context):

    scenario = create_scenario(
        expected=GroundTruth.AMBIGUOUS,
        decision=BusinessDecision.ACCEPTED,
    )

    report = A06Benchmark().run(
        context,
        (scenario,),
    )

    assert report.metrics.ambiguous_incorrect == 1


def test_expected_label_does_not_change_detection(context):

    first = create_scenario(
        expected=GroundTruth.VULNERABLE,
    )

    second = replace(
        first,
        expected=GroundTruth.SECURE,
    )

    benchmark = A06Benchmark()

    first_report = benchmark.run(
        context,
        (first,),
    )

    second_report = benchmark.run(
        context,
        (second,),
    )

    assert (
        first_report.outcomes[0].outcome.status
        == second_report.outcomes[0].outcome.status
    )

    assert first_report.correct_count == 1

    assert second_report.correct_count == 0


def test_finding_evidence(context, scenarios):

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    finding = report.outcomes[0].outcome.finding

    assert finding is not None

    assert finding.module_id == "A06"

    assert finding.status == FindingStatus.POTENTIAL

    assert finding.evidence


def test_no_unexpected_findings(context, scenarios):

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    assert report.outcomes[1].outcome.finding is None

    assert report.outcomes[2].outcome.finding is None


def test_preserves_scenario_order(context, scenarios):

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    assert [
        outcome.scenario.scenario_id
        for outcome in report.outcomes
    ] == [
        scenario.scenario_id
        for scenario in scenarios
    ]


def test_missing_scanner_outcome(
    context,
    scenarios,
    monkeypatch,
):

    monkeypatch.setattr(
        A06Scanner,
        "assess_all",
        lambda self, context: A06AssessmentReport(),
    )

    with pytest.raises(ValueError):

        A06Benchmark().run(context, scenarios)


def test_duplicate_scanner_outcome(
    context,
    scenarios,
    monkeypatch,
):

    original = A06Scanner.assess_all

    def duplicate(self, context):

        report = original(self, context)

        return A06AssessmentReport(
            outcomes=(
                report.outcomes
                + (report.outcomes[0],)
            )
        )

    monkeypatch.setattr(
        A06Scanner,
        "assess_all",
        duplicate,
    )

    with pytest.raises(ValueError):

        A06Benchmark().run(context, scenarios)


def test_unexpected_scanner_outcome(
    context,
    scenarios,
    monkeypatch,
):

    original = A06Scanner.assess_all

    def unexpected(self, context):

        report = original(self, context)

        modified = replace(
            report.outcomes[0],
            assessment_id="UNEXPECTED-ID",
        )

        return A06AssessmentReport(
            outcomes=(
                modified,
                *report.outcomes[1:],
            )
        )

    monkeypatch.setattr(
        A06Scanner,
        "assess_all",
        unexpected,
    )

    with pytest.raises(ValueError):

        A06Benchmark().run(context, scenarios)


@pytest.mark.parametrize(
    "field, value",
    [
        ("requirement_id", "WRONG-REQUIREMENT"),
        ("category", RequirementCategory.RATE_LIMITING),
    ],
)
def test_outcome_metadata_mismatch(
    context,
    scenarios,
    monkeypatch,
    field,
    value,
):

    original = A06Scanner.assess_all

    def mismatched(self, context):

        report = original(self, context)

        modified = replace(
            report.outcomes[0],
            **{field: value},
        )

        return A06AssessmentReport(
            outcomes=(
                modified,
                *report.outcomes[1:],
            )
        )

    monkeypatch.setattr(
        A06Scanner,
        "assess_all",
        mismatched,
    )

    with pytest.raises(ValueError):

        A06Benchmark().run(context, scenarios)


def test_scanner_error_accounting(
    context,
    scenarios,
    monkeypatch,
):

    original = A06Scanner.assess_all

    def failed(self, context):

        report = original(self, context)

        modified = replace(
            report.outcomes[0],
            status=AssessmentStatus.ERROR,
            reason="Simulated assessment error.",
            finding=None,
        )

        return A06AssessmentReport(
            outcomes=(
                modified,
                *report.outcomes[1:],
            )
        )

    monkeypatch.setattr(
        A06Scanner,
        "assess_all",
        failed,
    )

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    assert report.metrics.vulnerable_errors == 1

    assert report.metrics.errors == 1

    assert report.metrics.overall_detection_rate == 0.0

    assert report.incorrect_count == 1


def test_repeated_benchmarks(context, scenarios):

    benchmark = A06Benchmark()

    first = benchmark.run(context, scenarios)

    second = benchmark.run(context, scenarios)

    assert first.metrics == second.metrics

    assert first.total == second.total


def test_report_immutable(context, scenarios):

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    with pytest.raises(FrozenInstanceError):

        report.outcomes = ()


def test_benchmark_does_not_send_requests(
    context,
    scenarios,
    monkeypatch,
):

    def blocked_request(*args, **kwargs):

        pytest.fail(
            "Benchmark attempted network access."
        )

    monkeypatch.setattr(
        "requests.sessions.Session.request",
        blocked_request,
    )

    monkeypatch.setattr(
        "socket.socket.connect",
        blocked_request,
    )

    report = A06Benchmark().run(
        context,
        scenarios,
    )

    assert report.correct_count == 3
