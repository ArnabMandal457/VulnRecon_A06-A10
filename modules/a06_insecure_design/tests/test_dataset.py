
from collections import Counter

import pytest

from core.models import FindingStatus

from modules.a06_insecure_design.scanner import (
    AssessmentStatus,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
)

from modules.a06_insecure_design.evaluation.metrics import (
    GroundTruth,
)

from modules.a06_insecure_design.evaluation.benchmark import (
    BenchmarkScenario,
    BenchmarkReport,
)

from modules.a06_insecure_design.evaluation.dataset import (
    BENCHMARK_BASE_URL,
    DATASET_VERSION,
    EXPECTED_SCENARIO_COUNT,
    create_benchmark_context,
    create_business_logic_scenarios,
    create_rate_limit_scenarios,
    create_transaction_scenarios,
    create_workflow_scenarios,
    create_benchmark_dataset,
    run_combined_benchmark,
    format_percentage,
    main,
)


@pytest.fixture(scope="module")
def dataset():

    return create_benchmark_dataset()


@pytest.fixture(scope="module")
def report():

    return run_combined_benchmark()


def test_dataset_version():

    assert DATASET_VERSION == "1.0"


def test_benchmark_context():

    context = create_benchmark_context()

    assert context.target.base_url == BENCHMARK_BASE_URL

    assert context.scan_id == "A06-COMBINED-BENCHMARK"


def test_dataset_type(dataset):

    assert isinstance(dataset, tuple)


def test_dataset_size(dataset):

    assert len(dataset) == EXPECTED_SCENARIO_COUNT

    assert len(dataset) == 48


def test_all_items_are_benchmark_scenarios(dataset):

    assert all(
        isinstance(scenario, BenchmarkScenario)
        for scenario in dataset
    )


def test_unique_scenario_ids(dataset):

    ids = [
        scenario.scenario_id
        for scenario in dataset
    ]

    assert len(ids) == len(set(ids))


@pytest.mark.parametrize(
    "category",
    list(RequirementCategory),
)
def test_category_distribution(dataset, category):

    matching = [
        scenario
        for scenario in dataset
        if scenario.category == category
    ]

    assert len(matching) == 12


@pytest.mark.parametrize(
    "expected",
    list(GroundTruth),
)
def test_ground_truth_distribution(dataset, expected):

    matching = [
        scenario
        for scenario in dataset
        if scenario.expected == expected
    ]

    assert len(matching) == 16


@pytest.mark.parametrize(
    "category",
    list(RequirementCategory),
)
@pytest.mark.parametrize(
    "expected",
    list(GroundTruth),
)
def test_balanced_category_labels(
    dataset,
    category,
    expected,
):

    matching = [
        scenario
        for scenario in dataset
        if (
            scenario.category == category
            and scenario.expected == expected
        )
    ]

    assert len(matching) == 4


@pytest.mark.parametrize(
    "factory, category",
    [
        (
            create_business_logic_scenarios,
            RequirementCategory.BUSINESS_LOGIC,
        ),
        (
            create_rate_limit_scenarios,
            RequirementCategory.RATE_LIMITING,
        ),
        (
            create_transaction_scenarios,
            RequirementCategory.TRANSACTION_SECURITY,
        ),
        (
            create_workflow_scenarios,
            RequirementCategory.WORKFLOW_VALIDATION,
        ),
    ],
)
def test_individual_dataset_factories(factory, category):

    scenarios = factory()

    assert isinstance(scenarios, tuple)

    assert len(scenarios) == 12

    assert all(
        scenario.category == category
        for scenario in scenarios
    )

    counts = Counter(
        scenario.expected
        for scenario in scenarios
    )

    assert counts[GroundTruth.VULNERABLE] == 4

    assert counts[GroundTruth.SECURE] == 4

    assert counts[GroundTruth.AMBIGUOUS] == 4


def test_all_requirements_have_endpoints(dataset):

    assert all(
        scenario.assessment.requirement.endpoint
        for scenario in dataset
    )


def test_all_requirements_allow_automation(dataset):

    assert all(
        not scenario.assessment.requirement.manual_review_required
        for scenario in dataset
    )


def test_all_rules_available(dataset):

    assert all(
        scenario.assessment.rule is not None
        for scenario in dataset
    )


def test_all_observations_available(dataset):

    assert all(
        scenario.assessment.observation is not None
        for scenario in dataset
    )


def test_observation_url_matches_requirement(dataset):

    for scenario in dataset:

        assessment = scenario.assessment

        expected_url = (
            BENCHMARK_BASE_URL
            + assessment.requirement.endpoint
        )

        assert (
            assessment.observation.affected_url
            == expected_url
        )


def test_consistent_requirement_definitions(dataset):

    requirements = {}

    for scenario in dataset:

        requirement = scenario.assessment.requirement

        previous = requirements.setdefault(
            requirement.requirement_id,
            requirement,
        )

        assert previous == requirement


def test_dataset_is_deterministic():

    first = create_benchmark_dataset()

    second = create_benchmark_dataset()

    assert first == second


def test_dataset_creation_does_not_run_scanner(monkeypatch):

    def blocked(*args, **kwargs):

        pytest.fail(
            "Dataset creation attempted to execute the scanner."
        )

    monkeypatch.setattr(
        "modules.a06_insecure_design.scanner.A06Scanner.assess_all",
        blocked,
    )

    scenarios = create_benchmark_dataset()

    assert len(scenarios) == 48


def test_combined_report_type(report):

    assert isinstance(report, BenchmarkReport)


def test_combined_report_total(report):

    assert report.total == 48


def test_combined_correct_count(report):

    assert report.correct_count == 48


def test_combined_incorrect_count(report):

    assert report.incorrect_count == 0

    assert report.get_incorrect() == ()


@pytest.mark.parametrize(
    "expected, observed",
    [
        (
            GroundTruth.VULNERABLE,
            AssessmentStatus.POTENTIAL,
        ),
        (
            GroundTruth.SECURE,
            AssessmentStatus.NO_VIOLATION,
        ),
        (
            GroundTruth.AMBIGUOUS,
            AssessmentStatus.NOT_TESTED,
        ),
    ],
)
def test_combined_classification(
    report,
    expected,
    observed,
):

    matching = [
        item
        for item in report.outcomes
        if item.scenario.expected == expected
    ]

    assert len(matching) == 16

    assert all(
        item.outcome.status == observed
        for item in matching
    )


@pytest.mark.parametrize(
    "field, expected",
    [
        ("total", 48),
        ("true_positives", 16),
        ("true_negatives", 16),
        ("false_positives", 0),
        ("false_negatives", 0),
        ("ambiguous_correct", 16),
        ("ambiguous_incorrect", 0),
        ("errors", 0),
        ("vulnerable_abstentions", 0),
        ("accuracy", 1.0),
        ("precision", 1.0),
        ("recall", 1.0),
        ("coverage", 1.0),
        ("overall_correctness", 1.0),
        ("overall_detection_rate", 1.0),
    ],
)
def test_combined_metrics(report, field, expected):

    assert getattr(report.metrics, field) == expected


@pytest.mark.parametrize(
    "category",
    list(RequirementCategory),
)
def test_category_performance(report, category):

    metrics = report.metrics_for_category(category)

    assert metrics.total == 12

    assert metrics.true_positives == 4

    assert metrics.true_negatives == 4

    assert metrics.false_positives == 0

    assert metrics.false_negatives == 0

    assert metrics.ambiguous_correct == 4

    assert metrics.ambiguous_incorrect == 0

    assert metrics.errors == 0

    assert metrics.coverage == 1.0

    assert metrics.overall_correctness == 1.0


def test_vulnerable_findings_have_evidence(report):

    findings = [
        item.outcome.finding
        for item in report.outcomes
        if item.scenario.expected == GroundTruth.VULNERABLE
    ]

    assert len(findings) == 16

    for finding in findings:

        assert finding is not None

        assert finding.module_id == "A06"

        assert finding.status == FindingStatus.POTENTIAL

        assert finding.evidence


def test_no_findings_for_secure_scenarios(report):

    for item in report.outcomes:

        if item.scenario.expected == GroundTruth.SECURE:

            assert item.outcome.finding is None


def test_no_findings_for_ambiguous_scenarios(report):

    for item in report.outcomes:

        if item.scenario.expected == GroundTruth.AMBIGUOUS:

            assert item.outcome.finding is None


def test_no_confirmed_findings(report):

    for item in report.outcomes:

        finding = item.outcome.finding

        if finding is not None:

            assert finding.status != FindingStatus.CONFIRMED


def test_outcome_traceability(report):

    for item in report.outcomes:

        assert (
            item.scenario.scenario_id
            == item.outcome.assessment_id
        )

        assert (
            item.scenario.assessment.requirement_id
            == item.outcome.requirement_id
        )

        assert (
            item.scenario.category
            == item.outcome.category
        )


def test_combined_benchmark_deterministic():

    first = run_combined_benchmark()

    second = run_combined_benchmark()

    assert first.metrics == second.metrics

    assert [
        item.outcome.status
        for item in first.outcomes
    ] == [
        item.outcome.status
        for item in second.outcomes
    ]


def test_combined_benchmark_offline(monkeypatch):

    def blocked(*args, **kwargs):

        pytest.fail(
            "Combined benchmark attempted network access."
        )

    monkeypatch.setattr(
        "requests.sessions.Session.request",
        blocked,
    )

    monkeypatch.setattr(
        "socket.socket.connect",
        blocked,
    )

    monkeypatch.setattr(
        "socket.socket.connect_ex",
        blocked,
    )

    monkeypatch.setattr(
        "socket.getaddrinfo",
        blocked,
    )

    report = run_combined_benchmark()

    assert report.total == 48

    assert report.correct_count == 48


@pytest.mark.parametrize(
    "value, expected",
    [
        (None, "N/A"),
        (0.0, "0.00%"),
        (0.5, "50.00%"),
        (0.75, "75.00%"),
        (1.0, "100.00%"),
    ],
)
def test_percentage_formatting(value, expected):

    assert format_percentage(value) == expected


def test_terminal_benchmark_output(capsys):

    main()

    output = capsys.readouterr().out

    assert "VULNRECON" in output

    assert "Total scenarios: 48" in output

    assert "True positives: 16" in output

    assert "True negatives: 16" in output

    assert "False positives: 0" in output

    assert "False negatives: 0" in output

    assert "Correct ambiguous: 16" in output

    assert "LIMITATION" in output

    assert "real-world" in output
