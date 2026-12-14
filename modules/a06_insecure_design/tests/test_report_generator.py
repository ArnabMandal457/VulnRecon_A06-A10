import json
from dataclasses import replace
from datetime import datetime
from pathlib import Path
import pytest
from core.models import FindingStatus
from modules.a06_insecure_design.scanner import (
    AssessmentStatus,
)
from modules.a06_insecure_design.evaluation.metrics import (
    EvaluationMetrics,
    GroundTruth,
)
from modules.a06_insecure_design.evaluation.benchmark import (
    BenchmarkReport,
)
from modules.a06_insecure_design.evaluation.dataset import (
    DATASET_VERSION,
    run_combined_benchmark,
)
from modules.a06_insecure_design.evaluation.report_generator import (
    EvaluationReportGenerator,
    REPORT_SCHEMA_VERSION,
    JSON_FILENAME,
    MARKDOWN_FILENAME,
    LIMITATIONS,
    main,
)
@pytest.fixture(scope="module")
def report():
    return run_combined_benchmark()


@pytest.fixture
def generator():
    return EvaluationReportGenerator()


@pytest.fixture
def data(generator, report):
    return generator.build_report(
        report,
        dataset_version=DATASET_VERSION,
    )
def test_generator_creation(generator):
    assert isinstance(
        generator,
        EvaluationReportGenerator,
    )
def test_report_schema_version():
    assert REPORT_SCHEMA_VERSION == "1.0"


def test_report_structure(data):
    assert set(data) == {
        "metadata",
        "summary",
        "metrics",
        "category_results",
        "outcomes",
        "incorrect_classifications",
        "limitations",
    }


@pytest.mark.parametrize(
    "key, expected",
    [
        ("project", "VulnRecon"),
        ("module_id", "A06"),
        ("module_name", "Insecure Design"),
        ("dataset_version", DATASET_VERSION),
        ("report_schema_version", REPORT_SCHEMA_VERSION),
        (
            "evaluation_type",
            "Controlled Laboratory Benchmark",
        ),
    ],
)
def test_metadata(data, key, expected):
    assert data["metadata"][key] == expected


def test_timestamp_is_timezone_aware(data):
    timestamp = datetime.fromisoformat(
        data["metadata"]["generated_at"]
    )
    assert timestamp.tzinfo is not None
    assert timestamp.utcoffset().total_seconds() == 0


@pytest.mark.parametrize(
    "key, expected",
    [
        ("total_scenarios", 48),
        ("correct_classifications", 48),
        ("incorrect_classifications", 0),
    ],
)
def test_summary(data, key, expected):
    assert data["summary"][key] == expected


@pytest.mark.parametrize(
    "key, expected",
    [
        ("total", 48),
        ("classified", 32),
        ("determinate_total", 32),
        ("ambiguous_total", 16),
        ("true_positives", 16),
        ("true_negatives", 16),
        ("false_positives", 0),
        ("false_negatives", 0),
        ("ambiguous_correct", 16),
        ("ambiguous_incorrect", 0),
        ("unexpected_abstentions", 0),
        ("errors", 0),
        ("accuracy", 1.0),
        ("precision", 1.0),
        ("recall", 1.0),
        ("f1_score", 1.0),
        ("coverage", 1.0),
        ("overall_detection_rate", 1.0),
        ("ambiguous_handling_rate", 1.0),
        ("overall_correctness", 1.0),
        ("false_positive_rate", 0.0),
        ("false_negative_rate", 0.0),
    ],
)
def test_serialized_metrics(data, key, expected):
    assert data["metrics"][key] == expected


@pytest.mark.parametrize(
    "category",
    [
        "Business Logic",
        "Rate Limiting",
        "Transaction Security",
        "Workflow Validation",
    ],
)
def test_category_results(data, category):
    metrics = data["category_results"][category]
    assert metrics["total"] == 12
    assert metrics["true_positives"] == 4
    assert metrics["true_negatives"] == 4
    assert metrics["ambiguous_correct"] == 4
    assert metrics["errors"] == 0
    assert metrics["overall_correctness"] == 1.0


def test_all_outcomes_serialized(data):
    assert len(data["outcomes"]) == 48


def test_unique_scenario_ids(data):
    ids = [
        item["scenario_id"]
        for item in data["outcomes"]
    ]
    assert len(ids) == len(set(ids))


def test_scenario_order_preserved(data, report):
    assert [
        item["scenario_id"]
        for item in data["outcomes"]
    ] == [
        item.scenario.scenario_id
        for item in report.outcomes
    ]


def test_outcome_traceability(data, report):
    for serialized, original in zip(
        data["outcomes"],
        report.outcomes,
    ):
        assert (
            serialized["requirement_id"]
            == original.outcome.requirement_id
        )
        assert (
            serialized["observed_status"]
            == original.outcome.status.value
        )
        assert (
            serialized["ground_truth"]
            == original.scenario.expected.value
        )
        assert (
            serialized["correct"]
            == original.correct
        )
def test_finding_count(data):
    findings = [
        item["finding"]
        for item in data["outcomes"]
        if item["finding"] is not None
    ]
    assert len(findings) == 16


def test_finding_fields(data):
    for item in data["outcomes"]:
        finding = item["finding"]
        if finding is None:
            continue
        assert finding["module_id"] == "A06"
        assert finding["status"] == "Potential"
        assert finding["title"]
        assert finding["description"]
        assert finding["recommendation"]
        assert finding["affected_url"]
        assert finding["timestamp"]
        assert finding["evidence"]


def test_evidence_preserved(data, report):
    for serialized, original in zip(
        data["outcomes"],
        report.outcomes,
    ):
        finding = original.outcome.finding
        if finding is None:
            continue
        assert serialized["finding"]["evidence"] == [
            {
                "description": evidence.description,
                "source": evidence.source,
                "observed_value": evidence.observed_value,
            }
            for evidence in finding.evidence
        ]


def test_no_confirmed_findings(data):
    for item in data["outcomes"]:
        finding = item["finding"]
        if finding is not None:
            assert (
                finding["status"]
                != FindingStatus.CONFIRMED.value
            )
@pytest.mark.parametrize(
    "ground_truth",
    ["Secure", "Ambiguous"],
)
def test_non_vulnerable_findings(data, ground_truth):
    matching = [
        item
        for item in data["outcomes"]
        if item["ground_truth"] == ground_truth
    ]
    assert len(matching) == 16
    assert all(
        item["finding"] is None
        for item in matching
    )
def test_no_incorrect_classifications(data):
    assert data["incorrect_classifications"] == []


def test_limitations_preserved(data):
    assert data["limitations"] == list(LIMITATIONS)


def test_real_world_limitation(data):
    assert any(
        "real-world vulnerability detection accuracy"
        in limitation
        for limitation in data["limitations"]
    )
def test_empty_metrics(generator):
    data = generator.serialize_metrics(
        EvaluationMetrics()
    )
    assert data["total"] == 0
    assert data["accuracy"] is None
    assert data["precision"] is None
    assert data["recall"] is None
    assert data["f1_score"] is None
    assert data["coverage"] is None


def test_imperfect_metrics(generator):
    metrics = EvaluationMetrics(
        true_positives=3,
        true_negatives=4,
        false_positives=1,
        false_negatives=2,
    )
    data = generator.serialize_metrics(metrics)
    assert data["accuracy"] == pytest.approx(0.7)
    assert data["precision"] == pytest.approx(0.75)
    assert data["recall"] == pytest.approx(0.6)
    assert data["f1_score"] == pytest.approx(6 / 9)


def test_zero_f1_score(generator):
    metrics = EvaluationMetrics(
        false_positives=2,
        false_negatives=3,
    )
    data = generator.serialize_metrics(metrics)
    assert data["f1_score"] == 0.0


def test_empty_benchmark_report(generator):
    report = BenchmarkReport(
        outcomes=(),
    )
    data = generator.build_report(
        report,
        dataset_version="test",
    )
    assert data["summary"]["total_scenarios"] == 0
    assert data["metrics"]["accuracy"] is None
    assert data["outcomes"] == []
    markdown = generator.render_markdown(data)
    assert "N/A" in markdown


@pytest.mark.parametrize(
    "value",
    [None, 123, True, "invalid", {}],
)
def test_invalid_report(generator, value):
    with pytest.raises(TypeError):
        generator.build_report(
            value,
            dataset_version="1.0",
        )
@pytest.mark.parametrize(
    "value",
    [None, 123, True, [], {}],
)
def test_invalid_metrics(generator, value):
    with pytest.raises(TypeError):
        generator.serialize_metrics(value)


@pytest.mark.parametrize(
    "value",
    [123, True, None, [], {}],
)
def test_invalid_dataset_version_type(
    generator,
    report,
    value,
):
    with pytest.raises(TypeError):
        generator.build_report(
            report,
            dataset_version=value,
        )
@pytest.mark.parametrize(
    "value",
    ["", " ", "\t", "\n"],
)
def test_empty_dataset_version(
    generator,
    report,
    value,
):
    with pytest.raises(ValueError):
        generator.build_report(
            report,
            dataset_version=value,
        )
@pytest.mark.parametrize(
    "value",
    [123, True, "invalid", [], {}],
)
def test_invalid_finding(generator, value):
    with pytest.raises(TypeError):
        generator.serialize_finding(value)


def test_none_finding(generator):
    assert generator.serialize_finding(None) is None


@pytest.mark.parametrize(
    "value",
    [None, 123, True, "invalid", {}],
)
def test_invalid_outcome(generator, value):
    with pytest.raises(TypeError):
        generator.serialize_outcome(value)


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
def test_percentage_formatting(
    generator,
    value,
    expected,
):
    assert (
        generator.format_percentage(value)
        == expected
    )
def test_markdown_pipe_escaping(generator):
    assert (
        generator.escape_markdown("A|B")
        == r"A\|B"
    )
def test_markdown_newline_escaping(generator):
    assert (
        generator.escape_markdown("A\nB")
        == "A B"
    )
def test_markdown_html_escaping(generator):
    assert (
        generator.escape_markdown("<script>")
        == "&lt;script&gt;"
    )
def test_markdown_link_escaping(generator):
    result = generator.escape_markdown(
        "[link](https://example.com)"
    )
    assert result == r"\[link\]\(https://example.com\)"


@pytest.mark.parametrize(
    "heading",
    [
        "# VulnRecon A06 Evaluation Report",
        "## Benchmark Metadata",
        "## Executive Summary",
        "## Confusion Matrix",
        "## Additional Classifications",
        "## Performance Metrics",
        "## Category Results",
        "## Individual Scenario Results",
        "## Incorrect Classifications",
        "## Detailed Assessment Outcomes",
        "## Evaluation Limitations",
    ],
)
def test_markdown_sections(
    generator,
    data,
    heading,
):
    markdown = generator.render_markdown(data)
    assert heading in markdown


def test_markdown_metrics(generator, data):
    markdown = generator.render_markdown(data)
    assert "| Accuracy | 100.00% |" in markdown
    assert "| Precision | 100.00% |" in markdown
    assert "| Recall | 100.00% |" in markdown
    assert "| F1-score | 100.00% |" in markdown
    assert "| False-positive rate | 0.00% |" in markdown


def test_markdown_contains_evidence(generator, data):
    markdown = generator.render_markdown(data)
    assert "**Evidence**" in markdown
    assert "Observed value:" in markdown
    assert "Recommendation:" in markdown


def test_markdown_no_incorrect(generator, data):
    markdown = generator.render_markdown(data)
    assert (
        "No incorrect classifications were observed."
        in markdown
    )
def test_incorrect_classification_reporting(
    generator,
    report,
):
    original = next(
        item
        for item in report.outcomes
        if item.scenario.expected == GroundTruth.SECURE
    )
    modified = replace(
        original,
        outcome=replace(
            original.outcome,
            status=AssessmentStatus.POTENTIAL,
            reason="Synthetic incorrect classification.",
        ),
    )
    modified_report = BenchmarkReport(
        outcomes=(modified,),
    )
    data = generator.build_report(
        modified_report,
        dataset_version="test",
    )
    assert data["metrics"]["false_positives"] == 1
    assert data["summary"]["incorrect_classifications"] == 1
    assert data["incorrect_classifications"] == [
        original.scenario.scenario_id
    ]
    markdown = generator.render_markdown(data)
    assert (
        "Synthetic incorrect classification."
        in markdown
    )
def test_error_reporting(generator, report):
    original = report.outcomes[0]
    modified = replace(
        original,
        outcome=replace(
            original.outcome,
            status=AssessmentStatus.ERROR,
            finding=None,
            reason="Synthetic assessment error.",
        ),
    )
    modified_report = BenchmarkReport(
        outcomes=(modified,),
    )
    data = generator.build_report(
        modified_report,
        dataset_version="test",
    )
    assert data["metrics"]["errors"] == 1
    assert data["summary"]["incorrect_classifications"] == 1
    assert data["outcomes"][0]["observed_status"] == "Error"


def test_generate_report_files(
    generator,
    report,
    tmp_path,
):
    json_path, markdown_path = generator.generate(
        report,
        tmp_path,
        dataset_version=DATASET_VERSION,
    )
    assert json_path.is_file()
    assert markdown_path.is_file()
    assert json_path.name == JSON_FILENAME
    assert markdown_path.name == MARKDOWN_FILENAME


def test_json_file_is_valid(
    generator,
    report,
    tmp_path,
):
    json_path, _ = generator.generate(
        report,
        tmp_path,
        dataset_version=DATASET_VERSION,
    )
    data = json.loads(
        json_path.read_text(encoding="utf-8")
    )
    assert data["summary"]["total_scenarios"] == 48
    assert len(data["outcomes"]) == 48


def test_json_undefined_metrics(
    generator,
    tmp_path,
):
    json_path, _ = generator.generate(
        BenchmarkReport(outcomes=()),
        tmp_path,
        dataset_version="test",
    )
    data = json.loads(
        json_path.read_text(encoding="utf-8")
    )
    assert data["metrics"]["accuracy"] is None
    assert data["metrics"]["f1_score"] is None


def test_markdown_file_content(
    generator,
    report,
    tmp_path,
):
    _, markdown_path = generator.generate(
        report,
        tmp_path,
        dataset_version=DATASET_VERSION,
    )
    content = markdown_path.read_text(
        encoding="utf-8"
    )
    assert content.startswith(
        "# VulnRecon A06 Evaluation Report"
    )
    assert "| Total scenarios | 48 |" in content


def test_nested_output_directory(
    generator,
    report,
    tmp_path,
):
    directory = tmp_path / "reports" / "evaluation"
    json_path, markdown_path = generator.generate(
        report,
        directory,
        dataset_version=DATASET_VERSION,
    )
    assert directory.is_dir()
    assert json_path.parent == directory
    assert markdown_path.parent == directory


def test_string_output_directory(
    generator,
    report,
    tmp_path,
):
    paths = generator.generate(
        report,
        str(tmp_path),
        dataset_version=DATASET_VERSION,
    )
    assert all(
        isinstance(path, Path)
        for path in paths
    )
@pytest.mark.parametrize(
    "value",
    [None, 123, True, [], {}],
)
def test_invalid_output_directory(
    generator,
    report,
    value,
):
    with pytest.raises(TypeError):
        generator.generate(
            report,
            value,
            dataset_version=DATASET_VERSION,
        )
@pytest.mark.parametrize(
    "value",
    ["", " ", "\t"],
)
def test_empty_output_directory(
    generator,
    report,
    value,
):
    with pytest.raises(ValueError):
        generator.generate(
            report,
            value,
            dataset_version=DATASET_VERSION,
        )

def test_existing_file_as_directory(
    generator,
    report,
    tmp_path,
):
    existing_file = tmp_path / "existing.txt"

    existing_file.write_text(
        "Existing content",
        encoding="utf-8",
    )

    with pytest.raises(OSError):
        generator.generate(
            report,
            existing_file,
            dataset_version=DATASET_VERSION,
        )

    assert existing_file.is_file()

    assert existing_file.read_text(
        encoding="utf-8"
    ) == "Existing content"

def test_repeated_generation(
    generator,
    report,
    tmp_path,
):
    first = generator.generate(
        report,
        tmp_path,
        dataset_version=DATASET_VERSION,
    )
    second = generator.generate(
        report,
        tmp_path,
        dataset_version=DATASET_VERSION,
    )
    assert first == second
    assert len(list(tmp_path.iterdir())) == 2


def test_unrelated_files_preserved(
    generator,
    report,
    tmp_path,
):
    unrelated = tmp_path / "notes.txt"
    unrelated.write_text(
        "Do not modify.",
        encoding="utf-8",
    )
    generator.generate(
        report,
        tmp_path,
        dataset_version=DATASET_VERSION,
    )
    assert unrelated.read_text(
        encoding="utf-8"
    ) == "Do not modify."
def test_report_consistency(
    generator,
    report,
    tmp_path,
):
    json_path, markdown_path = generator.generate(
        report,
        tmp_path,
        dataset_version=DATASET_VERSION,
    )
    data = json.loads(
        json_path.read_text(encoding="utf-8")
    )
    markdown = markdown_path.read_text(
        encoding="utf-8"
    )
    assert markdown == generator.render_markdown(data)


def test_report_generation_preserves_original(
    generator,
    report,
):
    before = report.metrics
    data = generator.build_report(
        report,
        dataset_version=DATASET_VERSION,
    )
    data["metrics"]["true_positives"] = 999
    assert report.metrics == before
    assert report.metrics.true_positives == 16


def test_reporting_does_not_run_scanner(
    generator,
    report,
    tmp_path,
    monkeypatch,
):
    def blocked(*args, **kwargs):
        pytest.fail(
            "Reporting attempted to execute the scanner."
        )
    monkeypatch.setattr(
        "modules.a06_insecure_design.scanner.A06Scanner.assess_all",
        blocked,
    )
    generator.generate(
        report,
        tmp_path,
        dataset_version=DATASET_VERSION,
    )
def test_reporting_offline(
    generator,
    report,
    tmp_path,
    monkeypatch,
):
    def blocked(*args, **kwargs):
        pytest.fail(
            "Reporting attempted network access."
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
    paths = generator.generate(
        report,
        tmp_path,
        dataset_version=DATASET_VERSION,
    )
    assert all(
        path.is_file()
        for path in paths
    )
def test_main_execution(
    tmp_path,
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        "modules.a06_insecure_design.evaluation.report_generator.DEFAULT_OUTPUT_DIRECTORY",
        tmp_path,
    )
    main()
    output = capsys.readouterr().out
    assert "Total scenarios: 48" in output
    assert "Correct classifications: 48" in output
    assert "Incorrect classifications: 0" in output
    assert "generated successfully" in output
    assert (tmp_path / JSON_FILENAME).is_file()
    assert (tmp_path / MARKDOWN_FILENAME).is_file()
