
from collections import Counter
from dataclasses import replace

import pytest

from core.base_module import BaseModule

from core.models import (
    ScanContext,
    ScanTarget,
    ScanResult,
    Finding,
    Evidence,
    FindingStatus,
    Severity,
)

from core.registry import ModuleRegistry
from core.engine import ScanEngine

from modules.a06_insecure_design.config import (
    A06Config,
)

from modules.a06_insecure_design.scanner import (
    A06Scanner,
)

from modules.a06_insecure_design.detectors.business_logic import (
    BusinessLogicDetector,
)

from modules.a06_insecure_design.evaluation.metrics import (
    GroundTruth,
)

from modules.a06_insecure_design.evaluation.dataset import (
    create_benchmark_context,
    create_benchmark_dataset,
)


# ============================================================
# TEST MODULES
# ============================================================


class SuccessfulTestModule(BaseModule):
    """
    Simulates another registered VulnRecon module.

    This is a testing component, not a real vulnerability scanner.
    """

    module_id = "TEST-SUCCESS"
    name = "Successful Test Module"

    def __init__(self):
        self.calls = 0
        self.last_context = None

    def scan(self, context: ScanContext) -> ScanResult:

        self.calls += 1
        self.last_context = context

        return ScanResult(
            module_id=self.module_id,
            completed=True,
        )


class FailingTestModule(BaseModule):
    """
    Simulates an unrelated module experiencing an error.
    """

    module_id = "TEST-FAILURE"
    name = "Failing Test Module"

    def scan(self, context: ScanContext) -> ScanResult:

        raise RuntimeError("Simulated module failure.")


# ============================================================
# FIXTURES
# ============================================================


@pytest.fixture
def context():

    return create_benchmark_context()


@pytest.fixture
def scenarios():

    return create_benchmark_dataset()


@pytest.fixture
def config(scenarios):

    return A06Config(
        assessments=tuple(
            scenario.assessment
            for scenario in scenarios
        )
    )


@pytest.fixture
def scanner(config):

    return A06Scanner(config)


@pytest.fixture
def registry(scanner):

    module_registry = ModuleRegistry()

    module_registry.register(scanner)

    return module_registry


@pytest.fixture
def engine(registry):

    return ScanEngine(registry)


@pytest.fixture
def result(engine, context):

    return engine.run_module(
        "A06",
        context,
    )


# ============================================================
# HELPER FUNCTIONS
# ============================================================


def findings_with_status(result, status):

    return [
        finding
        for finding in result.findings
        if finding.status == status
    ]


def finding_for_assessment(result, assessment_id):

    expected_line = f"Assessment ID: {assessment_id}"

    matches = [
        finding
        for finding in result.findings
        if expected_line in finding.description.splitlines()
    ]

    assert len(matches) == 1

    return matches[0]


def finding_signature(finding):
    """
    Compare meaningful finding content without timestamps.

    Timestamps may legitimately differ between executions.
    """

    return (
        finding.module_id,
        finding.title,
        finding.description,
        finding.severity,
        finding.status,
        finding.recommendation,
        finding.affected_url,
        tuple(
            (
                evidence.description,
                evidence.source,
                evidence.observed_value,
            )
            for evidence in finding.evidence
        ),
    )


# ============================================================
# MODULE CONTRACT
# ============================================================


def test_a06_inherits_base_module(scanner):

    assert isinstance(scanner, BaseModule)


def test_a06_module_id(scanner):

    assert scanner.module_id == "A06"


def test_a06_module_name(scanner):

    assert scanner.name == "Insecure Design"


# ============================================================
# REGISTRY INTEGRATION
# ============================================================


def test_a06_registration(scanner):

    registry = ModuleRegistry()

    registry.register(scanner)

    assert registry.get("A06") is scanner


def test_a06_registry_discovery(registry):

    assert "A06" in registry.get_all_ids()


def test_a06_registry_get_all(registry, scanner):

    assert registry.get_all() == [scanner]


def test_duplicate_a06_registration(registry):

    with pytest.raises(ValueError):

        registry.register(A06Scanner())


def test_a06_unregistration(registry):

    registry.unregister("A06")

    assert "A06" not in registry.get_all_ids()

    with pytest.raises(KeyError):

        registry.get("A06")


# ============================================================
# ENGINE EXECUTION
# ============================================================


def test_engine_returns_scan_result(result):

    assert isinstance(result, ScanResult)


def test_engine_result_module_id(result):

    assert result.module_id == "A06"


def test_engine_execution_completed(result):

    assert result.completed is True


def test_engine_execution_no_errors(result):

    assert result.errors == []


def test_engine_total_findings(result):

    assert len(result.findings) == 32


@pytest.mark.parametrize(
    "status, expected_count",
    [
        (FindingStatus.POTENTIAL, 16),
        (FindingStatus.NOT_TESTED, 16),
        (FindingStatus.CONFIRMED, 0),
    ],
)
def test_engine_finding_status_counts(
    result,
    status,
    expected_count,
):

    findings = findings_with_status(
        result,
        status,
    )

    assert len(findings) == expected_count


def test_engine_finding_objects(result):

    assert all(
        isinstance(finding, Finding)
        for finding in result.findings
    )


def test_engine_finding_module_ids(result):

    assert all(
        finding.module_id == "A06"
        for finding in result.findings
    )


def test_engine_finding_severity_types(result):

    assert all(
        isinstance(finding.severity, Severity)
        for finding in result.findings
    )


def test_engine_finding_status_types(result):

    assert all(
        isinstance(finding.status, FindingStatus)
        for finding in result.findings
    )


def test_engine_finding_timestamps(result):

    for finding in result.findings:

        assert finding.timestamp.tzinfo is not None

        assert finding.timestamp.utcoffset() is not None


# ============================================================
# EVIDENCE PRESERVATION
# ============================================================


def test_potential_findings_have_evidence(result):

    findings = findings_with_status(
        result,
        FindingStatus.POTENTIAL,
    )

    assert len(findings) == 16

    assert all(
        finding.evidence
        for finding in findings
    )


def test_evidence_uses_shared_model(result):

    findings = findings_with_status(
        result,
        FindingStatus.POTENTIAL,
    )

    for finding in findings:

        assert all(
            isinstance(evidence, Evidence)
            for evidence in finding.evidence
        )


def test_evidence_fields_preserved(result):

    findings = findings_with_status(
        result,
        FindingStatus.POTENTIAL,
    )

    for finding in findings:

        for evidence in finding.evidence:

            assert evidence.description.strip()

            assert evidence.source.strip()

            assert evidence.observed_value.strip()


def test_potential_findings_have_affected_urls(
    result,
    context,
):

    findings = findings_with_status(
        result,
        FindingStatus.POTENTIAL,
    )

    for finding in findings:

        assert finding.affected_url.startswith(
            context.target.base_url + "/"
        )


def test_potential_findings_have_recommendations(result):

    findings = findings_with_status(
        result,
        FindingStatus.POTENTIAL,
    )

    assert all(
        finding.recommendation.strip()
        for finding in findings
    )


def test_not_tested_findings_are_informational(result):

    findings = findings_with_status(
        result,
        FindingStatus.NOT_TESTED,
    )

    assert len(findings) == 16

    for finding in findings:

        assert finding.severity == Severity.INFO


def test_not_tested_findings_have_no_evidence(result):

    findings = findings_with_status(
        result,
        FindingStatus.NOT_TESTED,
    )

    for finding in findings:

        assert finding.evidence == []


def test_not_tested_findings_have_no_affected_url(result):

    findings = findings_with_status(
        result,
        FindingStatus.NOT_TESTED,
    )

    for finding in findings:

        assert finding.affected_url == ""


# ============================================================
# BENCHMARK TRACEABILITY
# ============================================================


@pytest.mark.parametrize("index", range(48))
def test_individual_benchmark_scenario(
    result,
    scenarios,
    index,
):

    scenario = scenarios[index]

    assessment = scenario.assessment

    assessment_line = (
        f"Assessment ID: {assessment.assessment_id}"
    )

    matches = [
        finding
        for finding in result.findings
        if assessment_line in finding.description.splitlines()
    ]

    if scenario.expected == GroundTruth.SECURE:

        assert matches == []

        return

    assert len(matches) == 1

    finding = matches[0]

    assert assessment.requirement_id in finding.description

    if scenario.expected == GroundTruth.VULNERABLE:

        assert finding.status == FindingStatus.POTENTIAL

        assert finding.evidence

        assert (
            finding.affected_url
            == assessment.observation.affected_url
        )

    elif scenario.expected == GroundTruth.AMBIGUOUS:

        assert finding.status == FindingStatus.NOT_TESTED

        assert finding.severity == Severity.INFO

        assert finding.evidence == []

    else:

        pytest.fail("Unexpected benchmark ground truth.")


def test_no_duplicate_assessment_findings(result):

    assessment_lines = []

    for finding in result.findings:

        lines = [
            line
            for line in finding.description.splitlines()
            if line.startswith("Assessment ID: ")
        ]

        assert len(lines) == 1

        assessment_lines.append(lines[0])

    assert len(assessment_lines) == 32

    assert len(set(assessment_lines)) == 32


def test_engine_preserves_assessment_order(
    result,
    scenarios,
):

    expected_ids = [
        f"Assessment ID: {scenario.assessment.assessment_id}"
        for scenario in scenarios
        if scenario.expected != GroundTruth.SECURE
    ]

    observed_ids = [
        next(
            line
            for line in finding.description.splitlines()
            if line.startswith("Assessment ID: ")
        )
        for finding in result.findings
    ]

    assert observed_ids == expected_ids


# ============================================================
# SELECTED MODULE EXECUTION
# ============================================================


def test_run_selected_a06(engine, context):

    results = engine.run_selected(
        context,
        ["A06"],
    )

    assert len(results) == 1

    assert results[0].module_id == "A06"

    assert results[0].completed is True

    assert len(results[0].findings) == 32


def test_run_selected_removes_duplicates(
    engine,
    context,
):

    results = engine.run_selected(
        context,
        ["A06", "A06", "A06"],
    )

    assert len(results) == 1

    assert results[0].module_id == "A06"


def test_run_selected_empty(engine, context):

    results = engine.run_selected(
        context,
        [],
    )

    assert results == []


def test_run_selected_unknown_module(engine, context):

    results = engine.run_selected(
        context,
        ["UNKNOWN", "A06"],
    )

    assert len(results) == 2

    assert results[0].module_id == "UNKNOWN"

    assert results[0].completed is False

    assert results[0].errors

    assert results[1].module_id == "A06"

    assert results[1].completed is True


# ============================================================
# MULTI-MODULE EXECUTION
# ============================================================


def test_run_all_with_a06_only(engine, context):

    results = engine.run_all(context)

    assert len(results) == 1

    assert results[0].module_id == "A06"

    assert results[0].completed is True


def test_run_all_with_another_module(
    registry,
    engine,
    context,
):

    other_module = SuccessfulTestModule()

    registry.register(other_module)

    results = engine.run_all(context)

    assert [
        result.module_id
        for result in results
    ] == [
        "A06",
        "TEST-SUCCESS",
    ]

    assert all(
        result.completed
        for result in results
    )

    assert len(results[0].findings) == 32

    assert other_module.calls == 1


def test_shared_context_preserved(
    registry,
    engine,
    context,
):

    other_module = SuccessfulTestModule()

    registry.register(other_module)

    engine.run_all(context)

    assert other_module.last_context is context


def test_selected_execution_order(
    registry,
    engine,
    context,
):

    registry.register(SuccessfulTestModule())

    results = engine.run_selected(
        context,
        [
            "TEST-SUCCESS",
            "A06",
            "TEST-SUCCESS",
        ],
    )

    assert [
        result.module_id
        for result in results
    ] == [
        "TEST-SUCCESS",
        "A06",
    ]


def test_unselected_module_not_executed(
    registry,
    engine,
    context,
):

    other_module = SuccessfulTestModule()

    registry.register(other_module)

    engine.run_selected(
        context,
        ["A06"],
    )

    assert other_module.calls == 0


# ============================================================
# EMPTY AND INCOMPLETE CONFIGURATION
# ============================================================


def test_empty_a06_configuration(context):

    registry = ModuleRegistry()

    registry.register(A06Scanner())

    result = ScanEngine(registry).run_module(
        "A06",
        context,
    )

    assert result.completed is True

    assert result.errors == []

    assert len(result.findings) == 1

    finding = result.findings[0]

    assert finding.status == FindingStatus.NOT_TESTED

    assert finding.severity == Severity.INFO

    assert finding.evidence == []


@pytest.mark.parametrize(
    "missing_field",
    [
        "rule",
        "observation",
    ],
)
def test_missing_assessment_input(
    context,
    scenarios,
    missing_field,
):

    original = next(
        scenario.assessment
        for scenario in scenarios
        if scenario.expected == GroundTruth.VULNERABLE
    )

    assessment = replace(
        original,
        **{missing_field: None},
    )

    config = A06Config(
        assessments=(assessment,)
    )

    registry = ModuleRegistry()

    registry.register(A06Scanner(config))

    result = ScanEngine(registry).run_module(
        "A06",
        context,
    )

    assert result.completed is True

    assert result.errors == []

    assert len(result.findings) == 1

    assert (
        result.findings[0].status
        == FindingStatus.NOT_TESTED
    )


def test_manual_review_requirement(
    context,
    scenarios,
):

    original = next(
        scenario.assessment
        for scenario in scenarios
        if scenario.expected == GroundTruth.VULNERABLE
    )

    requirement = replace(
        original.requirement,
        manual_review_required=True,
    )

    assessment = replace(
        original,
        requirement=requirement,
    )

    registry = ModuleRegistry()

    registry.register(
        A06Scanner(
            A06Config(
                assessments=(assessment,)
            )
        )
    )

    result = ScanEngine(registry).run_module(
        "A06",
        context,
    )

    assert result.completed is True

    assert result.errors == []

    assert len(result.findings) == 1

    assert (
        result.findings[0].status
        == FindingStatus.NOT_TESTED
    )


# ============================================================
# SCOPE SAFETY
# ============================================================


def test_out_of_scope_observation(
    context,
    scenarios,
):

    original = next(
        scenario.assessment
        for scenario in scenarios
        if scenario.expected == GroundTruth.VULNERABLE
    )

    observation = replace(
        original.observation,
        affected_url=(
            "http://127.0.0.1:9000"
            + original.requirement.endpoint
        ),
    )

    assessment = replace(
        original,
        observation=observation,
    )

    registry = ModuleRegistry()

    registry.register(
        A06Scanner(
            A06Config(
                assessments=(assessment,)
            )
        )
    )

    result = ScanEngine(registry).run_module(
        "A06",
        context,
    )

    assert result.completed is True

    assert result.errors == []

    assert len(result.findings) == 1

    finding = result.findings[0]

    assert finding.status == FindingStatus.NOT_TESTED

    assert finding.evidence == []

    assert finding.affected_url == ""


def test_different_target_scope(engine):

    different_context = ScanContext(
        target=ScanTarget(
            "http://127.0.0.1:9000"
        ),
        scan_id="DIFFERENT-SCOPE",
    )

    result = engine.run_module(
        "A06",
        different_context,
    )

    assert result.completed is True

    assert result.errors == []

    assert len(result.findings) == 48

    assert all(
        finding.status == FindingStatus.NOT_TESTED
        for finding in result.findings
    )


# ============================================================
# ERROR ISOLATION
# ============================================================


def test_other_module_failure_does_not_stop_a06(
    registry,
    engine,
    context,
):

    registry.register(FailingTestModule())

    results = engine.run_selected(
        context,
        [
            "TEST-FAILURE",
            "A06",
        ],
    )

    assert len(results) == 2

    failed_result, a06_result = results

    assert failed_result.completed is False

    assert failed_result.errors

    assert a06_result.completed is True

    assert a06_result.errors == []

    assert len(a06_result.findings) == 32


def test_a06_failure_does_not_stop_other_module(
    registry,
    engine,
    scanner,
    context,
    monkeypatch,
):

    def fail_scan(context):

        raise RuntimeError("Simulated A06 failure.")

    monkeypatch.setattr(
        scanner,
        "scan",
        fail_scan,
    )

    other_module = SuccessfulTestModule()

    registry.register(other_module)

    results = engine.run_all(context)

    assert len(results) == 2

    assert results[0].module_id == "A06"

    assert results[0].completed is False

    assert results[0].errors

    assert results[1].module_id == "TEST-SUCCESS"

    assert results[1].completed is True

    assert other_module.calls == 1


def test_detector_failure_isolation(
    engine,
    context,
    monkeypatch,
):

    def fail_assessment(self, *args, **kwargs):

        raise RuntimeError("Simulated detector failure.")

    monkeypatch.setattr(
        BusinessLogicDetector,
        "assess",
        fail_assessment,
    )

    result = engine.run_module(
        "A06",
        context,
    )

    assert result.completed is False

    assert len(result.errors) == 12

    assert len(
        findings_with_status(
            result,
            FindingStatus.POTENTIAL,
        )
    ) == 12

    assert len(
        findings_with_status(
            result,
            FindingStatus.NOT_TESTED,
        )
    ) == 24


def test_detector_error_messages_are_sanitized(
    engine,
    context,
    monkeypatch,
):

    sensitive_marker = "SIMULATED-SENSITIVE-INFORMATION"

    def fail_assessment(self, *args, **kwargs):

        raise RuntimeError(sensitive_marker)

    monkeypatch.setattr(
        BusinessLogicDetector,
        "assess",
        fail_assessment,
    )

    result = engine.run_module(
        "A06",
        context,
    )

    assert result.completed is False

    assert len(result.errors) == 12

    assert all(
        sensitive_marker not in error
        for error in result.errors
    )

    assert all(
        sensitive_marker not in finding.description
        for finding in result.findings
    )


def test_unregistered_a06_execution(context):

    engine = ScanEngine(ModuleRegistry())

    result = engine.run_module(
        "A06",
        context,
    )

    assert result.module_id == "A06"

    assert result.completed is False

    assert result.errors

    assert result.findings == []


def test_invalid_context_handling(engine):

    result = engine.run_module(
        "A06",
        None,
    )

    assert isinstance(result, ScanResult)

    assert result.completed is False

    assert result.errors


# ============================================================
# CONSISTENCY AND REPEATABILITY
# ============================================================


def test_direct_and_engine_execution_match(
    scanner,
    engine,
    context,
):

    direct_result = scanner.scan(context)

    engine_result = engine.run_module(
        "A06",
        context,
    )

    assert direct_result.module_id == engine_result.module_id

    assert direct_result.completed == engine_result.completed

    assert direct_result.errors == engine_result.errors

    assert [
        finding_signature(finding)
        for finding in direct_result.findings
    ] == [
        finding_signature(finding)
        for finding in engine_result.findings
    ]


def test_repeated_engine_execution(engine, context):

    first = engine.run_module(
        "A06",
        context,
    )

    second = engine.run_module(
        "A06",
        context,
    )

    assert first.completed is True

    assert second.completed is True

    assert [
        finding_signature(finding)
        for finding in first.findings
    ] == [
        finding_signature(finding)
        for finding in second.findings
    ]


def test_engine_does_not_accumulate_findings(
    engine,
    context,
):

    for _ in range(3):

        result = engine.run_module(
            "A06",
            context,
        )

        assert len(result.findings) == 32

        assert result.errors == []


def test_engine_preserves_configuration(
    scanner,
    engine,
    context,
):

    original_config = scanner.config

    original_assessments = scanner.config.get_all()

    engine.run_module(
        "A06",
        context,
    )

    assert scanner.config is original_config

    assert (
        scanner.config.get_all()
        == original_assessments
    )


def test_engine_preserves_context(engine, context):

    original_url = context.target.base_url

    original_scan_id = context.scan_id

    original_options = context.options.copy()

    engine.run_module(
        "A06",
        context,
    )

    assert context.target.base_url == original_url

    assert context.scan_id == original_scan_id

    assert context.options == original_options


def test_engine_finding_distribution(result):

    counts = Counter(
        finding.status
        for finding in result.findings
    )

    assert counts == {
        FindingStatus.POTENTIAL: 16,
        FindingStatus.NOT_TESTED: 16,
    }


# ============================================================
# OFFLINE EXECUTION
# ============================================================


def test_engine_execution_does_not_use_network(
    engine,
    context,
    monkeypatch,
):

    def blocked_network(*args, **kwargs):

        pytest.fail(
            "Unexpected network access during A06 execution."
        )

    monkeypatch.setattr(
        "requests.sessions.Session.request",
        blocked_network,
    )

    monkeypatch.setattr(
        "socket.create_connection",
        blocked_network,
    )

    monkeypatch.setattr(
        "socket.socket.connect",
        blocked_network,
    )

    monkeypatch.setattr(
        "socket.socket.connect_ex",
        blocked_network,
    )

    result = engine.run_module(
        "A06",
        context,
    )

    assert result.completed is True

    assert result.errors == []

    assert len(result.findings) == 32


def test_complete_benchmark_pipeline_offline(monkeypatch):

    def blocked_network(*args, **kwargs):

        pytest.fail(
            "Unexpected network access during benchmark pipeline."
        )

    monkeypatch.setattr(
        "requests.sessions.Session.request",
        blocked_network,
    )

    monkeypatch.setattr(
        "socket.create_connection",
        blocked_network,
    )

    monkeypatch.setattr(
        "socket.socket.connect",
        blocked_network,
    )

    monkeypatch.setattr(
        "socket.socket.connect_ex",
        blocked_network,
    )

    context = create_benchmark_context()

    scenarios = create_benchmark_dataset()

    config = A06Config(
        assessments=tuple(
            scenario.assessment
            for scenario in scenarios
        )
    )

    registry = ModuleRegistry()

    registry.register(A06Scanner(config))

    result = ScanEngine(registry).run_module(
        "A06",
        context,
    )

    assert len(scenarios) == 48

    assert result.completed is True

    assert result.errors == []

    assert len(result.findings) == 32
