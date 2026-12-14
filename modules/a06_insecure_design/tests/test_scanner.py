
from dataclasses import replace

import pytest

from core.base_module import BaseModule

from core.models import (
    ScanTarget,
    ScanContext,
    ScanResult,
    FindingStatus,
    Severity,
)

from modules.a06_insecure_design.config import (
    A06Config,
    AssessmentConfig,
)

from modules.a06_insecure_design.scanner import (
    A06Scanner,
    AssessmentStatus,
    A06AssessmentReport,
)

from modules.a06_insecure_design.detectors.business_logic import (
    BusinessDecision,
    BusinessLogicDetector,
)

from modules.a06_insecure_design.detectors.transaction_security import (
    TransactionDecision,
)

from modules.a06_insecure_design.detectors.workflow_validation import (
    WorkflowDecision,
)

from modules.a06_insecure_design.validators.evidence_validator import (
    EvidenceValidator,
)

from modules.a06_insecure_design.tests.test_config import (
    BASE_URL,
    BUSINESS,
    RATE,
    TRANSACTION,
    WORKFLOW,
    CATEGORIES,
    make_assessment,
    make_requirement,
)


@pytest.fixture
def context():

    return ScanContext(
        target=ScanTarget(BASE_URL),
        scan_id="A06-SCANNER-TEST",
    )


def make_scanner(*assessments):

    return A06Scanner(
        A06Config(
            assessments=tuple(assessments)
        )
    )


def make_all_assessments():

    return tuple(
        make_assessment(
            category=category,
            assessment_id=f"ASSESS-{index}",
            requirement_id=f"REQ-{index}",
        )
        for index, category in enumerate(CATEGORIES)
    )


def test_scanner_initialization():

    scanner = A06Scanner()

    assert scanner.module_id == "A06"

    assert scanner.name == "Insecure Design"

    assert scanner.config.is_empty


def test_base_module_compatibility():

    assert isinstance(
        A06Scanner(),
        BaseModule,
    )


@pytest.mark.parametrize(
    "config",
    [123, True, {}, [], "invalid"],
)
def test_invalid_config(config):

    with pytest.raises(TypeError):

        A06Scanner(config)


@pytest.mark.parametrize(
    "context",
    [None, 123, {}, "invalid"],
)
def test_invalid_context(context):

    with pytest.raises(TypeError):

        A06Scanner().scan(context)


def test_empty_assessment_report(context):

    report = A06Scanner().assess_all(context)

    assert isinstance(
        report,
        A06AssessmentReport,
    )

    assert report.total == 0

    assert report.coverage == 0.0

    assert report.assessed_count == 0


def test_empty_scan(context):

    result = A06Scanner().scan(context)

    assert isinstance(result, ScanResult)

    assert result.module_id == "A06"

    assert result.completed

    assert not result.errors

    assert len(result.findings) == 1

    assert (
        result.findings[0].status
        == FindingStatus.NOT_TESTED
    )

    assert (
        result.findings[0].severity
        == Severity.INFO
    )


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_detector_routing(category, context):

    assessment = make_assessment(category)

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.total == 1

    assert report.error_count == 0

    outcome = report.outcomes[0]

    assert outcome.category == category

    assert outcome.assessment_id == (
        assessment.assessment_id
    )

    assert outcome.requirement_id == (
        assessment.requirement_id
    )

    assert (
        outcome.status
        == AssessmentStatus.POTENTIAL
    )


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_potential_findings(category, context):

    assessment = make_assessment(category)

    result = make_scanner(
        assessment
    ).scan(context)

    assert result.completed

    assert not result.errors

    assert len(result.findings) == 1

    finding = result.findings[0]

    assert finding.module_id == "A06"

    assert finding.status == FindingStatus.POTENTIAL

    assert finding.evidence

    assert assessment.assessment_id in (
        finding.description
    )

    assert assessment.requirement_id in (
        finding.description
    )


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_missing_rule(category, context):

    assessment = replace(
        make_assessment(category),
        rule=None,
    )

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.not_tested_count == 1

    assert report.error_count == 0

    assert report.outcomes[0].finding is None


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_missing_observation(category, context):

    assessment = replace(
        make_assessment(category),
        observation=None,
    )

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.not_tested_count == 1

    assert report.error_count == 0


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_manual_review(category, context):

    assessment = make_assessment(
        category=category,
        manual_review=True,
    )

    result = make_scanner(
        assessment
    ).scan(context)

    assert result.completed

    assert len(result.findings) == 1

    assert (
        result.findings[0].status
        == FindingStatus.NOT_TESTED
    )

    assert (
        result.findings[0].severity
        == Severity.INFO
    )


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_missing_endpoint(category, context):

    assessment = make_assessment(category)

    assessment = replace(
        assessment,
        requirement=replace(
            assessment.requirement,
            endpoint="",
        ),
    )

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.not_tested_count == 1

    assert report.error_count == 0


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_out_of_scope_observation(
    category,
    context,
):

    assessment = make_assessment(category)

    assessment = replace(
        assessment,
        observation=replace(
            assessment.observation,
            affected_url=(
                "http://127.0.0.1:9000/simulation"
            ),
        ),
    )

    result = make_scanner(
        assessment
    ).scan(context)

    assert result.completed

    assert len(result.findings) == 1

    assert (
        result.findings[0].status
        == FindingStatus.NOT_TESTED
    )

    assert not result.findings[0].evidence

    assert not result.findings[0].affected_url


@pytest.mark.parametrize(
    "category",
    CATEGORIES,
)
def test_wrong_endpoint(category, context):

    assessment = make_assessment(category)

    assessment = replace(
        assessment,
        observation=replace(
            assessment.observation,
            affected_url=BASE_URL + "/different",
        ),
    )

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.not_tested_count == 1


def test_secure_business_logic(context):

    assessment = make_assessment(BUSINESS)

    assessment = replace(
        assessment,
        observation=replace(
            assessment.observation,
            decision=BusinessDecision.REJECTED,
        ),
    )

    scanner = make_scanner(assessment)

    report = scanner.assess_all(context)

    assert report.no_violation_count == 1

    assert scanner.scan(context).findings == []


def test_secure_rate_limiting(context):

    assessment = make_assessment(RATE)

    assessment = replace(
        assessment,
        observation=replace(
            assessment.observation,
            accepted=5,
            rejected=2,
        ),
    )

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.no_violation_count == 1


def test_secure_transaction(context):

    assessment = make_assessment(TRANSACTION)

    assessment = replace(
        assessment,
        observation=replace(
            assessment.observation,
            decision=TransactionDecision.REJECTED,
        ),
    )

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.no_violation_count == 1


def test_unknown_business_decision(context):

    assessment = make_assessment(BUSINESS)

    assessment = replace(
        assessment,
        observation=replace(
            assessment.observation,
            decision=BusinessDecision.UNKNOWN,
        ),
    )

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.not_tested_count == 1


def test_unknown_transaction_decision(context):

    assessment = make_assessment(TRANSACTION)

    assessment = replace(
        assessment,
        observation=replace(
            assessment.observation,
            decision=TransactionDecision.UNKNOWN,
        ),
    )

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.not_tested_count == 1


def test_unknown_workflow_decision(context):

    assessment = make_assessment(WORKFLOW)

    assessment = replace(
        assessment,
        observation=replace(
            assessment.observation,
            decision=WorkflowDecision.UNKNOWN,
        ),
    )

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.not_tested_count == 1


def test_all_detectors_in_one_scan(context):

    scanner = make_scanner(
        *make_all_assessments()
    )

    result = scanner.scan(context)

    assert result.completed

    assert not result.errors

    assert len(result.findings) == 4

    assert all(
        finding.status == FindingStatus.POTENTIAL
        for finding in result.findings
    )


def test_assessment_order(context):

    assessments = make_all_assessments()

    report = make_scanner(
        *assessments
    ).assess_all(context)

    assert [
        outcome.assessment_id
        for outcome in report.outcomes
    ] == [
        assessment.assessment_id
        for assessment in assessments
    ]


def test_report_statistics(context):

    report = make_scanner(
        *make_all_assessments()
    ).assess_all(context)

    assert report.total == 4

    assert report.potential_count == 4

    assert report.no_violation_count == 0

    assert report.not_tested_count == 0

    assert report.error_count == 0

    assert report.assessed_count == 4

    assert report.coverage == 1.0


def test_mixed_assessment_results(context):

    potential = make_assessment(
        assessment_id="POTENTIAL",
        requirement_id="REQ-POTENTIAL",
    )

    secure = make_assessment(
        assessment_id="SECURE",
        requirement_id="REQ-SECURE",
    )

    secure = replace(
        secure,
        observation=replace(
            secure.observation,
            decision=BusinessDecision.REJECTED,
        ),
    )

    incomplete = AssessmentConfig(
        assessment_id="INCOMPLETE",
        requirement=make_requirement(
            requirement_id="REQ-INCOMPLETE",
        ),
    )

    scanner = make_scanner(
        potential,
        secure,
        incomplete,
    )

    report = scanner.assess_all(context)

    assert report.total == 3

    assert report.potential_count == 1

    assert report.no_violation_count == 1

    assert report.not_tested_count == 1

    assert report.error_count == 0

    assert report.coverage == pytest.approx(2 / 3)

    result = scanner.scan(context)

    assert result.completed

    assert len(result.findings) == 2


def test_detector_failure_isolation(
    context,
    monkeypatch,
):

    def failing_detector(*args, **kwargs):

        raise RuntimeError(
            "Simulated detector failure."
        )

    monkeypatch.setattr(
        BusinessLogicDetector,
        "assess",
        failing_detector,
    )

    scanner = make_scanner(
        *make_all_assessments()
    )

    report = scanner.assess_all(context)

    assert report.total == 4

    assert report.error_count == 1

    assert report.potential_count == 3

    assert report.coverage == 0.75

    result = scanner.scan(context)

    assert not result.completed

    assert len(result.errors) == 1

    assert len(result.findings) == 4

    assert "RuntimeError" in result.errors[0]


def test_error_message_does_not_expose_secret(
    context,
    monkeypatch,
):

    def failing_detector(*args, **kwargs):

        raise RuntimeError(
            "SYNTHETIC-SECRET-123"
        )

    monkeypatch.setattr(
        BusinessLogicDetector,
        "assess",
        failing_detector,
    )

    result = make_scanner(
        make_assessment()
    ).scan(context)

    assert not result.completed

    assert "SYNTHETIC-SECRET-123" not in str(
        result.errors
    )

    assert "SYNTHETIC-SECRET-123" not in str(
        result.findings
    )


def test_evidence_validation_is_called(
    context,
    monkeypatch,
):

    original = EvidenceValidator.to_validated_finding

    calls = []

    def tracking_validator(self, finding):

        calls.append(finding)

        return original(self, finding)

    monkeypatch.setattr(
        EvidenceValidator,
        "to_validated_finding",
        tracking_validator,
    )

    result = make_scanner(
        *make_all_assessments()
    ).scan(context)

    assert result.completed

    assert len(calls) == 4


def test_failed_evidence_validation(
    context,
    monkeypatch,
):

    original = EvidenceValidator.to_validated_finding

    def rejecting_validator(self, finding):

        validated = original(self, finding)

        return replace(
            validated,
            status=FindingStatus.NOT_TESTED,
            severity=Severity.INFO,
            evidence=[],
        )

    monkeypatch.setattr(
        EvidenceValidator,
        "to_validated_finding",
        rejecting_validator,
    )

    report = make_scanner(
        make_assessment()
    ).assess_all(context)

    assert report.potential_count == 0

    assert report.not_tested_count == 1


def test_manual_review_skips_detector(
    context,
    monkeypatch,
):

    def unexpected_detector(*args, **kwargs):

        pytest.fail(
            "Manual review assessment executed detector."
        )

    monkeypatch.setattr(
        BusinessLogicDetector,
        "assess",
        unexpected_detector,
    )

    assessment = make_assessment(
        manual_review=True,
    )

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.not_tested_count == 1


def test_missing_observation_skips_detector(
    context,
    monkeypatch,
):

    def unexpected_detector(*args, **kwargs):

        pytest.fail(
            "Incomplete assessment executed detector."
        )

    monkeypatch.setattr(
        BusinessLogicDetector,
        "assess",
        unexpected_detector,
    )

    assessment = replace(
        make_assessment(),
        observation=None,
    )

    report = make_scanner(
        assessment
    ).assess_all(context)

    assert report.not_tested_count == 1


def test_repeated_scans_do_not_accumulate_findings(
    context,
):

    scanner = make_scanner(
        *make_all_assessments()
    )

    first = scanner.scan(context)

    second = scanner.scan(context)

    assert len(first.findings) == 4

    assert len(second.findings) == 4

    assert first.findings is not second.findings


def test_no_automatic_confirmation(context):

    result = make_scanner(
        *make_all_assessments()
    ).scan(context)

    assert all(
        finding.status != FindingStatus.CONFIRMED
        for finding in result.findings
    )


def test_scanner_does_not_send_requests(
    context,
    monkeypatch,
):

    def blocked_request(*args, **kwargs):

        pytest.fail(
            "Scanner attempted network access."
        )

    monkeypatch.setattr(
        "requests.sessions.Session.request",
        blocked_request,
    )

    monkeypatch.setattr(
        "socket.socket.connect",
        blocked_request,
    )

    result = make_scanner(
        *make_all_assessments()
    ).scan(context)

    assert result.completed

    assert len(result.findings) == 4
