
from dataclasses import (
    replace,
    FrozenInstanceError,
)
from unittest.mock import patch

import pytest

from core.models import (
    Finding,
    FindingStatus,
    ScanTarget,
    Severity,
)

from core.scope import ScanScope

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
)

from modules.a06_insecure_design.models.design_finding import (
    DesignEvidence,
    DesignFinding,
)

from modules.a06_insecure_design.validators.evidence_validator import (
    EvidenceValidator,
    EvidenceValidationResult,
    EvidenceValidationStatus,
)


BASE_URL = "http://127.0.0.1:5000"


@pytest.fixture
def scope():
    return ScanScope(
        ScanTarget(BASE_URL)
    )


@pytest.fixture
def validator(scope):
    return EvidenceValidator(scope)


@pytest.fixture
def requirement():
    return SecurityRequirement(
        requirement_id="A06-BL-001",
        title="Purchase Limit Enforcement",
        description="Enforce purchase limits.",
        category=RequirementCategory.BUSINESS_LOGIC,
        expected_behavior="Reject excessive quantities.",
        severity=Severity.HIGH,
        endpoint="/checkout",
        manual_review_required=False,
    )


@pytest.fixture
def evidence():
    return DesignEvidence(
        description="Simulated acceptance response.",
        source="Local laboratory fixture",
        observed_value="accepted",
    )


@pytest.fixture
def finding(requirement, evidence):
    return DesignFinding(
        requirement=requirement,
        title="Possible purchase limit violation",
        observed_behavior="Simulated acceptance.",
        recommendation="Enforce server-side limits.",
        evidence=(evidence,),
        affected_url=f"{BASE_URL}/checkout",
    )


def test_validator_initialization(
    validator,
    scope,
):
    assert validator.scope is scope


def test_invalid_scope():
    with pytest.raises(TypeError):
        EvidenceValidator(None)


@pytest.mark.parametrize(
    "invalid_finding",
    [None, "invalid", 123],
)
def test_invalid_finding(
    validator,
    invalid_finding,
):
    with pytest.raises(TypeError):
        validator.validate(invalid_finding)


def test_relevant_evidence(validator, finding):
    result = validator.validate(finding)

    assert result.status == (
        EvidenceValidationStatus.RELEVANT
    )

    assert result.is_relevant is True


def test_requirement_id_preserved(
    validator,
    finding,
):
    result = validator.validate(finding)

    assert result.requirement_id == "A06-BL-001"


def test_validation_reason(validator, finding):
    result = validator.validate(finding)

    assert result.reason.strip()


def test_single_evidence_count(
    validator,
    finding,
):
    result = validator.validate(finding)

    assert result.unique_evidence_count == 1


def test_duplicate_evidence(
    validator,
    finding,
    evidence,
):
    updated = replace(
        finding,
        evidence=(evidence, evidence, evidence),
    )

    result = validator.validate(updated)

    assert result.unique_evidence_count == 1


def test_duplicate_description_change(
    validator,
    finding,
    evidence,
):
    duplicate = replace(
        evidence,
        description="Different description.",
    )

    updated = replace(
        finding,
        evidence=(evidence, duplicate),
    )

    result = validator.validate(updated)

    assert result.unique_evidence_count == 1


def test_duplicate_whitespace(
    validator,
    finding,
    evidence,
):
    duplicate = replace(
        evidence,
        observed_value=" accepted ",
    )

    updated = replace(
        finding,
        evidence=(evidence, duplicate),
    )

    result = validator.validate(updated)

    assert result.unique_evidence_count == 1


def test_distinct_evidence(
    validator,
    finding,
    evidence,
):
    second = replace(
        evidence,
        observed_value="second observation",
    )

    updated = replace(
        finding,
        evidence=(evidence, second),
    )

    result = validator.validate(updated)

    assert result.unique_evidence_count == 2


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/checkout",
        "http://127.0.0.1:9000/checkout",
        "https://127.0.0.1:5000/checkout",
        "/checkout",
        f"{BASE_URL}/checkout#fragment",
    ],
)
def test_invalid_finding_urls(
    validator,
    finding,
    url,
):
    updated = replace(
        finding,
        affected_url=url,
    )

    result = validator.validate(updated)

    assert result.status == (
        EvidenceValidationStatus.INVALID
    )


def test_mismatched_endpoint(
    validator,
    finding,
):
    updated = replace(
        finding,
        affected_url=f"{BASE_URL}/different",
    )

    result = validator.validate(updated)

    assert result.status == (
        EvidenceValidationStatus.INVALID
    )


def test_missing_finding_url(
    validator,
    finding,
):
    updated = replace(
        finding,
        affected_url="",
    )

    result = validator.validate(updated)

    assert result.status == (
        EvidenceValidationStatus.INSUFFICIENT
    )


def test_missing_requirement_endpoint(
    validator,
    finding,
    requirement,
):
    updated = replace(
        finding,
        requirement=replace(
            requirement,
            endpoint="",
        ),
    )

    result = validator.validate(updated)

    assert result.status == (
        EvidenceValidationStatus.INSUFFICIENT
    )


def test_manual_review(
    validator,
    finding,
    requirement,
):
    updated = replace(
        finding,
        requirement=replace(
            requirement,
            manual_review_required=True,
        ),
        status=FindingStatus.NOT_TESTED,
        evidence=(),
    )

    result = validator.validate(updated)

    assert result.status == (
        EvidenceValidationStatus.MANUAL_REVIEW
    )


def test_not_tested_assessment(
    validator,
    finding,
):
    updated = replace(
        finding,
        status=FindingStatus.NOT_TESTED,
        evidence=(),
    )

    result = validator.validate(updated)

    assert result.status == (
        EvidenceValidationStatus.INSUFFICIENT
    )

    assert result.unique_evidence_count == 0


def test_invalid_url_takes_priority(
    validator,
    finding,
    requirement,
):
    updated = replace(
        finding,
        requirement=replace(
            requirement,
            manual_review_required=True,
        ),
        status=FindingStatus.NOT_TESTED,
        affected_url="https://example.com",
    )

    result = validator.validate(updated)

    assert result.status == (
        EvidenceValidationStatus.INVALID
    )


def test_result_is_immutable(
    validator,
    finding,
):
    result = validator.validate(finding)

    with pytest.raises(FrozenInstanceError):
        result.reason = "Modified"


def test_original_finding_is_unchanged(
    validator,
    finding,
):
    original = replace(finding)

    validator.validate(finding)

    assert finding == original


def test_validate_empty_list(validator):
    assert validator.validate_all([]) == []


def test_validate_multiple_findings(
    validator,
    finding,
):
    second = replace(
        finding,
        affected_url="",
    )

    results = validator.validate_all(
        [finding, second]
    )

    assert len(results) == 2
    assert results[0].is_relevant is True
    assert results[1].is_relevant is False


def test_invalid_findings_container(validator):
    with pytest.raises(TypeError):
        validator.validate_all(None)


def test_invalid_item_in_list(validator):
    with pytest.raises(TypeError):
        validator.validate_all([None])


def test_relevant_core_conversion(
    validator,
    finding,
):
    result = validator.to_validated_finding(
        finding
    )

    assert isinstance(result, Finding)
    assert result.module_id == "A06"
    assert result.status == FindingStatus.POTENTIAL
    assert result.severity == Severity.HIGH
    assert len(result.evidence) == 1


def test_insufficient_core_conversion(
    validator,
    finding,
):
    updated = replace(
        finding,
        affected_url="",
    )

    result = validator.to_validated_finding(
        updated
    )

    assert result.status == FindingStatus.NOT_TESTED
    assert result.severity == Severity.INFO
    assert result.evidence == []


def test_invalid_core_conversion(
    validator,
    finding,
):
    updated = replace(
        finding,
        affected_url="https://example.com",
    )

    result = validator.to_validated_finding(
        updated
    )

    assert result.status == FindingStatus.NOT_TESTED
    assert result.severity == Severity.INFO
    assert result.affected_url == ""
    assert result.evidence == []


def test_validation_reason_in_core_finding(
    validator,
    finding,
):
    result = validator.to_validated_finding(
        finding
    )

    assert "Evidence validation:" in (
        result.description
    )

    assert "Validation reason:" in (
        result.description
    )


def test_conversion_does_not_modify_original(
    validator,
    finding,
):
    result = validator.to_validated_finding(
        finding
    )

    result.evidence.clear()

    assert len(finding.evidence) == 1
    assert finding.status == FindingStatus.POTENTIAL


@pytest.mark.parametrize(
    "status",
    list(EvidenceValidationStatus),
)
def test_validation_never_confirms(status):

    result = EvidenceValidationResult(
        requirement_id="A06-BL-001",
        status=status,
        reason="Test outcome.",
    )

    assert result.finding_status != (
        FindingStatus.CONFIRMED
    )


def test_validation_does_not_send_http_requests(
    validator,
    finding,
):
    with patch(
        "requests.sessions.Session.request"
    ) as mock_request:

        validator.validate(finding)
        validator.to_validated_finding(finding)

        mock_request.assert_not_called()


def test_rejected_observation_not_exported(
    validator,
    finding,
):
    updated = replace(
        finding,
        affected_url="",
        observed_behavior="Unverified observation.",
    )

    result = validator.to_validated_finding(
        updated
    )

    assert updated.observed_behavior not in (
        result.description
    )


def test_matching_query_parameters(
    validator,
    finding,
    requirement,
):
    updated = replace(
        finding,
        requirement=replace(
            requirement,
            endpoint="/checkout?mode=test",
        ),
        affected_url=(
            f"{BASE_URL}/checkout?mode=test"
        ),
    )

    result = validator.validate(updated)

    assert result.is_relevant is True
