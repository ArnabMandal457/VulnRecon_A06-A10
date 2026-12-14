
from dataclasses import replace, FrozenInstanceError

import pytest

from core.models import (
    Evidence,
    Finding,
    FindingStatus,
    Severity,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
)

from modules.a06_insecure_design.models.design_finding import (
    DesignEvidence,
    DesignFinding,
)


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
        observed_behavior=(
            "Simulated response indicated acceptance."
        ),
        recommendation=(
            "Enforce purchase limits server-side."
        ),
        evidence=(evidence,),
        affected_url=(
            "http://127.0.0.1:5000/checkout"
        ),
    )


def test_evidence_creation(evidence):
    assert evidence.observed_value == "accepted"
    assert evidence.source == (
        "Local laboratory fixture"
    )


@pytest.mark.parametrize(
    "field_name",
    [
        "description",
        "source",
        "observed_value",
    ],
)
@pytest.mark.parametrize(
    "invalid_value",
    ["", "   ", None],
)
def test_invalid_evidence_fields(
    evidence,
    field_name,
    invalid_value,
):
    with pytest.raises(ValueError):
        replace(
            evidence,
            **{field_name: invalid_value},
        )


def test_evidence_is_immutable(evidence):
    with pytest.raises(FrozenInstanceError):
        evidence.source = "Modified"


def test_evidence_conversion(evidence):
    result = evidence.to_core_evidence()

    assert isinstance(result, Evidence)
    assert result.description == evidence.description
    assert result.source == evidence.source
    assert result.observed_value == (
        evidence.observed_value
    )


def test_finding_creation(finding):
    assert isinstance(finding, DesignFinding)
    assert finding.title == (
        "Possible purchase limit violation"
    )


def test_default_finding_status(finding):
    assert finding.status == (
        FindingStatus.POTENTIAL
    )


def test_requirement_id_is_preserved(finding):
    assert finding.requirement_id == "A06-BL-001"


def test_expected_behavior_is_preserved(finding):
    assert finding.expected_behavior == (
        "Reject excessive quantities."
    )


def test_requirement_severity_is_preserved(finding):
    assert finding.severity == Severity.HIGH


def test_finding_has_evidence(finding):
    assert finding.has_evidence is True


def test_invalid_requirement_is_rejected(finding):
    with pytest.raises(TypeError):
        replace(
            finding,
            requirement="invalid",
        )


@pytest.mark.parametrize(
    "field_name",
    [
        "title",
        "observed_behavior",
        "recommendation",
    ],
)
@pytest.mark.parametrize(
    "invalid_value",
    ["", "   ", None],
)
def test_invalid_finding_fields(
    finding,
    field_name,
    invalid_value,
):
    with pytest.raises(ValueError):
        replace(
            finding,
            **{field_name: invalid_value},
        )


def test_invalid_status_is_rejected(finding):
    with pytest.raises(TypeError):
        replace(
            finding,
            status="Potential",
        )


def test_direct_confirmation_is_rejected(finding):
    with pytest.raises(ValueError):
        replace(
            finding,
            status=FindingStatus.CONFIRMED,
        )


def test_invalid_evidence_container(finding):
    with pytest.raises(TypeError):
        replace(
            finding,
            evidence=list(finding.evidence),
        )


def test_invalid_evidence_item(finding):
    with pytest.raises(TypeError):
        replace(
            finding,
            evidence=("invalid",),
        )


def test_potential_requires_evidence(finding):
    with pytest.raises(ValueError):
        replace(
            finding,
            evidence=(),
        )


def test_not_tested_without_evidence(finding):
    result = replace(
        finding,
        status=FindingStatus.NOT_TESTED,
        evidence=(),
    )

    assert result.has_evidence is False
    assert result.status == FindingStatus.NOT_TESTED


def test_not_tested_severity_is_informational(finding):
    result = replace(
        finding,
        status=FindingStatus.NOT_TESTED,
        evidence=(),
    )

    assert result.severity == Severity.INFO


def test_manual_requirement_cannot_be_potential(
    finding,
    requirement,
):
    manual_requirement = replace(
        requirement,
        manual_review_required=True,
    )

    with pytest.raises(ValueError):
        replace(
            finding,
            requirement=manual_requirement,
        )


def test_manual_requirement_can_be_not_tested(
    finding,
    requirement,
):
    manual_requirement = replace(
        requirement,
        manual_review_required=True,
    )

    result = replace(
        finding,
        requirement=manual_requirement,
        status=FindingStatus.NOT_TESTED,
        evidence=(),
    )

    assert result.status == FindingStatus.NOT_TESTED


def test_invalid_affected_url_type(finding):
    with pytest.raises(TypeError):
        replace(
            finding,
            affected_url=None,
        )


def test_invalid_assessment_notes_type(finding):
    with pytest.raises(TypeError):
        replace(
            finding,
            assessment_notes=None,
        )


def test_finding_is_immutable(finding):
    with pytest.raises(FrozenInstanceError):
        finding.title = "Modified title"


def test_core_finding_conversion(finding):
    result = finding.to_core_finding()

    assert isinstance(result, Finding)
    assert result.module_id == "A06"
    assert result.title == finding.title
    assert result.status == finding.status
    assert result.severity == finding.severity
    assert result.recommendation == (
        finding.recommendation
    )
    assert result.affected_url == (
        finding.affected_url
    )


def test_core_description_contains_requirement(
    finding,
):
    result = finding.to_core_finding()

    assert finding.requirement_id in result.description
    assert finding.expected_behavior in result.description
    assert finding.observed_behavior in result.description


def test_core_description_contains_notes(finding):
    updated = replace(
        finding,
        assessment_notes="Manual verification pending.",
    )

    result = updated.to_core_finding()

    assert updated.assessment_notes in (
        result.description
    )


def test_core_evidence_is_preserved(finding):
    result = finding.to_core_finding()

    assert len(result.evidence) == 1

    assert result.evidence[0].observed_value == (
        finding.evidence[0].observed_value
    )


def test_core_conversion_does_not_modify_original(
    finding,
):
    result = finding.to_core_finding()

    result.evidence.clear()

    assert len(finding.evidence) == 1


def test_core_evidence_objects_are_independent(
    finding,
):
    first = finding.to_core_finding()
    second = finding.to_core_finding()

    first.evidence[0].observed_value = "modified"

    assert second.evidence[0].observed_value == (
        "accepted"
    )

    assert finding.evidence[0].observed_value == (
        "accepted"
    )


def test_not_tested_core_conversion(finding):
    updated = replace(
        finding,
        status=FindingStatus.NOT_TESTED,
        evidence=(),
    )

    result = updated.to_core_finding()

    assert result.status == FindingStatus.NOT_TESTED
    assert result.severity == Severity.INFO
    assert result.evidence == []
