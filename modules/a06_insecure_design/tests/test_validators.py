
from dataclasses import replace, FrozenInstanceError
from unittest.mock import patch

import pytest

from core.models import ScanTarget, Severity
from core.scope import ScanScope

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
    RequirementCatalog,
)

from modules.a06_insecure_design.validators.requirement_validator import (
    ValidationStatus,
    RequirementValidationResult,
    RequirementValidator,
)


LAB_URL = "http://127.0.0.1:5000"


@pytest.fixture
def scope():
    return ScanScope(
        ScanTarget(LAB_URL)
    )


@pytest.fixture
def validator(scope):
    return RequirementValidator(scope)


@pytest.fixture
def requirement():
    return SecurityRequirement(
        requirement_id="A06-BL-001",
        title="Purchase Limit Enforcement",
        description="Enforce configured purchase limits.",
        category=RequirementCategory.BUSINESS_LOGIC,
        expected_behavior="Reject purchases above the limit.",
        severity=Severity.HIGH,
        endpoint="/checkout",
        manual_review_required=False,
    )


def test_validator_initialization(scope):
    validator = RequirementValidator(scope)

    assert validator.scope is scope


def test_invalid_scope_is_rejected():
    with pytest.raises(TypeError):
        RequirementValidator("invalid")


def test_valid_requirement_is_eligible(
    validator,
    requirement,
):
    result = validator.validate(requirement)

    assert result.status == ValidationStatus.ELIGIBLE
    assert result.eligible_for_automation is True


def test_requirement_id_is_preserved(
    validator,
    requirement,
):
    result = validator.validate(requirement)

    assert result.requirement_id == "A06-BL-001"


def test_endpoint_is_resolved(
    validator,
    requirement,
):
    result = validator.validate(requirement)

    assert result.resolved_url == (
        f"{LAB_URL}/checkout"
    )


def test_validation_reason_is_provided(
    validator,
    requirement,
):
    result = validator.validate(requirement)

    assert isinstance(result.reason, str)
    assert result.reason.strip()


def test_manual_review_requirement(
    validator,
    requirement,
):
    manual_requirement = replace(
        requirement,
        manual_review_required=True,
    )

    result = validator.validate(
        manual_requirement
    )

    assert result.status == (
        ValidationStatus.MANUAL_REVIEW
    )

    assert result.eligible_for_automation is False


def test_manual_review_without_endpoint(
    validator,
    requirement,
):
    manual_requirement = replace(
        requirement,
        endpoint="",
        manual_review_required=True,
    )

    result = validator.validate(
        manual_requirement
    )

    assert result.status == (
        ValidationStatus.MANUAL_REVIEW
    )

    assert result.resolved_url == ""


def test_automated_requirement_without_endpoint(
    validator,
    requirement,
):
    incomplete_requirement = replace(
        requirement,
        endpoint="",
    )

    result = validator.validate(
        incomplete_requirement
    )

    assert result.status == (
        ValidationStatus.INSUFFICIENT_CONTEXT
    )

    assert result.eligible_for_automation is False


@pytest.mark.parametrize(
    "invalid_requirement",
    [
        None,
        "invalid",
        123,
        {},
    ],
)
def test_invalid_requirement_object(
    validator,
    invalid_requirement,
):
    result = validator.validate(
        invalid_requirement
    )

    assert result.status == ValidationStatus.INVALID
    assert result.requirement_id == "UNKNOWN"
    assert result.eligible_for_automation is False


@pytest.mark.parametrize(
    "endpoint",
    [
        "/checkout#payment",
        "/checkout#",
    ],
)
def test_endpoint_fragment_is_rejected(
    validator,
    requirement,
    endpoint,
):
    invalid_requirement = replace(
        requirement,
        endpoint=endpoint,
    )

    result = validator.validate(
        invalid_requirement
    )

    assert result.status == ValidationStatus.INVALID
    assert result.resolved_url == ""


def test_query_parameters_are_preserved(
    validator,
    requirement,
):
    query_requirement = replace(
        requirement,
        endpoint="/checkout?mode=test",
    )

    result = validator.validate(
        query_requirement
    )

    assert result.status == ValidationStatus.ELIGIBLE

    assert result.resolved_url == (
        f"{LAB_URL}/checkout?mode=test"
    )


def test_root_endpoint_is_supported(
    validator,
    requirement,
):
    root_requirement = replace(
        requirement,
        endpoint="/",
    )

    result = validator.validate(
        root_requirement
    )

    assert result.status == ValidationStatus.ELIGIBLE
    assert result.resolved_url == f"{LAB_URL}/"


def test_scope_rejection_is_handled(
    validator,
    requirement,
):
    with patch.object(
        validator.scope,
        "is_allowed",
        return_value=False,
    ):
        result = validator.validate(
            requirement
        )

    assert result.status == ValidationStatus.INVALID
    assert result.eligible_for_automation is False
    assert result.resolved_url == ""


def test_invalid_endpoint_takes_priority_over_manual_review(
    validator,
    requirement,
):
    manual_requirement = replace(
        requirement,
        manual_review_required=True,
        endpoint="/checkout#payment",
    )

    result = validator.validate(
        manual_requirement
    )

    assert result.status == ValidationStatus.INVALID


def test_empty_catalog_is_insufficient_context(
    validator,
):
    catalog = RequirementCatalog()

    results = validator.validate_catalog(
        catalog
    )

    assert len(results) == 1

    assert results[0].status == (
        ValidationStatus.INSUFFICIENT_CONTEXT
    )

    assert results[0].requirement_id == "CATALOG"


def test_catalog_with_single_requirement(
    validator,
    requirement,
):
    catalog = RequirementCatalog()
    catalog.add(requirement)

    results = validator.validate_catalog(
        catalog
    )

    assert len(results) == 1

    assert results[0].status == (
        ValidationStatus.ELIGIBLE
    )


def test_catalog_with_mixed_requirements(
    validator,
    requirement,
):
    catalog = RequirementCatalog()

    manual_requirement = replace(
        requirement,
        requirement_id="A06-BL-002",
        manual_review_required=True,
    )

    incomplete_requirement = replace(
        requirement,
        requirement_id="A06-BL-003",
        endpoint="",
    )

    catalog.add(requirement)
    catalog.add(manual_requirement)
    catalog.add(incomplete_requirement)

    results = validator.validate_catalog(
        catalog
    )

    assert len(results) == 3

    assert [result.status for result in results] == [
        ValidationStatus.ELIGIBLE,
        ValidationStatus.MANUAL_REVIEW,
        ValidationStatus.INSUFFICIENT_CONTEXT,
    ]


def test_invalid_catalog_is_rejected(
    validator,
):
    with pytest.raises(TypeError):
        validator.validate_catalog("invalid")


def test_validation_does_not_modify_requirement(
    validator,
    requirement,
):
    original = replace(requirement)

    validator.validate(requirement)

    assert requirement == original


def test_validation_does_not_modify_catalog(
    validator,
    requirement,
):
    catalog = RequirementCatalog()
    catalog.add(requirement)

    original = catalog.get_all()

    validator.validate_catalog(catalog)

    assert catalog.get_all() == original
    assert len(catalog) == 1


def test_validation_result_is_immutable(
    validator,
    requirement,
):
    result = validator.validate(requirement)

    with pytest.raises(FrozenInstanceError):
        result.reason = "Changed reason"


@pytest.mark.parametrize(
    "status",
    [
        ValidationStatus.MANUAL_REVIEW,
        ValidationStatus.INSUFFICIENT_CONTEXT,
        ValidationStatus.INVALID,
    ],
)
def test_noneligible_statuses(status):
    result = RequirementValidationResult(
        requirement_id="A06-001",
        status=status,
        reason="Example validation result.",
    )

    assert result.eligible_for_automation is False


@pytest.mark.parametrize(
    "category",
    list(RequirementCategory),
)
def test_all_requirement_categories_are_supported(
    validator,
    requirement,
    category,
):
    categorized_requirement = replace(
        requirement,
        category=category,
    )

    result = validator.validate(
        categorized_requirement
    )

    assert result.status == ValidationStatus.ELIGIBLE


def test_validation_does_not_send_http_requests(
    validator,
    requirement,
):
    with patch(
        "requests.sessions.Session.request"
    ) as mock_request:

        validator.validate(requirement)

        mock_request.assert_not_called()
