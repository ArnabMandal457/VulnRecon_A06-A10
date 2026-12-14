
from dataclasses import FrozenInstanceError, replace

import pytest

from core.models import Severity

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
    RequirementCatalog,
)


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
        manual_review_required=True,
    )


@pytest.fixture
def catalog():
    return RequirementCatalog()


def test_requirement_creation(requirement):
    assert requirement.requirement_id == "A06-BL-001"
    assert requirement.title == "Purchase Limit Enforcement"

    assert requirement.category == (
        RequirementCategory.BUSINESS_LOGIC
    )

    assert requirement.severity == Severity.HIGH
    assert requirement.endpoint == "/checkout"
    assert requirement.manual_review_required is True


def test_requirement_defaults():
    requirement = SecurityRequirement(
        requirement_id="A06-001",
        title="Example Requirement",
        description="Example description.",
        category=RequirementCategory.BUSINESS_LOGIC,
        expected_behavior="Example expected behaviour.",
    )

    assert requirement.severity == Severity.MEDIUM
    assert requirement.endpoint == ""
    assert requirement.manual_review_required is True


def test_requirement_categories():
    assert len(RequirementCategory) == 4


@pytest.mark.parametrize(
    "field_name",
    [
        "requirement_id",
        "title",
        "description",
        "expected_behavior",
    ],
)
@pytest.mark.parametrize(
    "value",
    ["", "   ", None],
)
def test_invalid_required_fields(
    requirement,
    field_name,
    value,
):
    with pytest.raises(ValueError):
        replace(
            requirement,
            **{field_name: value},
        )


def test_invalid_category(requirement):
    with pytest.raises(TypeError):
        replace(
            requirement,
            category="Invalid Category",
        )


def test_invalid_severity(requirement):
    with pytest.raises(TypeError):
        replace(
            requirement,
            severity="High",
        )


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://example.com",
        "//example.com",
        "checkout",
        "/check out",
        "/checkout\n",
        "/\\example.com",
    ],
)
def test_invalid_endpoint(requirement, endpoint):
    with pytest.raises(ValueError):
        replace(
            requirement,
            endpoint=endpoint,
        )


def test_invalid_endpoint_type(requirement):
    with pytest.raises(TypeError):
        replace(
            requirement,
            endpoint=None,
        )


def test_invalid_manual_review_flag(requirement):
    with pytest.raises(TypeError):
        replace(
            requirement,
            manual_review_required="yes",
        )


def test_requirement_is_immutable(requirement):
    with pytest.raises(FrozenInstanceError):
        requirement.title = "Changed title"


def test_empty_catalog(catalog):
    assert len(catalog) == 0
    assert catalog.get_all() == []


def test_add_requirement(catalog, requirement):
    catalog.add(requirement)

    assert len(catalog) == 1


def test_get_requirement(catalog, requirement):
    catalog.add(requirement)

    result = catalog.get(
        requirement.requirement_id
    )

    assert result == requirement


def test_duplicate_requirement_is_rejected(
    catalog,
    requirement,
):
    catalog.add(requirement)

    with pytest.raises(ValueError):
        catalog.add(requirement)


def test_invalid_requirement_type(catalog):
    with pytest.raises(TypeError):
        catalog.add("invalid")


def test_unknown_requirement(catalog):
    with pytest.raises(KeyError):
        catalog.get("UNKNOWN")


def test_get_all_requirements(catalog, requirement):
    second = replace(
        requirement,
        requirement_id="A06-BL-002",
    )

    catalog.add(requirement)
    catalog.add(second)

    assert catalog.get_all() == [
        requirement,
        second,
    ]


def test_filter_by_category(catalog, requirement):
    second = replace(
        requirement,
        requirement_id="A06-RL-001",
        category=RequirementCategory.RATE_LIMITING,
    )

    catalog.add(requirement)
    catalog.add(second)

    results = catalog.get_by_category(
        RequirementCategory.BUSINESS_LOGIC
    )

    assert results == [requirement]


def test_empty_category_results(catalog):
    results = catalog.get_by_category(
        RequirementCategory.TRANSACTION_SECURITY
    )

    assert results == []


def test_invalid_category_filter(catalog):
    with pytest.raises(TypeError):
        catalog.get_by_category("invalid")


def test_remove_requirement(catalog, requirement):
    catalog.add(requirement)

    catalog.remove(
        requirement.requirement_id
    )

    assert len(catalog) == 0


def test_remove_unknown_requirement(catalog):
    with pytest.raises(KeyError):
        catalog.remove("UNKNOWN")


def test_catalog_instances_are_isolated(requirement):
    first = RequirementCatalog()
    second = RequirementCatalog()

    first.add(requirement)

    assert len(first) == 1
    assert len(second) == 0


def test_returned_list_does_not_modify_catalog(
    catalog,
    requirement,
):
    catalog.add(requirement)

    requirements = catalog.get_all()
    requirements.clear()

    assert len(catalog) == 1
