
import json

from dataclasses import replace, FrozenInstanceError
from unittest.mock import patch

import pytest

from requests import Response

from core.models import (
    ScanTarget,
    FindingStatus,
    Severity,
)

from core.scope import (
    ScanScope,
    ScopeViolationError,
)

from core.http_client import (
    HTTPClient,
    HTTPClientError,
)

from core.request_policy import (
    RequestPolicy,
    RequestBudgetExceededError,
    ResponseTooLargeError,
)

from modules.a06_insecure_design.detectors.business_logic import (
    NumericBusinessRule,
    BusinessLogicStatus,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    SecurityRequirement,
    RequirementCategory,
)

from modules.a06_insecure_design.runners.business_logic_runner import (
    BusinessLogicRunner,
)


BASE_URL = "http://127.0.0.1:5000"

ENDPOINT = "/a06/business/insecure"


@pytest.fixture
def client():

    scope = ScanScope(
        ScanTarget(BASE_URL)
    )

    policy = RequestPolicy(
        max_requests=20,
        min_interval=0,
    )

    with HTTPClient(
        scope,
        authorized=True,
        policy=policy,
    ) as http_client:

        yield http_client


@pytest.fixture
def runner(client):
    return BusinessLogicRunner(client)


@pytest.fixture
def rule():
    return NumericBusinessRule(1, 5)


@pytest.fixture
def requirement():

    return SecurityRequirement(
        requirement_id="A06-BL-001",
        title="Purchase quantity limits",
        description="Enforce quantity limits.",
        category=RequirementCategory.BUSINESS_LOGIC,
        expected_behavior="Reject quantities outside 1 to 5.",
        severity=Severity.HIGH,
        endpoint=ENDPOINT,
        manual_review_required=False,
    )


def make_response(
    status=200,
    decision="Accepted",
    quantity=6,
):

    response = Response()

    response.status_code = status

    response.url = (
        f"{BASE_URL}{ENDPOINT}"
        f"?quantity={quantity}"
    )

    response.headers["Content-Type"] = (
        "application/json"
    )

    response._content = json.dumps({
        "quantity": quantity,
        "decision": decision,
    }).encode("utf-8")

    response._content_consumed = True

    return response


def test_runner_initialization(runner, client):

    assert runner.client is client
    assert runner.scope is client.scope


def test_invalid_client():

    with pytest.raises(TypeError):
        BusinessLogicRunner(None)


def test_invalid_requirement(runner, rule):

    with pytest.raises(TypeError):
        runner.assess(None, rule, 6)


def test_invalid_rule(runner, requirement):

    with pytest.raises(TypeError):
        runner.assess(requirement, None, 6)


@pytest.mark.parametrize(
    "quantity",
    [None, True, "6", 6.0],
)
def test_invalid_quantity(
    runner,
    requirement,
    rule,
    quantity,
):

    with pytest.raises(ValueError):

        runner.assess(
            requirement,
            rule,
            quantity,
        )


def test_wrong_category(
    runner,
    requirement,
    rule,
):

    updated = replace(
        requirement,
        category=RequirementCategory.RATE_LIMITING,
    )

    with pytest.raises(ValueError):

        runner.assess(updated, rule, 6)


@pytest.mark.parametrize(
    "quantity",
    [-11, 11, 100],
)
def test_quantity_safety_limits(
    runner,
    client,
    requirement,
    rule,
    quantity,
):

    with patch.object(client, "get") as mock_get:

        result = runner.assess(
            requirement,
            rule,
            quantity,
        )

        assert result.status == (
            BusinessLogicStatus.NOT_TESTED
        )

        mock_get.assert_not_called()


@pytest.mark.parametrize(
    "quantity",
    [1, 3, 5],
)
def test_allowed_quantity_not_requested(
    runner,
    client,
    requirement,
    rule,
    quantity,
):

    with patch.object(client, "get") as mock_get:

        result = runner.assess(
            requirement,
            rule,
            quantity,
        )

        assert result.status == (
            BusinessLogicStatus.NOT_TESTED
        )

        mock_get.assert_not_called()


@pytest.mark.parametrize(
    "endpoint",
    [
        "",
        "/checkout",
        "/a06/business/insecure?mode=test",
        "/a06/business/insecure#fragment",
    ],
)
def test_unapproved_endpoint(
    runner,
    client,
    requirement,
    rule,
    endpoint,
):

    updated = replace(
        requirement,
        endpoint=endpoint,
    )

    with patch.object(client, "get") as mock_get:

        result = runner.assess(
            updated,
            rule,
            6,
        )

        assert result.status == (
            BusinessLogicStatus.NOT_TESTED
        )

        mock_get.assert_not_called()


def test_manual_review_no_request(
    runner,
    client,
    requirement,
    rule,
):

    updated = replace(
        requirement,
        manual_review_required=True,
    )

    with patch.object(client, "get") as mock_get:

        result = runner.assess(
            updated,
            rule,
            6,
        )

        assert result.status == (
            BusinessLogicStatus.NOT_TESTED
        )

        mock_get.assert_not_called()


@pytest.mark.parametrize(
    "status,decision,expected",
    [
        (200, "Accepted", BusinessLogicStatus.POTENTIAL),
        (422, "Rejected", BusinessLogicStatus.NO_VIOLATION),
        (200, "Unknown", BusinessLogicStatus.NOT_TESTED),
        (500, "Accepted", BusinessLogicStatus.NOT_TESTED),
        (302, "Accepted", BusinessLogicStatus.NOT_TESTED),
        (200, "Rejected", BusinessLogicStatus.NOT_TESTED),
    ],
)
def test_assessment_outcomes(
    runner,
    client,
    requirement,
    rule,
    status,
    decision,
    expected,
):

    response = make_response(
        status=status,
        decision=decision,
    )

    with patch.object(
        client,
        "get",
        return_value=response,
    ) as mock_get:

        result = runner.assess(
            requirement,
            rule,
            6,
        )

        assert result.status == expected
        assert result.http_status == status

        mock_get.assert_called_once_with(
            f"{BASE_URL}{ENDPOINT}?quantity=6"
        )

        if expected == BusinessLogicStatus.POTENTIAL:

            assert result.finding is not None

            assert result.finding.status == (
                FindingStatus.POTENTIAL
            )

        else:

            assert result.finding is None


@pytest.mark.parametrize(
    "error",
    [
        HTTPClientError("Test communication failure"),
        RequestBudgetExceededError("Test budget failure"),
        ResponseTooLargeError("Test size failure"),
        ScopeViolationError("Test scope failure"),
    ],
)
def test_http_failure_handling(
    runner,
    client,
    requirement,
    rule,
    error,
):

    with patch.object(
        client,
        "get",
        side_effect=error,
    ):

        result = runner.assess(
            requirement,
            rule,
            6,
        )

        assert result.status == (
            BusinessLogicStatus.NOT_TESTED
        )

        assert result.finding is None
        assert result.http_status is None
        assert result.reason


def test_requirement_traceability(
    runner,
    client,
    requirement,
    rule,
):

    with patch.object(
        client,
        "get",
        return_value=make_response(),
    ):

        result = runner.assess(
            requirement,
            rule,
            6,
        )

        assert result.requirement_id == (
            requirement.requirement_id
        )

        assert result.tested_quantity == 6

        assert result.finding.module_id == "A06"

        assert result.finding.severity == Severity.HIGH


def test_result_is_immutable(
    runner,
    client,
    requirement,
    rule,
):

    with patch.object(
        client,
        "get",
        return_value=make_response(),
    ):

        result = runner.assess(
            requirement,
            rule,
            6,
        )

        with pytest.raises(FrozenInstanceError):

            result.reason = "Modified"
