
import json

from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from requests import Response

from core.models import (
    FindingStatus,
    ScanTarget,
    Severity,
)

from core.scope import (
    ScanScope,
    ScopeViolationError,
)

from modules.a06_insecure_design.detectors.business_logic import (
    BusinessDecision,
    BusinessLogicObservation,
    BusinessLogicDetector,
    BusinessLogicStatus,
    NumericBusinessRule,
)

from modules.a06_insecure_design.interpreters.business_logic_response import (
    BusinessLogicResponseInterpreter,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
    SecurityRequirement,
)

from modules.a06_insecure_design.validators.evidence_validator import (
    EvidenceValidator,
)


BASE_URL = "http://127.0.0.1:5000"

ENDPOINT = f"{BASE_URL}/a06/business/insecure"

REQUEST_URL = f"{ENDPOINT}?quantity=6"


@pytest.fixture
def scope():
    return ScanScope(
        ScanTarget(BASE_URL)
    )


@pytest.fixture
def interpreter(scope):
    return BusinessLogicResponseInterpreter(scope)


@pytest.fixture
def requirement():
    return SecurityRequirement(
        requirement_id="A06-BL-001",
        title="Purchase quantity limits",
        description="Enforce purchase quantity limits.",
        category=RequirementCategory.BUSINESS_LOGIC,
        expected_behavior="Reject quantities outside 1 to 5.",
        severity=Severity.HIGH,
        endpoint="/a06/business/insecure",
        manual_review_required=False,
    )


def make_response(
    status=200,
    payload=None,
    body=None,
    url=REQUEST_URL,
    content_type="application/json",
):
    """Create an offline Requests Response object."""

    response = Response()

    response.status_code = status
    response.url = url

    response.headers["Content-Type"] = content_type

    if body is None:

        if payload is None:
            payload = {
                "quantity": 6,
                "decision": "Accepted",
            }

        body = json.dumps(payload).encode("utf-8")

    response._content = body
    response._content_consumed = True

    return response


def test_interpreter_initialization(
    interpreter,
    scope,
):
    assert interpreter.scope is scope


def test_invalid_scope():
    with pytest.raises(TypeError):
        BusinessLogicResponseInterpreter(None)


def test_request_url_construction(interpreter):
    assert interpreter.build_request_url(
        ENDPOINT,
        6,
    ) == REQUEST_URL


@pytest.mark.parametrize(
    "quantity",
    [None, True, "6", 6.0],
)
def test_invalid_tested_quantity(
    interpreter,
    quantity,
):
    with pytest.raises(ValueError):
        interpreter.build_request_url(
            ENDPOINT,
            quantity,
        )


@pytest.mark.parametrize(
    "endpoint",
    [
        f"{ENDPOINT}?mode=test",
        f"{ENDPOINT}?",
        f"{ENDPOINT}#fragment",
    ],
)
def test_endpoint_query_or_fragment_rejected(
    interpreter,
    endpoint,
):
    with pytest.raises(ValueError):
        interpreter.build_request_url(
            endpoint,
            6,
        )


def test_out_of_scope_endpoint(interpreter):
    with pytest.raises(ScopeViolationError):
        interpreter.build_request_url(
            "https://example.com/checkout",
            6,
        )


def test_non_lab_scope_is_rejected():
    scope = ScanScope(
        ScanTarget("https://example.com")
    )

    interpreter = BusinessLogicResponseInterpreter(
        scope
    )

    with pytest.raises(ValueError):
        interpreter.build_request_url(
            "https://example.com/checkout",
            6,
        )


def test_invalid_response_object(interpreter):
    with pytest.raises(TypeError):
        interpreter.interpret(
            None,
            6,
            ENDPOINT,
        )


@pytest.mark.parametrize(
    "status,decision,expected",
    [
        (200, "Accepted", BusinessDecision.ACCEPTED),
        (422, "Rejected", BusinessDecision.REJECTED),
        (200, "Unknown", BusinessDecision.UNKNOWN),
        (422, "Unknown", BusinessDecision.UNKNOWN),
        (200, "Rejected", BusinessDecision.UNKNOWN),
        (422, "Accepted", BusinessDecision.UNKNOWN),
        (200, "Unexpected", BusinessDecision.UNKNOWN),
    ],
)
def test_status_and_decision_interpretation(
    interpreter,
    status,
    decision,
    expected,
):
    response = make_response(
        status=status,
        payload={
            "quantity": 6,
            "decision": decision,
        },
    )

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == expected

    assert result.conclusive == (
        expected != BusinessDecision.UNKNOWN
    )

    assert result.reason


@pytest.mark.parametrize(
    "status",
    [201, 204, 301, 302, 400, 401, 403, 404, 429, 500],
)
def test_unsupported_status_codes(
    interpreter,
    status,
):
    response = make_response(status=status)

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == (
        BusinessDecision.UNKNOWN
    )


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not-json",
        b'{"quantity":',
        b"\xff",
        b'{"quantity":6,"decision":"Accepted",'
        b'"decision":"Rejected"}',
        b'{"quantity":6,"decision":"Accepted",'
        b'"quantity":3}',
        b'{"quantity":NaN,"decision":"Accepted"}',
    ],
)
def test_invalid_json(interpreter, body):
    response = make_response(body=body)

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == (
        BusinessDecision.UNKNOWN
    )


@pytest.mark.parametrize(
    "body",
    [
        b"[]",
        b"null",
        b"123",
        b'"Accepted"',
    ],
)
def test_non_object_json(interpreter, body):
    response = make_response(body=body)

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == (
        BusinessDecision.UNKNOWN
    )


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"decision": "Accepted"},
        {"quantity": 6},
    ],
)
def test_missing_response_fields(
    interpreter,
    payload,
):
    response = make_response(payload=payload)

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == (
        BusinessDecision.UNKNOWN
    )


@pytest.mark.parametrize(
    "quantity",
    [None, True, "6", 6.0, [], {}],
)
def test_invalid_response_quantity_type(
    interpreter,
    quantity,
):
    response = make_response(
        payload={
            "quantity": quantity,
            "decision": "Accepted",
        },
    )

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == (
        BusinessDecision.UNKNOWN
    )


@pytest.mark.parametrize(
    "quantity",
    [0, 3, 7],
)
def test_mismatched_quantity(
    interpreter,
    quantity,
):
    response = make_response(
        payload={
            "quantity": quantity,
            "decision": "Accepted",
        },
    )

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == (
        BusinessDecision.UNKNOWN
    )

    assert result.observation.value == 6


@pytest.mark.parametrize(
    "decision",
    [None, True, 123, [], {}],
)
def test_invalid_decision_type(
    interpreter,
    decision,
):
    response = make_response(
        payload={
            "quantity": 6,
            "decision": decision,
        },
    )

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == (
        BusinessDecision.UNKNOWN
    )


@pytest.mark.parametrize(
    "content_type",
    [
        "",
        "text/html",
        "text/plain",
        "application/xml",
    ],
)
def test_unsupported_content_type(
    interpreter,
    content_type,
):
    response = make_response(
        content_type=content_type
    )

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == (
        BusinessDecision.UNKNOWN
    )


def test_json_content_type_with_charset(
    interpreter,
):
    response = make_response(
        content_type="application/json; charset=utf-8"
    )

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.conclusive is True


@pytest.mark.parametrize(
    "url",
    [
        "",
        "/checkout",
        "https://example.com/checkout?quantity=6",
        f"{ENDPOINT}?quantity=3",
        f"{ENDPOINT}?quantity=6&quantity=3",
        f"{REQUEST_URL}#fragment",
        f"{BASE_URL}/different?quantity=6",
    ],
)
def test_invalid_response_url(interpreter, url):
    response = make_response(url=url)

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == (
        BusinessDecision.UNKNOWN
    )


def test_redirect_history_rejected(interpreter):
    response = make_response()

    response.history = [
        make_response(status=302)
    ]

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == (
        BusinessDecision.UNKNOWN
    )


def test_oversized_response(interpreter):
    response = make_response(
        body=b"A" * (
            interpreter.MAX_BODY_BYTES + 1
        ),
    )

    result = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    assert result.observation.decision == (
        BusinessDecision.UNKNOWN
    )


def test_observation_model_compatibility(
    interpreter,
):
    result = interpreter.interpret(
        make_response(),
        6,
        ENDPOINT,
    )

    assert isinstance(
        result.observation,
        BusinessLogicObservation,
    )

    assert result.observation.value == 6

    assert result.observation.affected_url == ENDPOINT


def test_result_is_immutable(interpreter):
    result = interpreter.interpret(
        make_response(),
        6,
        ENDPOINT,
    )

    with pytest.raises(FrozenInstanceError):
        result.reason = "Modified"


@pytest.mark.parametrize(
    "status,decision,expected",
    [
        (
            200,
            "Accepted",
            BusinessLogicStatus.POTENTIAL,
        ),
        (
            422,
            "Rejected",
            BusinessLogicStatus.NO_VIOLATION,
        ),
        (
            200,
            "Unknown",
            BusinessLogicStatus.NOT_TESTED,
        ),
    ],
)
def test_detector_integration(
    scope,
    interpreter,
    requirement,
    status,
    decision,
    expected,
):
    response = make_response(
        status=status,
        payload={
            "quantity": 6,
            "decision": decision,
        },
    )

    interpreted = interpreter.interpret(
        response,
        6,
        ENDPOINT,
    )

    detector = BusinessLogicDetector(scope)

    result = detector.assess(
        requirement,
        NumericBusinessRule(1, 5),
        interpreted.observation,
    )

    assert result.status == expected

    if expected == BusinessLogicStatus.POTENTIAL:
        assert result.finding is not None

    else:
        assert result.finding is None


def test_evidence_validator_integration(
    scope,
    interpreter,
    requirement,
):
    interpreted = interpreter.interpret(
        make_response(),
        6,
        ENDPOINT,
    )

    detector = BusinessLogicDetector(scope)

    result = detector.assess(
        requirement,
        NumericBusinessRule(1, 5),
        interpreted.observation,
    )

    validator = EvidenceValidator(scope)

    finding = validator.to_validated_finding(
        result.finding
    )

    assert finding.module_id == "A06"

    assert finding.status == FindingStatus.POTENTIAL

    assert finding.severity == Severity.HIGH


def test_interpreter_does_not_send_requests(
    interpreter,
):
    response = make_response()

    with patch(
        "requests.sessions.Session.request"
    ) as mock_request:

        interpreter.interpret(
            response,
            6,
            ENDPOINT,
        )

        mock_request.assert_not_called()
