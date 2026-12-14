
from threading import Thread

import pytest

from werkzeug.serving import make_server

from lab.app import create_app

from core.models import (
    ScanTarget,
    FindingStatus,
    Severity,
)

from core.scope import ScanScope

from core.http_client import HTTPClient

from core.request_policy import RequestPolicy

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


@pytest.fixture(scope="module")
def live_server():

    app = create_app()

    server = make_server(
        "127.0.0.1",
        0,
        app,
    )

    thread = Thread(
        target=server.serve_forever,
        daemon=True,
    )

    thread.start()

    try:

        yield (
            f"http://127.0.0.1:{server.server_port}"
        )

    finally:

        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


@pytest.fixture
def client(live_server):

    scope = ScanScope(
        ScanTarget(live_server)
    )

    policy = RequestPolicy(
        max_requests=20,
        min_interval=0,
        max_response_bytes=65536,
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


def make_requirement(endpoint):

    return SecurityRequirement(
        requirement_id=f"A06-BL-{endpoint.upper()}",
        title="Purchase quantity limits",
        description="Enforce numeric purchase limits.",
        category=RequirementCategory.BUSINESS_LOGIC,
        expected_behavior="Reject quantities outside 1 to 5.",
        severity=Severity.HIGH,
        endpoint=f"/a06/business/{endpoint}",
        manual_review_required=False,
    )


@pytest.mark.parametrize(
    "quantity",
    [-1, 0, 6, 10],
)
def test_secure_application(
    runner,
    rule,
    quantity,
):

    result = runner.assess(
        make_requirement("secure"),
        rule,
        quantity,
    )

    assert result.status == (
        BusinessLogicStatus.NO_VIOLATION
    )

    assert result.http_status == 422
    assert result.finding is None


@pytest.mark.parametrize(
    "quantity",
    [-1, 0, 6, 10],
)
def test_insecure_application(
    runner,
    rule,
    quantity,
):

    result = runner.assess(
        make_requirement("insecure"),
        rule,
        quantity,
    )

    assert result.status == (
        BusinessLogicStatus.POTENTIAL
    )

    assert result.http_status == 200
    assert result.finding is not None

    assert result.finding.status == (
        FindingStatus.POTENTIAL
    )

    assert result.finding.module_id == "A06"

    assert result.finding.severity == Severity.HIGH


@pytest.mark.parametrize(
    "quantity",
    [0, 6],
)
def test_ambiguous_application(
    runner,
    rule,
    quantity,
):

    result = runner.assess(
        make_requirement("ambiguous"),
        rule,
        quantity,
    )

    assert result.status == (
        BusinessLogicStatus.NOT_TESTED
    )

    assert result.http_status == 200
    assert result.finding is None


@pytest.mark.parametrize(
    "quantity",
    [1, 3, 5],
)
def test_normal_quantity_skipped(
    runner,
    client,
    rule,
    quantity,
):

    before = client.requests_used

    result = runner.assess(
        make_requirement("secure"),
        rule,
        quantity,
    )

    assert result.status == (
        BusinessLogicStatus.NOT_TESTED
    )

    assert client.requests_used == before


def test_evidence_traceability(
    runner,
    rule,
    live_server,
):

    requirement = make_requirement("insecure")

    result = runner.assess(
        requirement,
        rule,
        6,
    )

    finding = result.finding

    assert finding is not None

    assert requirement.requirement_id in (
        finding.description
    )

    assert finding.affected_url == (
        f"{live_server}/a06/business/insecure"
    )

    assert len(finding.evidence) == 1

    assert "value=6" in (
        finding.evidence[0].observed_value
    )


def test_request_budget_tracking(
    runner,
    client,
    rule,
):

    before = client.requests_used

    runner.assess(
        make_requirement("secure"),
        rule,
        6,
    )

    runner.assess(
        make_requirement("insecure"),
        rule,
        6,
    )

    assert client.requests_used == before + 2


def test_real_request_budget_exhaustion(
    live_server,
    rule,
):

    scope = ScanScope(
        ScanTarget(live_server)
    )

    policy = RequestPolicy(
        max_requests=1,
        min_interval=0,
    )

    with HTTPClient(
        scope,
        authorized=True,
        policy=policy,
    ) as limited_client:

        runner = BusinessLogicRunner(
            limited_client
        )

        first = runner.assess(
            make_requirement("secure"),
            rule,
            6,
        )

        second = runner.assess(
            make_requirement("insecure"),
            rule,
            6,
        )

        assert first.status == (
            BusinessLogicStatus.NO_VIOLATION
        )

        assert second.status == (
            BusinessLogicStatus.NOT_TESTED
        )

        assert second.finding is None

        assert limited_client.requests_used == 1
