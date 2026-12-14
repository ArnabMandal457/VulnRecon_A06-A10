
from threading import Thread

import pytest
from werkzeug.serving import make_server

from core.http_client import HTTPClient
from core.models import ScanTarget
from core.scope import (
    ScanScope,
    ScopeViolationError,
)
from core.request_policy import (
    RequestPolicy,
    RequestBudgetExceededError,
    ResponseTooLargeError,
)
from lab.app import create_app


@pytest.fixture(scope="module")
def lab_url():
    """
    Start a temporary local HTTP server
    for integration testing.
    """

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

    base_url = (
        f"http://127.0.0.1:{server.server_port}"
    )

    try:
        yield base_url

    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


@pytest.fixture
def client(lab_url):
    scope = ScanScope(
        ScanTarget(lab_url)
    )

    with HTTPClient(
        scope,
        authorized=True,
    ) as http_client:

        yield http_client


def test_real_get_request(client, lab_url):
    response = client.get(lab_url)

    assert response.status_code == 200

    assert response.json()["application"] == (
        "VulnRecon Test Lab"
    )


def test_real_head_request(client, lab_url):
    response = client.head(lab_url)

    assert response.status_code == 200
    assert response.content == b""


def test_health_endpoint(client, lab_url):
    response = client.get(
        f"{lab_url}/health"
    )

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_user_agent_header(client, lab_url):
    response = client.get(
        f"{lab_url}/headers"
    )

    assert response.status_code == 200

    assert response.json()["user_agent"] == (
        "VulnRecon/0.1"
    )


def test_internal_redirect_not_followed(
    client, lab_url
):
    response = client.get(
        f"{lab_url}/redirect/internal"
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "/health"
    assert response.history == []


def test_external_redirect_not_followed(
    client, lab_url
):
    response = client.get(
        f"{lab_url}/redirect/external"
    )

    assert response.status_code == 302

    assert response.headers["Location"] == (
        "https://example.com"
    )

    assert response.history == []


def test_external_redirect_destination_blocked(
    client, lab_url
):
    response = client.get(
        f"{lab_url}/redirect/external"
    )

    destination = response.headers["Location"]

    with pytest.raises(ScopeViolationError):
        client.get(destination)


def test_client_error_response(client, lab_url):
    response = client.get(
        f"{lab_url}/error/client"
    )

    assert response.status_code == 400

    assert response.json()["error"] == (
        "Simulated client error"
    )


def test_server_error_response(client, lab_url):
    response = client.get(
        f"{lab_url}/error/server"
    )

    assert response.status_code == 500

    assert response.json()["error"] == (
        "Simulated server error"
    )


def test_missing_endpoint(client, lab_url):
    response = client.get(
        f"{lab_url}/nonexistent"
    )

    assert response.status_code == 404


def test_session_persistence(client, lab_url):
    response = client.get(
        f"{lab_url}/session/set"
    )

    assert response.status_code == 200

    response = client.get(
        f"{lab_url}/session/check"
    )

    assert response.json()["lab_user"] == "test-user"


def test_new_session_is_isolated(client, lab_url):
    client.get(
        f"{lab_url}/session/set"
    )

    scope = ScanScope(
        ScanTarget(lab_url)
    )

    with HTTPClient(
        scope,
        authorized=True,
    ) as new_client:

        response = new_client.get(
            f"{lab_url}/session/check"
        )

        assert response.json()["lab_user"] is None


def test_real_response_within_limit(lab_url):
    scope = ScanScope(
        ScanTarget(lab_url)
    )

    policy = RequestPolicy(
        min_interval=0,
        max_response_bytes=64,
    )

    with HTTPClient(
        scope,
        authorized=True,
        policy=policy,
    ) as client:

        response = client.get(
            f"{lab_url}/response/small"
        )

        assert response.status_code == 200
        assert len(response.content) == 32
        assert response.text == "A" * 32


def test_real_oversized_response_is_rejected(lab_url):
    scope = ScanScope(
        ScanTarget(lab_url)
    )

    policy = RequestPolicy(
        min_interval=0,
        max_response_bytes=64,
    )

    with HTTPClient(
        scope,
        authorized=True,
        policy=policy,
    ) as client:

        with pytest.raises(ResponseTooLargeError):
            client.get(
                f"{lab_url}/response/large"
            )


def test_real_request_budget_is_enforced(lab_url):
    scope = ScanScope(
        ScanTarget(lab_url)
    )

    policy = RequestPolicy(
        max_requests=2,
        min_interval=0,
    )

    with HTTPClient(
        scope,
        authorized=True,
        policy=policy,
    ) as client:

        first = client.get(
            f"{lab_url}/health"
        )

        second = client.get(
            f"{lab_url}/health"
        )

        assert first.status_code == 200
        assert second.status_code == 200

        with pytest.raises(
            RequestBudgetExceededError
        ):
            client.get(
                f"{lab_url}/health"
            )

        assert client.requests_used == 2
        assert client.remaining_requests == 0
