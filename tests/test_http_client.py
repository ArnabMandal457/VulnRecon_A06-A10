
from unittest.mock import patch

import pytest
import requests

from core.http_client import (
    HTTPClient,
    HTTPClientError,
)
from core.models import ScanTarget
from core.scope import (
    ScanScope,
    ScopeViolationError,
)
from core.request_policy import RequestPolicy


LAB_URL = "http://127.0.0.1:5000"


@pytest.fixture
def scope():
    return ScanScope(
        ScanTarget(LAB_URL)
    )


@pytest.fixture
def client(scope):
    with HTTPClient(
        scope,
        authorized=True,
        policy=RequestPolicy(min_interval=0),
    ) as http_client:
        yield http_client


def test_client_initialization(client):
    assert client.timeout == 10.0
    assert client._session.trust_env is False

    assert (
        client._session.headers["User-Agent"]
        == "VulnRecon/0.1"
    )


def test_authorization_is_required(scope):
    with pytest.raises(PermissionError):
        HTTPClient(scope)


def test_external_target_is_rejected():
    scope = ScanScope(
        ScanTarget("https://example.com")
    )

    with pytest.raises(PermissionError):
        HTTPClient(
            scope,
            authorized=True,
        )


@pytest.mark.parametrize(
    "timeout",
    [0, -1, float("inf"), float("nan"), True],
)
def test_invalid_timeout(scope, timeout):
    with pytest.raises(ValueError):
        HTTPClient(
            scope,
            timeout=timeout,
            authorized=True,
        )


def test_successful_get_request(client):
    with patch.object(
        client._session,
        "request",
    ) as mock_request:

        mock_request.return_value.status_code = 200
        mock_request.return_value.headers = {}
        mock_request.return_value.iter_content.return_value = []

        response = client.get(LAB_URL)

        assert response.status_code == 200

        mock_request.assert_called_once_with(
            method="GET",
            url=LAB_URL,
            timeout=10.0,
            allow_redirects=False,
            verify=True,
            stream=True,
        )


def test_successful_head_request(client):
    with patch.object(
        client._session,
        "request",
    ) as mock_request:

        mock_request.return_value.status_code = 200
        mock_request.return_value.headers = {}
        mock_request.return_value.iter_content.return_value = []

        response = client.head(LAB_URL)

        assert response.status_code == 200

        assert (
            mock_request.call_args.kwargs["method"]
            == "HEAD"
        )


def test_out_of_scope_request_is_blocked(client):
    with patch.object(
        client._session,
        "request",
    ) as mock_request:

        with pytest.raises(ScopeViolationError):
            client.get("https://example.com")

        mock_request.assert_not_called()


def test_unsupported_method_is_blocked(client):
    with patch.object(
        client._session,
        "request",
    ) as mock_request:

        with pytest.raises(ValueError):
            client.request("POST", LAB_URL)

        mock_request.assert_not_called()


def test_timeout_is_handled(client):
    with patch.object(
        client._session,
        "request",
        side_effect=requests.exceptions.Timeout,
    ):
        with pytest.raises(
            HTTPClientError,
            match="timed out",
        ):
            client.get(LAB_URL)


def test_connection_error_is_handled(client):
    with patch.object(
        client._session,
        "request",
        side_effect=requests.exceptions.ConnectionError,
    ):
        with pytest.raises(
            HTTPClientError,
            match="Unable to connect",
        ):
            client.get(LAB_URL)


def test_general_request_error_is_handled(client):
    with patch.object(
        client._session,
        "request",
        side_effect=requests.exceptions.RequestException,
    ):
        with pytest.raises(
            HTTPClientError,
            match="HTTP request failed",
        ):
            client.get(LAB_URL)


def test_redirect_response_is_returned(client):
    with patch.object(
        client._session,
        "request",
    ) as mock_request:

        mock_request.return_value.status_code = 302
        mock_request.return_value.headers = {}
        mock_request.return_value.iter_content.return_value = []

        response = client.get(LAB_URL)

        assert response.status_code == 302

        assert (
            mock_request.call_args.kwargs[
                "allow_redirects"
            ] is False
        )


def test_server_error_response_is_returned(client):
    with patch.object(
        client._session,
        "request",
    ) as mock_request:

        mock_request.return_value.status_code = 500
        mock_request.return_value.headers = {}
        mock_request.return_value.iter_content.return_value = []

        response = client.get(LAB_URL)

        assert response.status_code == 500


def test_client_close(client):
    with patch.object(
        client._session,
        "close",
    ) as mock_close:

        client.close()
        client.close()

        mock_close.assert_called_once()


def test_closed_client_rejects_requests(client):
    client.close()

    with patch.object(
        client._session,
        "request",
    ) as mock_request:

        with pytest.raises(HTTPClientError):
            client.get(LAB_URL)

        mock_request.assert_not_called()


def test_context_manager_closes_session(scope):
    client = HTTPClient(
        scope,
        authorized=True,
    )

    with patch.object(
        client._session,
        "close",
    ) as mock_close:

        with client:
            assert client._closed is False

        mock_close.assert_called_once()

    assert client._closed is True
