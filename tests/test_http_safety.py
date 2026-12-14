
from unittest.mock import Mock, patch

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
from core.request_policy import (
    RequestPolicy,
    RequestBudgetExceededError,
    ResponseTooLargeError,
)


LAB_URL = "http://127.0.0.1:5000"


@pytest.fixture
def scope():
    return ScanScope(
        ScanTarget(LAB_URL)
    )


@pytest.fixture
def client(scope):
    policy = RequestPolicy(
        max_requests=3,
        min_interval=0,
        max_response_bytes=16,
    )

    with HTTPClient(
        scope,
        authorized=True,
        policy=policy,
    ) as http_client:
        yield http_client


def make_response(chunks):
    response = Mock(spec=requests.Response)

    response.status_code = 200
    response.headers = {}
    response.iter_content.return_value = iter(chunks)

    return response


def test_default_policy_is_applied(scope):
    with HTTPClient(
        scope,
        authorized=True,
    ) as client:

        assert client.policy == RequestPolicy()
        assert client.requests_used == 0
        assert client.remaining_requests == 100


def test_custom_policy_is_applied(client):
    assert client.policy.max_requests == 3
    assert client.policy.max_response_bytes == 16
    assert client.remaining_requests == 3


def test_invalid_policy_is_rejected(scope):
    with pytest.raises(TypeError):
        HTTPClient(
            scope,
            authorized=True,
            policy="invalid",
        )


def test_request_consumes_budget(client):
    response = make_response([b"hello"])

    with patch.object(
        client._session,
        "request",
        return_value=response,
    ):
        client.get(LAB_URL)

    assert client.requests_used == 1
    assert client.remaining_requests == 2


def test_budget_exhaustion_blocks_network(client):
    with patch.object(
        client._session,
        "request",
        side_effect=lambda **kwargs: make_response([]),
    ) as mock_request:

        for _ in range(3):
            client.get(LAB_URL)

        with pytest.raises(
            RequestBudgetExceededError
        ):
            client.get(LAB_URL)

        assert mock_request.call_count == 3

    assert client.remaining_requests == 0


def test_blocked_url_does_not_consume_budget(client):
    with patch.object(
        client._session,
        "request",
    ) as mock_request:

        with pytest.raises(ScopeViolationError):
            client.get("https://example.com")

        mock_request.assert_not_called()

    assert client.requests_used == 0


def test_blocked_method_does_not_consume_budget(client):
    with patch.object(
        client._session,
        "request",
    ) as mock_request:

        with pytest.raises(ValueError):
            client.request("POST", LAB_URL)

        mock_request.assert_not_called()

    assert client.requests_used == 0


def test_failed_request_consumes_budget(client):
    with patch.object(
        client._session,
        "request",
        side_effect=requests.exceptions.Timeout,
    ):
        with pytest.raises(HTTPClientError):
            client.get(LAB_URL)

    assert client.requests_used == 1


def test_response_within_size_limit(client):
    response = make_response([
        b"hello",
        b"world",
    ])

    with patch.object(
        client._session,
        "request",
        return_value=response,
    ):
        result = client.get(LAB_URL)

    assert result._content == b"helloworld"
    assert result._content_consumed is True

    response.close.assert_called_once()


def test_response_exactly_at_size_limit(client):
    response = make_response([
        b"a" * 8,
        b"b" * 8,
    ])

    with patch.object(
        client._session,
        "request",
        return_value=response,
    ):
        result = client.get(LAB_URL)

    assert len(result._content) == 16


def test_oversized_response_is_rejected(client):
    response = make_response([
        b"a" * 10,
        b"b" * 10,
    ])

    with patch.object(
        client._session,
        "request",
        return_value=response,
    ):
        with pytest.raises(ResponseTooLargeError):
            client.get(LAB_URL)

    response.close.assert_called_once()
    assert client.requests_used == 1


def test_empty_response_is_supported(client):
    response = make_response([])

    with patch.object(
        client._session,
        "request",
        return_value=response,
    ):
        result = client.get(LAB_URL)

    assert result._content == b""


def test_streaming_is_enabled(client):
    response = make_response([])

    with patch.object(
        client._session,
        "request",
        return_value=response,
    ) as mock_request:

        client.get(LAB_URL)

        assert (
            mock_request.call_args.kwargs["stream"]
            is True
        )


def test_rate_limit_is_connected(scope):
    policy = RequestPolicy(
        min_interval=1.0
    )

    with HTTPClient(
        scope,
        authorized=True,
        policy=policy,
    ) as client:

        with patch.object(
            client._session,
            "request",
            side_effect=lambda **kwargs: make_response([]),
        ):
            with patch(
                "core.request_policy.time.monotonic",
                side_effect=[0.0, 0.0, 0.25, 1.0],
            ):
                with patch(
                    "core.request_policy.time.sleep"
                ) as mock_sleep:

                    client.get(LAB_URL)
                    client.get(LAB_URL)

                    mock_sleep.assert_called_once_with(
                        0.75
                    )


def test_compressed_response_is_rejected(client):
    response = make_response([])
    response.headers["Content-Encoding"] = "gzip"

    with patch.object(
        client._session,
        "request",
        return_value=response,
    ):
        with pytest.raises(
            HTTPClientError,
            match="Compressed responses",
        ):
            client.get(LAB_URL)

    response.iter_content.assert_not_called()
    response.close.assert_called_once()


def test_stream_failure_closes_response(client):
    response = make_response([])

    response.iter_content.side_effect = (
        requests.exceptions.ConnectionError
    )

    with patch.object(
        client._session,
        "request",
        return_value=response,
    ):
        with pytest.raises(HTTPClientError):
            client.get(LAB_URL)

    response.close.assert_called_once()


def test_oversized_response_stops_reading(client):
    def chunks():
        yield b"a" * 10
        yield b"b" * 10

        pytest.fail(
            "Client continued reading after size limit."
        )

    response = make_response([])
    response.iter_content.return_value = chunks()

    with patch.object(
        client._session,
        "request",
        return_value=response,
    ):
        with pytest.raises(ResponseTooLargeError):
            client.get(LAB_URL)

    response.close.assert_called_once()
