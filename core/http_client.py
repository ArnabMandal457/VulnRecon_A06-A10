
import math
from urllib.parse import urlsplit

import requests

from core.scope import ScanScope
from core.request_policy import (
    RequestPolicy,
    RequestBudget,
)


class HTTPClientError(RuntimeError):
    """Raised when an HTTP request fails."""


class NoRedirectSession(requests.Session):
    """
    Prevent automatic redirect processing,
    including preparation of the next request.
    """

    def resolve_redirects(self, *args, **kwargs):
        return iter(())


class HTTPClient:
    """
    Shared HTTP client with request safety controls.

    Restricted to authorized local lab targets.
    """

    ALLOWED_METHODS = frozenset({"GET", "HEAD"})
    LAB_HOSTS = frozenset({"127.0.0.1", "::1"})

    def __init__(
        self,
        scope: ScanScope,
        timeout: float = 10.0,
        *,
        authorized: bool = False,
        policy: RequestPolicy | None = None,
    ):
        if authorized is not True:
            raise PermissionError(
                "Explicit scan authorization is required."
            )

        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError(
                "Timeout must be a positive finite number."
            )

        hostname = urlsplit(
            scope.target.base_url
        ).hostname

        if hostname not in self.LAB_HOSTS:
            raise PermissionError(
                "Initial HTTP client supports local "
                "lab targets only."
            )

        if (
            policy is not None
            and not isinstance(policy, RequestPolicy)
        ):
            raise TypeError(
                "Policy must be a RequestPolicy object."
            )

        self.scope = scope
        self.timeout = timeout
        self._closed = False

        self.policy = (
            policy if policy is not None
            else RequestPolicy()
        )

        self._budget = RequestBudget(self.policy)

        self._session = NoRedirectSession()
        self._session.trust_env = False

        self._session.headers.update({
            "User-Agent": "VulnRecon/0.1",
            "Accept-Encoding": "identity",
        })

    @property
    def requests_used(self) -> int:
        return self._budget.requests_used

    @property
    def remaining_requests(self) -> int:
        return self._budget.remaining_requests

    def _read_response(
        self,
        response: requests.Response,
    ) -> requests.Response:
        """
        Read the response incrementally and enforce
        the configured response body size limit.
        """

        try:
            encoding = response.headers.get(
                "Content-Encoding", ""
            )

            if (
                encoding
                and encoding.lower().strip() != "identity"
            ):
                raise HTTPClientError(
                    "Compressed responses are not supported."
                )

            body = bytearray()

            for chunk in response.iter_content(
                chunk_size=8192
            ):
                if not chunk:
                    continue

                new_size = len(body) + len(chunk)

                self._budget.validate_response_size(
                    new_size
                )

                body.extend(chunk)

            response._content = bytes(body)
            response._content_consumed = True

            return response

        finally:
            response.close()

    def request(
        self,
        method: str,
        url: str,
    ) -> requests.Response:
        """
        Send a validated and budget-controlled request.
        """

        if self._closed:
            raise HTTPClientError(
                "HTTP client is closed."
            )

        if not isinstance(method, str):
            raise ValueError(
                "HTTP method must be a string."
            )

        method = method.upper()

        if method not in self.ALLOWED_METHODS:
            raise ValueError(
                "HTTP method is not supported."
            )

        self.scope.validate(url)

        if urlsplit(url).hostname not in self.LAB_HOSTS:
            raise PermissionError(
                "Requested host is not an approved lab host."
            )

        self._budget.acquire()

        try:
            response = self._session.request(
                method=method,
                url=url,
                timeout=self.timeout,
                allow_redirects=False,
                verify=True,
                stream=True,
            )

            return self._read_response(response)

        except requests.exceptions.Timeout:
            raise HTTPClientError(
                "HTTP request timed out."
            ) from None

        except requests.exceptions.ConnectionError:
            raise HTTPClientError(
                "Unable to connect to the target "
                "or read the response."
            ) from None

        except requests.exceptions.RequestException:
            raise HTTPClientError(
                "HTTP request failed."
            ) from None

    def get(self, url: str) -> requests.Response:
        """Send a GET request."""
        return self.request("GET", url)

    def head(self, url: str) -> requests.Response:
        """Send a HEAD request."""
        return self.request("HEAD", url)

    def close(self) -> None:
        """Release HTTP session resources."""

        if not self._closed:
            self._session.close()
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(
        self,
        exc_type,
        exc_value,
        traceback,
    ):
        self.close()
