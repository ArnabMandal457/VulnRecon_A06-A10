
import math
import time
from dataclasses import dataclass


class RequestBudgetExceededError(RuntimeError):
    """Raised when the request budget is exhausted."""


class ResponseTooLargeError(RuntimeError):
    """Raised when a response exceeds the size limit."""


@dataclass(frozen=True)
class RequestPolicy:
    """
    Configuration for safe HTTP request execution.
    """

    max_requests: int = 100
    min_interval: float = 0.5
    max_response_bytes: int = 1024 * 1024

    def __post_init__(self):
        if (
            type(self.max_requests) is not int
            or self.max_requests <= 0
        ):
            raise ValueError(
                "max_requests must be a positive integer."
            )

        if (
            isinstance(self.min_interval, bool)
            or not isinstance(
                self.min_interval, (int, float)
            )
            or not math.isfinite(self.min_interval)
            or self.min_interval < 0
        ):
            raise ValueError(
                "min_interval must be a non-negative "
                "finite number."
            )

        if (
            type(self.max_response_bytes) is not int
            or self.max_response_bytes <= 0
        ):
            raise ValueError(
                "max_response_bytes must be "
                "a positive integer."
            )


class RequestBudget:
    """
    Tracks request usage and enforces minimum
    intervals for sequential requests.
    """

    def __init__(self, policy: RequestPolicy):
        self.policy = policy
        self._requests_used = 0
        self._last_request_time: float | None = None

    @property
    def requests_used(self) -> int:
        return self._requests_used

    @property
    def remaining_requests(self) -> int:
        return (
            self.policy.max_requests
            - self._requests_used
        )

    def acquire(self) -> None:
        """
        Reserve permission for one request attempt.
        """

        if self.remaining_requests <= 0:
            raise RequestBudgetExceededError(
                "Maximum request budget reached."
            )

        current_time = time.monotonic()

        if self._last_request_time is not None:
            elapsed = (
                current_time - self._last_request_time
            )

            wait_time = (
                self.policy.min_interval - elapsed
            )

            if wait_time > 0:
                time.sleep(wait_time)

        self._last_request_time = time.monotonic()
        self._requests_used += 1

    def validate_response_size(
        self,
        size_bytes: int,
    ) -> None:
        """
        Reject response sizes above the policy limit.
        """

        if (
            type(size_bytes) is not int
            or size_bytes < 0
        ):
            raise ValueError(
                "Response size must be a "
                "non-negative integer."
            )

        if size_bytes > self.policy.max_response_bytes:
            raise ResponseTooLargeError(
                "Response exceeds the permitted size."
            )
