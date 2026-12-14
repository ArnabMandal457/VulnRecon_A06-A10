
from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from core.request_policy import (
    RequestPolicy,
    RequestBudget,
    RequestBudgetExceededError,
    ResponseTooLargeError,
)


def test_default_policy():
    policy = RequestPolicy()

    assert policy.max_requests == 100
    assert policy.min_interval == 0.5
    assert policy.max_response_bytes == 1048576


def test_custom_policy():
    policy = RequestPolicy(
        max_requests=10,
        min_interval=1.0,
        max_response_bytes=2048,
    )

    assert policy.max_requests == 10
    assert policy.min_interval == 1.0
    assert policy.max_response_bytes == 2048


@pytest.mark.parametrize(
    "value",
    [0, -1, 1.5, True],
)
def test_invalid_max_requests(value):
    with pytest.raises(ValueError):
        RequestPolicy(max_requests=value)


@pytest.mark.parametrize(
    "value",
    [-1, float("inf"), float("nan"), True],
)
def test_invalid_min_interval(value):
    with pytest.raises(ValueError):
        RequestPolicy(min_interval=value)


@pytest.mark.parametrize(
    "value",
    [0, -1, 1.5, True],
)
def test_invalid_response_limit(value):
    with pytest.raises(ValueError):
        RequestPolicy(max_response_bytes=value)


def test_policy_is_immutable():
    policy = RequestPolicy()

    with pytest.raises(FrozenInstanceError):
        policy.max_requests = 200


def test_initial_request_budget():
    budget = RequestBudget(
        RequestPolicy(max_requests=5)
    )

    assert budget.requests_used == 0
    assert budget.remaining_requests == 5


def test_request_budget_decreases():
    budget = RequestBudget(
        RequestPolicy(
            max_requests=5,
            min_interval=0,
        )
    )

    budget.acquire()

    assert budget.requests_used == 1
    assert budget.remaining_requests == 4


def test_request_budget_exhaustion():
    budget = RequestBudget(
        RequestPolicy(
            max_requests=2,
            min_interval=0,
        )
    )

    budget.acquire()
    budget.acquire()

    with pytest.raises(
        RequestBudgetExceededError
    ):
        budget.acquire()

    assert budget.requests_used == 2
    assert budget.remaining_requests == 0


def test_response_within_limit():
    budget = RequestBudget(
        RequestPolicy(max_response_bytes=1024)
    )

    assert budget.validate_response_size(512) is None


def test_response_exactly_at_limit():
    budget = RequestBudget(
        RequestPolicy(max_response_bytes=1024)
    )

    assert budget.validate_response_size(1024) is None


def test_response_above_limit():
    budget = RequestBudget(
        RequestPolicy(max_response_bytes=1024)
    )

    with pytest.raises(ResponseTooLargeError):
        budget.validate_response_size(1025)


@pytest.mark.parametrize(
    "value",
    [-1, 1.5, True],
)
def test_invalid_response_size(value):
    budget = RequestBudget(RequestPolicy())

    with pytest.raises(ValueError):
        budget.validate_response_size(value)


def test_first_request_does_not_wait():
    budget = RequestBudget(
        RequestPolicy(min_interval=1.0)
    )

    with patch(
        "core.request_policy.time.sleep"
    ) as mock_sleep:

        budget.acquire()

        mock_sleep.assert_not_called()


def test_request_interval_is_enforced():
    budget = RequestBudget(
        RequestPolicy(min_interval=1.0)
    )

    with patch(
        "core.request_policy.time.monotonic",
        side_effect=[0.0, 0.0, 0.25, 1.0],
    ):
        with patch(
            "core.request_policy.time.sleep"
        ) as mock_sleep:

            budget.acquire()
            budget.acquire()

            mock_sleep.assert_called_once_with(0.75)


def test_no_wait_when_interval_has_elapsed():
    budget = RequestBudget(
        RequestPolicy(min_interval=1.0)
    )

    with patch(
        "core.request_policy.time.monotonic",
        side_effect=[0.0, 0.0, 2.0, 2.0],
    ):
        with patch(
            "core.request_policy.time.sleep"
        ) as mock_sleep:

            budget.acquire()
            budget.acquire()

            mock_sleep.assert_not_called()


def test_separate_budgets_are_isolated():
    policy = RequestPolicy(
        max_requests=5,
        min_interval=0,
    )

    first_budget = RequestBudget(policy)
    second_budget = RequestBudget(policy)

    first_budget.acquire()

    assert first_budget.requests_used == 1
    assert second_budget.requests_used == 0
    assert second_budget.remaining_requests == 5
