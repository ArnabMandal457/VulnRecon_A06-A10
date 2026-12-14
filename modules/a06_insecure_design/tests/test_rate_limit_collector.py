
from dataclasses import replace

import pytest

from lab.rate_limit_simulator import (
    RateLimitSimulator,
    SimulationMode,
)

from modules.a06_insecure_design.collectors.rate_limit_collector import (
    RateLimitCollector,
)


URL = "http://127.0.0.1:5000/a06/rate/simulation"


@pytest.fixture
def collector():

    return RateLimitCollector()


@pytest.fixture
def records():

    simulator = RateLimitSimulator(5, 60)

    return simulator.simulate(
        SimulationMode.SECURE,
        attempts=7,
    ).records


def collect(collector, records):

    return collector.collect(
        records,
        URL,
        expected_attempts=7,
        window_seconds=60,
    )


def test_valid_collection(collector, records):

    observation = collect(collector, records)

    assert observation.attempted == 7
    assert observation.accepted == 5
    assert observation.rejected == 2
    assert observation.unknown == 0
    assert observation.elapsed_seconds == 6

    assert observation.same_identity is True
    assert observation.same_operation is True
    assert observation.complete_observation is True
    assert observation.same_policy_window is True


def test_empty_records(collector):

    with pytest.raises(ValueError):

        collect(collector, ())


def test_invalid_record_container(
    collector,
    records,
):

    with pytest.raises(TypeError):

        collect(collector, list(records))


def test_invalid_record_type(collector):

    with pytest.raises(TypeError):

        collect(collector, (None,))


def test_invalid_url_type(collector, records):

    with pytest.raises(TypeError):

        collector.collect(
            records,
            None,
            7,
            60,
        )


@pytest.mark.parametrize(
    "attempts",
    [0, -1, True, None, "7"],
)
def test_invalid_expected_attempts(
    collector,
    records,
    attempts,
):

    with pytest.raises(ValueError):

        collector.collect(
            records,
            URL,
            attempts,
            60,
        )


@pytest.mark.parametrize(
    "window",
    [0, -1, True, None, "60"],
)
def test_invalid_policy_window(
    collector,
    records,
    window,
):

    with pytest.raises(ValueError):

        collector.collect(
            records,
            URL,
            7,
            window,
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("sequence", 0),
        ("sequence", True),
        ("timestamp", -1),
        ("timestamp", True),
        ("identity", ""),
        ("identity", None),
        ("operation", ""),
        ("operation", None),
        ("window_id", -1),
        ("window_id", True),
    ],
)
def test_invalid_record_fields(
    collector,
    records,
    field,
    value,
):

    updated = (
        replace(
            records[0],
            **{field: value},
        ),
    ) + records[1:]

    with pytest.raises(ValueError):

        collect(collector, updated)


def test_invalid_decision(collector, records):

    updated = (
        replace(
            records[0],
            decision="Accepted",
        ),
    ) + records[1:]

    with pytest.raises(TypeError):

        collect(collector, updated)


def test_duplicate_sequence(collector, records):

    updated = records + (records[-1],)

    with pytest.raises(ValueError):

        collect(collector, updated)


def test_non_chronological_records(
    collector,
    records,
):

    updated = records[:-1] + (
        replace(
            records[-1],
            timestamp=0,
        ),
    )

    with pytest.raises(ValueError):

        collect(collector, updated)


def test_non_sequential_records(
    collector,
    records,
):

    updated = (
        replace(records[0], sequence=2),
        replace(records[1], sequence=1),
    ) + records[2:]

    with pytest.raises(ValueError):

        collect(collector, updated)


def test_mixed_identity(collector, records):

    updated = records[:-1] + (
        replace(
            records[-1],
            identity="another-synthetic-user",
        ),
    )

    observation = collect(collector, updated)

    assert observation.same_identity is False


def test_mixed_operation(collector, records):

    updated = records[:-1] + (
        replace(
            records[-1],
            operation="another-operation",
        ),
    )

    observation = collect(collector, updated)

    assert observation.same_operation is False


def test_missing_record(collector, records):

    updated = records[:-1]

    observation = collect(collector, updated)

    assert observation.complete_observation is False


def test_missing_middle_record(
    collector,
    records,
):

    updated = records[:2] + records[3:]

    observation = collect(collector, updated)

    assert observation.complete_observation is False


def test_inconsistent_window(
    collector,
    records,
):

    updated = records[:-1] + (
        replace(
            records[-1],
            window_id=1,
        ),
    )

    observation = collect(collector, updated)

    assert observation.same_policy_window is False


def test_multiple_windows(collector):

    records = RateLimitSimulator(5, 60).simulate(
        SimulationMode.SECURE,
        attempts=7,
        interval_seconds=10,
    ).records

    observation = collect(collector, records)

    assert observation.same_policy_window is False


def test_unknown_decisions(collector):

    records = RateLimitSimulator(5, 60).simulate(
        SimulationMode.AMBIGUOUS,
        attempts=7,
    ).records

    observation = collect(collector, records)

    assert observation.unknown == 7
    assert observation.accepted == 0
    assert observation.rejected == 0
