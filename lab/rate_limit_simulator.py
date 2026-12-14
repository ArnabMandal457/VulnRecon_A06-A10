
from dataclasses import dataclass
from enum import Enum


class OperationDecision(str, Enum):

    ACCEPTED = "Accepted"
    REJECTED = "Rejected"
    UNKNOWN = "Unknown"


class SimulationMode(str, Enum):

    SECURE = "Secure"
    INSECURE = "Insecure"
    AMBIGUOUS = "Ambiguous"


@dataclass(frozen=True)
class OperationRecord:

    sequence: int
    timestamp: int
    identity: str
    operation: str
    window_id: int
    decision: OperationDecision


@dataclass(frozen=True)
class SimulationResult:

    mode: SimulationMode
    records: tuple[OperationRecord, ...]
    expected_violation: bool | None


class RateLimitSimulator:
    """
    Deterministic offline rate limit simulation.

    No network requests, sleeping, real accounts
    or application state changes are involved.
    """

    MAX_SIMULATED_ATTEMPTS = 20

    def __init__(
        self,
        max_operations: int = 5,
        window_seconds: int = 60,
    ):

        if (
            type(max_operations) is not int
            or max_operations < 1
        ):
            raise ValueError("Invalid operation limit.")

        if (
            type(window_seconds) is not int
            or window_seconds < 1
        ):
            raise ValueError("Invalid time window.")

        self.max_operations = max_operations
        self.window_seconds = window_seconds

    def simulate(
        self,
        mode: SimulationMode,
        attempts: int = 7,
        interval_seconds: int = 1,
    ) -> SimulationResult:

        if not isinstance(mode, SimulationMode):
            raise TypeError("Invalid simulation mode.")

        if (
            type(attempts) is not int
            or not 1 <= attempts <= self.MAX_SIMULATED_ATTEMPTS
        ):
            raise ValueError("Invalid simulated attempt count.")

        if (
            type(interval_seconds) is not int
            or interval_seconds < 1
        ):
            raise ValueError("Invalid simulation interval.")

        records = []
        accepted_per_window = {}

        for index in range(attempts):

            timestamp = index * interval_seconds

            window_id = (
                timestamp // self.window_seconds
            )

            accepted = accepted_per_window.get(
                window_id,
                0,
            )

            if mode == SimulationMode.AMBIGUOUS:

                decision = OperationDecision.UNKNOWN

            elif mode == SimulationMode.INSECURE:

                decision = OperationDecision.ACCEPTED

            elif accepted < self.max_operations:

                decision = OperationDecision.ACCEPTED

            else:

                decision = OperationDecision.REJECTED

            if decision == OperationDecision.ACCEPTED:

                accepted_per_window[window_id] = (
                    accepted + 1
                )

            records.append(
                OperationRecord(
                    sequence=index + 1,
                    timestamp=timestamp,
                    identity="synthetic-user",
                    operation="synthetic-operation",
                    window_id=window_id,
                    decision=decision,
                )
            )

        if mode == SimulationMode.AMBIGUOUS:

            expected_violation = None

        else:

            expected_violation = any(
                count > self.max_operations
                for count in accepted_per_window.values()
            )

        return SimulationResult(
            mode=mode,
            records=tuple(records),
            expected_violation=expected_violation,
        )
