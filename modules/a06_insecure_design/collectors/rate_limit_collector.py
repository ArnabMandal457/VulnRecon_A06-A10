
from lab.rate_limit_simulator import (
    OperationRecord,
    OperationDecision,
)

from modules.a06_insecure_design.detectors.rate_limit import (
    RateLimitObservation,
)


class RateLimitCollector:
    """
    Converts synthetic laboratory records into
    structured rate limit observations.

    This collector does not perform network requests.
    """

    def collect(
        self,
        records: tuple[OperationRecord, ...],
        affected_url: str,
        expected_attempts: int,
        window_seconds: int,
    ) -> RateLimitObservation:

        if not isinstance(records, tuple):
            raise TypeError("Records must be a tuple.")

        if not records:
            raise ValueError("Records cannot be empty.")

        if not isinstance(affected_url, str):
            raise TypeError("Invalid affected URL.")

        if (
            type(expected_attempts) is not int
            or expected_attempts < 1
        ):
            raise ValueError("Invalid expected attempt count.")

        if (
            type(window_seconds) is not int
            or window_seconds < 1
        ):
            raise ValueError("Invalid policy window.")

        for record in records:

            if not isinstance(record, OperationRecord):
                raise TypeError("Invalid operation record.")

            if (
                type(record.sequence) is not int
                or record.sequence < 1
            ):
                raise ValueError("Invalid record sequence.")

            if (
                type(record.timestamp) is not int
                or record.timestamp < 0
            ):
                raise ValueError("Invalid record timestamp.")

            if (
                not isinstance(record.identity, str)
                or not record.identity.strip()
            ):
                raise ValueError("Invalid record identity.")

            if (
                not isinstance(record.operation, str)
                or not record.operation.strip()
            ):
                raise ValueError("Invalid record operation.")

            if (
                type(record.window_id) is not int
                or record.window_id < 0
            ):
                raise ValueError("Invalid record window.")

            if not isinstance(
                record.decision,
                OperationDecision,
            ):
                raise TypeError("Invalid operation decision.")

        sequences = [
            record.sequence for record in records
        ]

        timestamps = [
            record.timestamp for record in records
        ]

        identities = {
            record.identity for record in records
        }

        operations = {
            record.operation for record in records
        }

        windows = {
            record.window_id for record in records
        }

        if len(set(sequences)) != len(sequences):
            raise ValueError("Duplicate record sequence.")

        if timestamps != sorted(timestamps):
            raise ValueError("Records are not chronological.")

        if sequences != sorted(sequences):
            raise ValueError("Records are not sequential.")

        accepted = sum(
            record.decision == OperationDecision.ACCEPTED
            for record in records
        )

        rejected = sum(
            record.decision == OperationDecision.REJECTED
            for record in records
        )

        unknown = sum(
            record.decision == OperationDecision.UNKNOWN
            for record in records
        )

        complete = (
            len(records) == expected_attempts
            and sequences == list(
                range(1, expected_attempts + 1)
            )
        )

        valid_windows = all(
            record.window_id
            == record.timestamp // window_seconds
            for record in records
        )

        return RateLimitObservation(
            attempted=len(records),
            accepted=accepted,
            rejected=rejected,
            unknown=unknown,
            elapsed_seconds=(
                timestamps[-1] - timestamps[0]
            ),
            affected_url=affected_url,
            same_identity=len(identities) == 1,
            same_operation=len(operations) == 1,
            complete_observation=complete,
            same_policy_window=(
                len(windows) == 1
                and valid_windows
            ),
        )
