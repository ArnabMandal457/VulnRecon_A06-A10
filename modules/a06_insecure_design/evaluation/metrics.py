
from dataclasses import dataclass
from enum import Enum

from modules.a06_insecure_design.scanner import (
    AssessmentStatus,
)


class GroundTruth(str, Enum):

    VULNERABLE = "Vulnerable"

    SECURE = "Secure"

    AMBIGUOUS = "Ambiguous"


@dataclass(frozen=True)
class EvaluationCase:

    case_id: str

    expected: GroundTruth

    observed: AssessmentStatus

    def __post_init__(self):

        if not isinstance(self.case_id, str):

            raise TypeError(
                "Case ID must be a string."
            )

        if not self.case_id.strip():

            raise ValueError(
                "Case ID cannot be empty."
            )

        if not isinstance(
            self.expected,
            GroundTruth,
        ):

            raise TypeError(
                "Expected must be a GroundTruth value."
            )

        if not isinstance(
            self.observed,
            AssessmentStatus,
        ):

            raise TypeError(
                "Observed must be an AssessmentStatus value."
            )


@dataclass(frozen=True)
class EvaluationMetrics:

    true_positives: int = 0

    true_negatives: int = 0

    false_positives: int = 0

    false_negatives: int = 0

    vulnerable_abstentions: int = 0

    secure_abstentions: int = 0

    ambiguous_correct: int = 0

    ambiguous_incorrect: int = 0

    vulnerable_errors: int = 0

    secure_errors: int = 0

    ambiguous_errors: int = 0

    def __post_init__(self):

        for name, value in vars(self).items():

            if type(value) is not int or value < 0:

                raise ValueError(
                    f"{name} must be a non-negative integer."
                )

    @staticmethod
    def _divide(numerator, denominator):

        if denominator == 0:

            return None

        return numerator / denominator

    @property
    def classified(self):

        return (
            self.true_positives
            + self.true_negatives
            + self.false_positives
            + self.false_negatives
        )

    @property
    def unexpected_abstentions(self):

        return (
            self.vulnerable_abstentions
            + self.secure_abstentions
        )

    @property
    def errors(self):

        return (
            self.vulnerable_errors
            + self.secure_errors
            + self.ambiguous_errors
        )

    @property
    def determinate_total(self):

        return (
            self.classified
            + self.unexpected_abstentions
            + self.vulnerable_errors
            + self.secure_errors
        )

    @property
    def ambiguous_total(self):

        return (
            self.ambiguous_correct
            + self.ambiguous_incorrect
            + self.ambiguous_errors
        )

    @property
    def total(self):

        return (
            self.determinate_total
            + self.ambiguous_total
        )

    @property
    def precision(self):

        return self._divide(
            self.true_positives,
            self.true_positives
            + self.false_positives,
        )

    @property
    def recall(self):

        return self._divide(
            self.true_positives,
            self.true_positives
            + self.false_negatives,
        )

    @property
    def accuracy(self):

        return self._divide(
            self.true_positives
            + self.true_negatives,
            self.classified,
        )

    @property
    def false_positive_rate(self):

        return self._divide(
            self.false_positives,
            self.false_positives
            + self.true_negatives,
        )

    @property
    def false_negative_rate(self):

        return self._divide(
            self.false_negatives,
            self.false_negatives
            + self.true_positives,
        )

    @property
    def coverage(self):

        return self._divide(
            self.classified,
            self.determinate_total,
        )

    @property
    def overall_detection_rate(self):

        return self._divide(
            self.true_positives,
            self.true_positives
            + self.false_negatives
            + self.vulnerable_abstentions
            + self.vulnerable_errors,
        )

    @property
    def ambiguous_handling_rate(self):

        return self._divide(
            self.ambiguous_correct,
            self.ambiguous_total,
        )

    @property
    def overall_correctness(self):

        return self._divide(
            self.true_positives
            + self.true_negatives
            + self.ambiguous_correct,
            self.total,
        )


class DetectionEvaluator:

    def evaluate(
        self,
        cases: tuple[EvaluationCase, ...],
    ) -> EvaluationMetrics:

        if not isinstance(cases, tuple):

            raise TypeError(
                "Cases must be supplied as a tuple."
            )

        counts = vars(
            EvaluationMetrics()
        ).copy()

        seen_ids = set()

        for case in cases:

            if not isinstance(
                case,
                EvaluationCase,
            ):

                raise TypeError(
                    "Invalid evaluation case."
                )

            if case.case_id in seen_ids:

                raise ValueError(
                    "Duplicate evaluation case ID."
                )

            seen_ids.add(case.case_id)

            expected = case.expected

            observed = case.observed

            if expected == GroundTruth.AMBIGUOUS:

                if observed == AssessmentStatus.ERROR:

                    key = "ambiguous_errors"

                elif observed == AssessmentStatus.NOT_TESTED:

                    key = "ambiguous_correct"

                else:

                    key = "ambiguous_incorrect"

            elif expected == GroundTruth.VULNERABLE:

                if observed == AssessmentStatus.POTENTIAL:

                    key = "true_positives"

                elif observed == AssessmentStatus.NO_VIOLATION:

                    key = "false_negatives"

                elif observed == AssessmentStatus.NOT_TESTED:

                    key = "vulnerable_abstentions"

                else:

                    key = "vulnerable_errors"

            else:

                if observed == AssessmentStatus.POTENTIAL:

                    key = "false_positives"

                elif observed == AssessmentStatus.NO_VIOLATION:

                    key = "true_negatives"

                elif observed == AssessmentStatus.NOT_TESTED:

                    key = "secure_abstentions"

                else:

                    key = "secure_errors"

            counts[key] += 1

        return EvaluationMetrics(
            **counts
        )
