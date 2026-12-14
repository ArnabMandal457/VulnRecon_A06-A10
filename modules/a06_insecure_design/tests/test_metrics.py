
from dataclasses import FrozenInstanceError

import pytest

from modules.a06_insecure_design.scanner import (
    AssessmentStatus,
)

from modules.a06_insecure_design.evaluation.metrics import (
    GroundTruth,
    EvaluationCase,
    EvaluationMetrics,
    DetectionEvaluator,
)


V = GroundTruth.VULNERABLE

S = GroundTruth.SECURE

A = GroundTruth.AMBIGUOUS

P = AssessmentStatus.POTENTIAL

N = AssessmentStatus.NO_VIOLATION

U = AssessmentStatus.NOT_TESTED

E = AssessmentStatus.ERROR


def evaluate(*pairs):

    cases = tuple(
        EvaluationCase(
            case_id=f"CASE-{index}",
            expected=expected,
            observed=observed,
        )
        for index, (expected, observed)
        in enumerate(pairs)
    )

    return DetectionEvaluator().evaluate(cases)


@pytest.mark.parametrize(
    "expected, observed, counter",
    [
        (V, P, "true_positives"),
        (V, N, "false_negatives"),
        (V, U, "vulnerable_abstentions"),
        (V, E, "vulnerable_errors"),

        (S, P, "false_positives"),
        (S, N, "true_negatives"),
        (S, U, "secure_abstentions"),
        (S, E, "secure_errors"),

        (A, P, "ambiguous_incorrect"),
        (A, N, "ambiguous_incorrect"),
        (A, U, "ambiguous_correct"),
        (A, E, "ambiguous_errors"),
    ],
)
def test_classification_mapping(
    expected,
    observed,
    counter,
):

    result = evaluate(
        (expected, observed)
    )

    assert getattr(result, counter) == 1

    assert sum(vars(result).values()) == 1

    assert result.total == 1


@pytest.mark.parametrize(
    "case_id",
    [None, 123, True, [], {}],
)
def test_invalid_case_id_type(case_id):

    with pytest.raises(TypeError):

        EvaluationCase(case_id, V, P)


@pytest.mark.parametrize(
    "case_id",
    ["", " ", "\t", "\n"],
)
def test_empty_case_id(case_id):

    with pytest.raises(ValueError):

        EvaluationCase(case_id, V, P)


@pytest.mark.parametrize(
    "expected",
    [None, "Vulnerable", True, 123],
)
def test_invalid_ground_truth(expected):

    with pytest.raises(TypeError):

        EvaluationCase("CASE-1", expected, P)


@pytest.mark.parametrize(
    "observed",
    [None, "Potential Violation", True, 123],
)
def test_invalid_observed_status(observed):

    with pytest.raises(TypeError):

        EvaluationCase("CASE-1", V, observed)


@pytest.mark.parametrize(
    "cases",
    [None, [], {}, "invalid", 123],
)
def test_invalid_case_container(cases):

    with pytest.raises(TypeError):

        DetectionEvaluator().evaluate(cases)


@pytest.mark.parametrize(
    "item",
    [None, "invalid", 123, {}],
)
def test_invalid_case_item(item):

    with pytest.raises(TypeError):

        DetectionEvaluator().evaluate(
            (item,)
        )


@pytest.mark.parametrize(
    "value",
    [-1, True, 1.5, None, "1"],
)
def test_invalid_metric_count(value):

    with pytest.raises(ValueError):

        EvaluationMetrics(
            true_positives=value
        )


def test_duplicate_case_ids():

    first = EvaluationCase(
        "DUPLICATE", V, P
    )

    second = EvaluationCase(
        "DUPLICATE", S, N
    )

    with pytest.raises(ValueError):

        DetectionEvaluator().evaluate(
            (first, second)
        )


def test_case_immutable():

    case = EvaluationCase(
        "CASE-1", V, P
    )

    with pytest.raises(FrozenInstanceError):

        case.expected = S


def test_metrics_immutable():

    result = EvaluationMetrics()

    with pytest.raises(FrozenInstanceError):

        result.true_positives = 10


def test_empty_evaluation():

    result = evaluate()

    assert result.total == 0

    assert result.classified == 0

    assert result.errors == 0

    assert result.precision is None

    assert result.recall is None

    assert result.accuracy is None

    assert result.coverage is None

    assert result.false_positive_rate is None

    assert result.false_negative_rate is None

    assert result.overall_detection_rate is None

    assert result.ambiguous_handling_rate is None

    assert result.overall_correctness is None


def test_perfect_classification():

    result = evaluate(
        (V, P),
        (V, P),
        (S, N),
        (S, N),
        (A, U),
    )

    assert result.true_positives == 2

    assert result.true_negatives == 2

    assert result.false_positives == 0

    assert result.false_negatives == 0

    assert result.precision == 1.0

    assert result.recall == 1.0

    assert result.accuracy == 1.0

    assert result.coverage == 1.0

    assert result.false_positive_rate == 0.0

    assert result.false_negative_rate == 0.0

    assert result.overall_detection_rate == 1.0

    assert result.ambiguous_handling_rate == 1.0

    assert result.overall_correctness == 1.0


def test_imperfect_classification():

    result = evaluate(
        (V, P),
        (V, P),
        (V, N),
        (S, P),
        (S, N),
        (S, N),
        (S, N),
    )

    assert result.true_positives == 2

    assert result.true_negatives == 3

    assert result.false_positives == 1

    assert result.false_negatives == 1

    assert result.precision == pytest.approx(2 / 3)

    assert result.recall == pytest.approx(2 / 3)

    assert result.accuracy == pytest.approx(5 / 7)

    assert result.false_positive_rate == 0.25

    assert result.false_negative_rate == pytest.approx(1 / 3)

    assert result.coverage == 1.0


def test_abstention_does_not_inflate_detection_rate():

    result = evaluate(
        (V, P),
        (V, U),
        (V, U),
        (V, U),
        (S, N),
        (S, U),
    )

    assert result.unexpected_abstentions == 4

    assert result.recall == 1.0

    assert result.accuracy == 1.0

    assert result.coverage == pytest.approx(2 / 6)

    assert result.overall_detection_rate == 0.25

    assert result.overall_correctness == pytest.approx(2 / 6)


def test_errors_are_tracked_separately():

    result = evaluate(
        (V, E),
        (S, E),
        (A, E),
    )

    assert result.errors == 3

    assert result.unexpected_abstentions == 0

    assert result.classified == 0

    assert result.coverage == 0.0

    assert result.overall_detection_rate == 0.0

    assert result.ambiguous_handling_rate == 0.0

    assert result.overall_correctness == 0.0


def test_ambiguous_cases():

    result = evaluate(
        (A, U),
        (A, U),
        (A, P),
        (A, N),
        (A, E),
    )

    assert result.ambiguous_correct == 2

    assert result.ambiguous_incorrect == 2

    assert result.ambiguous_errors == 1

    assert result.ambiguous_total == 5

    assert result.determinate_total == 0

    assert result.ambiguous_handling_rate == 0.4

    assert result.precision is None

    assert result.coverage is None


def test_all_abstentions():

    result = evaluate(
        (V, U),
        (S, U),
        (A, U),
    )

    assert result.classified == 0

    assert result.coverage == 0.0

    assert result.accuracy is None

    assert result.overall_detection_rate == 0.0

    assert result.ambiguous_handling_rate == 1.0


def test_no_positive_predictions():

    result = evaluate(
        (V, N),
        (S, N),
    )

    assert result.precision is None

    assert result.recall == 0.0

    assert result.false_negative_rate == 1.0


def test_no_actual_vulnerabilities():

    result = evaluate(
        (S, P),
        (S, N),
    )

    assert result.recall is None

    assert result.overall_detection_rate is None

    assert result.false_positive_rate == 0.5


def test_no_actual_secure_cases():

    result = evaluate(
        (V, P),
        (V, N),
    )

    assert result.false_positive_rate is None

    assert result.recall == 0.5


def test_total_accounting():

    result = evaluate(
        *(
            (expected, observed)
            for expected in GroundTruth
            for observed in AssessmentStatus
        )
    )

    assert result.total == 12

    assert result.determinate_total == 8

    assert result.ambiguous_total == 4

    assert result.classified == 4

    assert result.errors == 3

    assert result.unexpected_abstentions == 2

    assert result.coverage == 0.5

    assert result.overall_correctness == 0.25


def test_repeated_evaluations_are_independent():

    evaluator = DetectionEvaluator()

    cases = (
        EvaluationCase("CASE-1", V, P),
    )

    first = evaluator.evaluate(cases)

    second = evaluator.evaluate(cases)

    assert first == second

    assert first.true_positives == 1

    assert second.true_positives == 1


def test_evaluation_does_not_send_requests(
    monkeypatch,
):

    def blocked_request(*args, **kwargs):

        pytest.fail(
            "Evaluation attempted network access."
        )

    monkeypatch.setattr(
        "requests.sessions.Session.request",
        blocked_request,
    )

    monkeypatch.setattr(
        "socket.socket.connect",
        blocked_request,
    )

    result = evaluate(
        (V, P),
        (S, N),
        (A, U),
    )

    assert result.overall_correctness == 1.0
