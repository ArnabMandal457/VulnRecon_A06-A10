
from dataclasses import dataclass

from core.models import ScanContext

from modules.a06_insecure_design.config import (
    AssessmentConfig,
    A06Config,
)

from modules.a06_insecure_design.scanner import (
    A06Scanner,
    AssessmentStatus,
    AssessmentOutcome,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
)

from modules.a06_insecure_design.evaluation.metrics import (
    GroundTruth,
    EvaluationCase,
    EvaluationMetrics,
    DetectionEvaluator,
)


@dataclass(frozen=True)
class BenchmarkScenario:

    assessment: AssessmentConfig

    expected: GroundTruth

    def __post_init__(self):

        if not isinstance(
            self.assessment,
            AssessmentConfig,
        ):
            raise TypeError(
                "Invalid benchmark assessment."
            )

        if not isinstance(
            self.expected,
            GroundTruth,
        ):
            raise TypeError(
                "Invalid benchmark ground truth."
            )

    @property
    def scenario_id(self):

        return self.assessment.assessment_id

    @property
    def category(self):

        return self.assessment.category


@dataclass(frozen=True)
class BenchmarkOutcome:

    scenario: BenchmarkScenario

    outcome: AssessmentOutcome

    @property
    def correct(self):

        expected_statuses = {
            GroundTruth.VULNERABLE:
                AssessmentStatus.POTENTIAL,

            GroundTruth.SECURE:
                AssessmentStatus.NO_VIOLATION,

            GroundTruth.AMBIGUOUS:
                AssessmentStatus.NOT_TESTED,
        }

        return (
            self.outcome.status
            == expected_statuses[self.scenario.expected]
        )

    def to_evaluation_case(self):

        return EvaluationCase(
            case_id=self.scenario.scenario_id,
            expected=self.scenario.expected,
            observed=self.outcome.status,
        )


@dataclass(frozen=True)
class BenchmarkReport:

    outcomes: tuple[BenchmarkOutcome, ...]

    @property
    def total(self):

        return len(self.outcomes)

    @property
    def correct_count(self):

        return sum(
            outcome.correct
            for outcome in self.outcomes
        )

    @property
    def incorrect_count(self):

        return self.total - self.correct_count

    @property
    def metrics(self) -> EvaluationMetrics:

        cases = tuple(
            outcome.to_evaluation_case()
            for outcome in self.outcomes
        )

        return DetectionEvaluator().evaluate(cases)

    def get_by_category(
        self,
        category: RequirementCategory,
    ):

        if not isinstance(
            category,
            RequirementCategory,
        ):
            raise TypeError(
                "Invalid requirement category."
            )

        return tuple(
            outcome
            for outcome in self.outcomes
            if outcome.scenario.category == category
        )

    def metrics_for_category(
        self,
        category: RequirementCategory,
    ) -> EvaluationMetrics:

        outcomes = self.get_by_category(category)

        cases = tuple(
            outcome.to_evaluation_case()
            for outcome in outcomes
        )

        return DetectionEvaluator().evaluate(cases)

    def get_incorrect(self):

        return tuple(
            outcome
            for outcome in self.outcomes
            if not outcome.correct
        )


class A06Benchmark:

    def run(
        self,
        context: ScanContext,
        scenarios: tuple[BenchmarkScenario, ...],
    ) -> BenchmarkReport:

        if not isinstance(
            context,
            ScanContext,
        ):
            raise TypeError(
                "Invalid scan context."
            )

        if not isinstance(scenarios, tuple):

            raise TypeError(
                "Scenarios must be supplied as a tuple."
            )

        if not scenarios:

            raise ValueError(
                "Benchmark requires at least one scenario."
            )

        for scenario in scenarios:

            if not isinstance(
                scenario,
                BenchmarkScenario,
            ):
                raise TypeError(
                    "Invalid benchmark scenario."
                )

        config = A06Config(
            assessments=tuple(
                scenario.assessment
                for scenario in scenarios
            )
        )

        scanner = A06Scanner(config)

        scanner_report = scanner.assess_all(context)

        expected_ids = {
            scenario.scenario_id
            for scenario in scenarios
        }

        actual_outcomes = {}

        for outcome in scanner_report.outcomes:

            if outcome.assessment_id in actual_outcomes:

                raise ValueError(
                    "Duplicate scanner outcome ID."
                )

            actual_outcomes[
                outcome.assessment_id
            ] = outcome

        if set(actual_outcomes) != expected_ids:

            raise ValueError(
                "Scanner outcomes do not match "
                "benchmark scenario IDs."
            )

        benchmark_outcomes = []

        for scenario in scenarios:

            outcome = actual_outcomes[
                scenario.scenario_id
            ]

            if (
                outcome.requirement_id
                != scenario.assessment.requirement_id
            ):
                raise ValueError(
                    "Outcome requirement ID mismatch."
                )

            if outcome.category != scenario.category:

                raise ValueError(
                    "Outcome category mismatch."
                )

            benchmark_outcomes.append(
                BenchmarkOutcome(
                    scenario=scenario,
                    outcome=outcome,
                )
            )

        return BenchmarkReport(
            outcomes=tuple(benchmark_outcomes)
        )
