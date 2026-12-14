
from flask import Flask

from core.models import ScanContext, ScanTarget, Severity
from core.scope import ScanScope

from lab.business_logic import business_logic_lab

from lab.rate_limit_simulator import (
    RateLimitSimulator,
    SimulationMode,
)

from lab.transaction_security import (
    TransactionSecurityLab,
    TransactionScenarioType,
)

from lab.workflow_validation import (
    WorkflowLabMode,
    simulate_workflow,
    LAB_ENDPOINT,
)

from modules.a06_insecure_design.config import (
    AssessmentConfig,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    SecurityRequirement,
    RequirementCategory,
)

from modules.a06_insecure_design.detectors.business_logic import (
    NumericBusinessRule,
    BusinessLogicObservation,
    BusinessDecision,
)

from modules.a06_insecure_design.detectors.rate_limit import (
    RateLimitRule,
)

from modules.a06_insecure_design.collectors.rate_limit_collector import (
    RateLimitCollector,
)

from modules.a06_insecure_design.detectors.workflow_validation import (
    WorkflowCheck,
    WorkflowRule,
)

from modules.a06_insecure_design.evaluation.metrics import (
    GroundTruth,
)

from modules.a06_insecure_design.evaluation.benchmark import (
    BenchmarkScenario,
    A06Benchmark,
    BenchmarkReport,
)


BENCHMARK_BASE_URL = "http://127.0.0.1:5000"

DATASET_VERSION = "1.0"

EXPECTED_SCENARIO_COUNT = 48


def create_benchmark_context() -> ScanContext:

    return ScanContext(
        target=ScanTarget(BENCHMARK_BASE_URL),
        scan_id="A06-COMBINED-BENCHMARK",
    )


def create_requirement(
    requirement_id,
    title,
    category,
    expected_behavior,
    endpoint,
):

    return SecurityRequirement(
        requirement_id=requirement_id,
        title=title,
        description=expected_behavior,
        category=category,
        expected_behavior=expected_behavior,
        severity=Severity.HIGH,
        endpoint=endpoint,
        manual_review_required=False,
    )


def create_business_logic_scenarios():

    app = Flask("a06_benchmark_lab")

    app.config["TESTING"] = True

    app.register_blueprint(business_logic_lab)

    rule = NumericBusinessRule(
        minimum=1,
        maximum=5,
    )

    modes = (
        ("secure", GroundTruth.SECURE),
        ("insecure", GroundTruth.VULNERABLE),
        ("ambiguous", GroundTruth.AMBIGUOUS),
    )

    scenarios = []

    with app.test_client() as client:

        for mode, expected in modes:

            endpoint = f"/a06/business/{mode}"

            requirement = create_requirement(
                requirement_id=f"A06-BENCH-BL-{mode.upper()}",
                title="Quantity restriction",
                category=RequirementCategory.BUSINESS_LOGIC,
                expected_behavior=(
                    "Quantities outside 1 to 5 "
                    "must be rejected."
                ),
                endpoint=endpoint,
            )

            for index, quantity in enumerate(
                (-1, 0, 6, 10),
                start=1,
            ):

                response = client.get(
                    endpoint,
                    query_string={"quantity": quantity},
                )

                payload = response.get_json(silent=True)

                decision = BusinessDecision.UNKNOWN

                if (
                    isinstance(payload, dict)
                    and type(payload.get("quantity")) is int
                    and payload["quantity"] == quantity
                ):

                    if (
                        response.status_code == 200
                        and payload.get("decision") == "Accepted"
                    ):

                        decision = BusinessDecision.ACCEPTED

                    elif (
                        response.status_code == 422
                        and payload.get("decision") == "Rejected"
                    ):

                        decision = BusinessDecision.REJECTED

                observation = BusinessLogicObservation(
                    value=quantity,
                    decision=decision,
                    affected_url=BENCHMARK_BASE_URL + endpoint,
                )

                assessment = AssessmentConfig(
                    assessment_id=(
                        f"BENCH-BL-{mode.upper()}-{index:02d}"
                    ),
                    requirement=requirement,
                    rule=rule,
                    observation=observation,
                )

                scenarios.append(
                    BenchmarkScenario(
                        assessment=assessment,
                        expected=expected,
                    )
                )

    return tuple(scenarios)


def create_rate_limit_scenarios():

    endpoint = "/a06/rate/simulation"

    requirement = create_requirement(
        requirement_id="A06-BENCH-RATE",
        title="Operation rate restriction",
        category=RequirementCategory.RATE_LIMITING,
        expected_behavior=(
            "No more than five operations may be "
            "accepted within one 60-second window."
        ),
        endpoint=endpoint,
    )

    rule = RateLimitRule(
        max_operations=5,
        window_seconds=60,
    )

    simulator = RateLimitSimulator(
        max_operations=5,
        window_seconds=60,
    )

    collector = RateLimitCollector()

    modes = (
        (SimulationMode.SECURE, GroundTruth.SECURE),
        (SimulationMode.INSECURE, GroundTruth.VULNERABLE),
        (SimulationMode.AMBIGUOUS, GroundTruth.AMBIGUOUS),
    )

    scenarios = []

    for mode, expected in modes:

        for index, attempts in enumerate(
            (6, 7, 8, 10),
            start=1,
        ):

            simulation = simulator.simulate(
                mode=mode,
                attempts=attempts,
                interval_seconds=1,
            )

            observation = collector.collect(
                records=simulation.records,
                affected_url=BENCHMARK_BASE_URL + endpoint,
                expected_attempts=attempts,
                window_seconds=60,
            )

            assessment = AssessmentConfig(
                assessment_id=(
                    f"BENCH-RATE-{mode.name}-{index:02d}"
                ),
                requirement=requirement,
                rule=rule,
                observation=observation,
            )

            scenarios.append(
                BenchmarkScenario(
                    assessment=assessment,
                    expected=expected,
                )
            )

    return tuple(scenarios)


def create_transaction_scenarios():

    context = create_benchmark_context()

    scope = ScanScope(context.target)

    laboratory = TransactionSecurityLab(scope)

    expected_labels = {
        TransactionScenarioType.SECURE:
            GroundTruth.SECURE,

        TransactionScenarioType.INSECURE:
            GroundTruth.VULNERABLE,

        TransactionScenarioType.AMBIGUOUS:
            GroundTruth.AMBIGUOUS,
    }

    scenarios = []

    for scenario in laboratory.get_all_scenarios():

        assessment = AssessmentConfig(
            assessment_id=f"BENCH-{scenario.scenario_id}",
            requirement=scenario.requirement,
            rule=scenario.rule,
            observation=scenario.observation,
        )

        scenarios.append(
            BenchmarkScenario(
                assessment=assessment,
                expected=expected_labels[
                    scenario.scenario_type
                ],
            )
        )

    return tuple(scenarios)


def create_workflow_scenarios():

    required_steps = (
        "Create",
        "Verify",
        "Approve",
    )

    allowed_transitions = (
        ("Draft", "Reviewed"),
        ("Reviewed", "Completed"),
    )

    checks = (
        (
            "ORDER",
            WorkflowRule(
                check=WorkflowCheck.STEP_ORDER,
                required_steps=required_steps,
            ),
            {
                "steps": ("Create", "Approve", "Verify"),
            },
            "Workflow steps must follow the required order.",
        ),

        (
            "TRANSITION",
            WorkflowRule(
                check=WorkflowCheck.STATE_TRANSITIONS,
                allowed_transitions=allowed_transitions,
            ),
            {
                "transitions": (("Draft", "Completed"),),
            },
            "Only approved state transitions are permitted.",
        ),

        (
            "REPEAT",
            WorkflowRule(
                check=WorkflowCheck.REPEATED_STEPS,
                non_repeatable_steps=("Approve",),
            ),
            {
                "steps": (
                    "Create",
                    "Verify",
                    "Approve",
                    "Approve",
                ),
            },
            "Approval must not be repeated.",
        ),

        (
            "COMPLETION",
            WorkflowRule(
                check=WorkflowCheck.COMPLETION,
                required_steps=required_steps,
            ),
            {
                "steps": ("Create", "Approve"),
                "completion_attempted": True,
            },
            "All prerequisites must be satisfied before completion.",
        ),
    )

    modes = (
        (WorkflowLabMode.SECURE, GroundTruth.SECURE),
        (WorkflowLabMode.INSECURE, GroundTruth.VULNERABLE),
        (WorkflowLabMode.AMBIGUOUS, GroundTruth.AMBIGUOUS),
    )

    scenarios = []

    for code, rule, arguments, expected_behavior in checks:

        requirement = create_requirement(
            requirement_id=f"A06-BENCH-WF-{code}",
            title=f"Workflow validation: {code}",
            category=RequirementCategory.WORKFLOW_VALIDATION,
            expected_behavior=expected_behavior,
            endpoint=LAB_ENDPOINT,
        )

        for mode, expected in modes:

            observation = simulate_workflow(
                mode,
                **arguments,
            )

            assessment = AssessmentConfig(
                assessment_id=f"BENCH-WF-{code}-{mode.name}",
                requirement=requirement,
                rule=rule,
                observation=observation,
            )

            scenarios.append(
                BenchmarkScenario(
                    assessment=assessment,
                    expected=expected,
                )
            )

    return tuple(scenarios)


def create_benchmark_dataset() -> tuple[BenchmarkScenario, ...]:

    scenarios = (
        create_business_logic_scenarios()
        + create_rate_limit_scenarios()
        + create_transaction_scenarios()
        + create_workflow_scenarios()
    )

    if len(scenarios) != EXPECTED_SCENARIO_COUNT:

        raise RuntimeError(
            "Unexpected benchmark dataset size."
        )

    scenario_ids = {
        scenario.scenario_id
        for scenario in scenarios
    }

    if len(scenario_ids) != len(scenarios):

        raise RuntimeError(
            "Duplicate benchmark scenario IDs."
        )

    return scenarios


def run_combined_benchmark() -> BenchmarkReport:

    return A06Benchmark().run(
        create_benchmark_context(),
        create_benchmark_dataset(),
    )


def format_percentage(value):

    if value is None:

        return "N/A"

    return f"{value:.2%}"


def main():

    report = run_combined_benchmark()

    metrics = report.metrics

    print("=" * 60)
    print("VULNRECON - A06 CONTROLLED LABORATORY BENCHMARK")
    print("=" * 60)

    print(f"Dataset version: {DATASET_VERSION}")
    print(f"Total scenarios: {report.total}")
    print(f"Correct classifications: {report.correct_count}")
    print(f"Incorrect classifications: {report.incorrect_count}")

    print("\nCONFUSION MATRIX COUNTS")

    print(f"True positives: {metrics.true_positives}")
    print(f"True negatives: {metrics.true_negatives}")
    print(f"False positives: {metrics.false_positives}")
    print(f"False negatives: {metrics.false_negatives}")

    print("\nADDITIONAL CLASSIFICATIONS")

    print(f"Correct ambiguous: {metrics.ambiguous_correct}")
    print(f"Incorrect ambiguous: {metrics.ambiguous_incorrect}")
    print(f"Assessment errors: {metrics.errors}")

    print("\nPERFORMANCE METRICS")

    print(f"Accuracy: {format_percentage(metrics.accuracy)}")
    print(f"Precision: {format_percentage(metrics.precision)}")
    print(f"Recall: {format_percentage(metrics.recall)}")
    print(f"Coverage: {format_percentage(metrics.coverage)}")

    print(
        "Overall correctness: "
        f"{format_percentage(metrics.overall_correctness)}"
    )

    print(
        "Overall detection rate: "
        f"{format_percentage(metrics.overall_detection_rate)}"
    )

    print("\nCATEGORY RESULTS")

    for category in RequirementCategory:

        category_metrics = report.metrics_for_category(
            category
        )

        print(f"\n{category.value}")

        print(f"  Total: {category_metrics.total}")
        print(f"  TP: {category_metrics.true_positives}")
        print(f"  TN: {category_metrics.true_negatives}")
        print(f"  FP: {category_metrics.false_positives}")
        print(f"  FN: {category_metrics.false_negatives}")

        print(
            "  Overall correctness: "
            f"{format_percentage(category_metrics.overall_correctness)}"
        )

    if report.get_incorrect():

        print("\nINCORRECT CLASSIFICATIONS")

        for item in report.get_incorrect():

            print(
                f"{item.scenario.scenario_id}: "
                f"expected={item.scenario.expected.value}; "
                f"observed={item.outcome.status.value}; "
                f"reason={item.outcome.reason}"
            )

    print("\nLIMITATION")

    print(
        "Synthetic laboratory results do not establish "
        "real-world vulnerability detection accuracy."
    )

    print("=" * 60)


if __name__ == "__main__":

    main()

