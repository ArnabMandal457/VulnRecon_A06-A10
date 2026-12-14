
import json

from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from core.models import Finding

from modules.a06_insecure_design.evaluation.metrics import (
    EvaluationMetrics,
)

from modules.a06_insecure_design.evaluation.benchmark import (
    BenchmarkReport,
    BenchmarkOutcome,
)

from modules.a06_insecure_design.evaluation.dataset import (
    DATASET_VERSION,
    run_combined_benchmark,
)

from modules.a06_insecure_design.requirements.security_requirements import (
    RequirementCategory,
)


REPORT_SCHEMA_VERSION = "1.0"

DEFAULT_OUTPUT_DIRECTORY = Path("reports") / "evaluation"

JSON_FILENAME = "a06_benchmark.json"

MARKDOWN_FILENAME = "a06_benchmark.md"


LIMITATIONS = (
    "The benchmark uses synthetic laboratory scenarios.",
    "The dataset was developed alongside the detectors "
    "and is not an independent validation dataset.",
    "The benchmark evaluates supplied observations rather "
    "than fully autonomous vulnerability discovery.",
    "Business logic observations use an in-process Flask "
    "test client instead of the production HTTP client.",
    "Rate limiting, transaction security and workflow "
    "observations use controlled offline simulations.",
    "The dataset does not cover every possible insecure "
    "design vulnerability.",
    "Mandatory-step detection is covered by dedicated tests "
    "but is not separately represented in dataset version 1.0.",
    "Potential findings require further validation.",
    "No Violation Observed does not establish application security.",
    "Not Tested indicates insufficient evidence or context.",
    "Precision, recall and accuracy are conditional on "
    "classified determinate scenarios.",
    "Synthetic laboratory results do not establish "
    "real-world vulnerability detection accuracy.",
)


class EvaluationReportGenerator:

    @staticmethod
    def serialize_metrics(
        metrics: EvaluationMetrics,
    ) -> dict:

        if not isinstance(metrics, EvaluationMetrics):

            raise TypeError(
                "Invalid evaluation metrics."
            )

        data = asdict(metrics)

        properties = (
            "classified",
            "unexpected_abstentions",
            "errors",
            "determinate_total",
            "ambiguous_total",
            "total",
            "precision",
            "recall",
            "accuracy",
            "false_positive_rate",
            "false_negative_rate",
            "coverage",
            "overall_detection_rate",
            "ambiguous_handling_rate",
            "overall_correctness",
        )

        for name in properties:

            data[name] = getattr(metrics, name)

        denominator = (
            2 * metrics.true_positives
            + metrics.false_positives
            + metrics.false_negatives
        )

        data["f1_score"] = (
            None
            if denominator == 0
            else 2 * metrics.true_positives / denominator
        )

        return data

    @staticmethod
    def serialize_finding(
        finding: Finding | None,
    ) -> dict | None:

        if finding is None:

            return None

        if not isinstance(finding, Finding):

            raise TypeError(
                "Invalid finding."
            )

        return {
            "module_id": finding.module_id,
            "title": finding.title,
            "description": finding.description,
            "severity": finding.severity.value,
            "status": finding.status.value,
            "recommendation": finding.recommendation,
            "affected_url": finding.affected_url,
            "timestamp": finding.timestamp.isoformat(),
            "evidence": [
                {
                    "description": evidence.description,
                    "source": evidence.source,
                    "observed_value": evidence.observed_value,
                }
                for evidence in finding.evidence
            ],
        }

    def serialize_outcome(
        self,
        item: BenchmarkOutcome,
    ) -> dict:

        if not isinstance(item, BenchmarkOutcome):

            raise TypeError(
                "Invalid benchmark outcome."
            )

        scenario = item.scenario

        outcome = item.outcome

        requirement = scenario.assessment.requirement

        return {
            "scenario_id": scenario.scenario_id,
            "requirement_id": requirement.requirement_id,
            "requirement_title": requirement.title,
            "category": scenario.category.value,
            "expected_behavior": requirement.expected_behavior,
            "endpoint": requirement.endpoint,
            "ground_truth": scenario.expected.value,
            "observed_status": outcome.status.value,
            "correct": item.correct,
            "reason": outcome.reason,
            "finding": self.serialize_finding(
                outcome.finding
            ),
        }

    def build_report(
        self,
        report: BenchmarkReport,
        *,
        dataset_version: str,
    ) -> dict:

        if not isinstance(report, BenchmarkReport):

            raise TypeError(
                "Invalid benchmark report."
            )

        if not isinstance(dataset_version, str):

            raise TypeError(
                "Dataset version must be a string."
            )

        if not dataset_version.strip():

            raise ValueError(
                "Dataset version cannot be empty."
            )

        outcomes = [
            self.serialize_outcome(item)
            for item in report.outcomes
        ]

        category_results = {
            category.value: self.serialize_metrics(
                report.metrics_for_category(category)
            )
            for category in RequirementCategory
        }

        return {
            "metadata": {
                "project": "VulnRecon",
                "module_id": "A06",
                "module_name": "Insecure Design",
                "report_schema_version": REPORT_SCHEMA_VERSION,
                "dataset_version": dataset_version,
                "evaluation_type": "Controlled Laboratory Benchmark",
                "generated_at": datetime.now(
                    timezone.utc
                ).isoformat(),
            },
            "summary": {
                "total_scenarios": report.total,
                "correct_classifications": report.correct_count,
                "incorrect_classifications": report.incorrect_count,
            },
            "metrics": self.serialize_metrics(
                report.metrics
            ),
            "category_results": category_results,
            "outcomes": outcomes,
            "incorrect_classifications": [
                item["scenario_id"]
                for item in outcomes
                if not item["correct"]
            ],
            "limitations": list(LIMITATIONS),
        }

    @staticmethod
    def format_percentage(value) -> str:

        if value is None:

            return "N/A"

        return f"{value:.2%}"

    @staticmethod
    def escape_markdown(value) -> str:

        text = str(value)

        text = text.replace("\r\n", "\n")
        text = text.replace("\r", "\n")

        text = text.replace("&", "&amp;")
        text = text.replace("<", "&lt;")
        text = text.replace(">", "&gt;")

        for character in (
            "\\",
            "`",
            "*",
            "_",
            "{",
            "}",
            "[",
            "]",
            "(",
            ")",
            "#",
            "+",
            "-",
            "!",
            "|",
            "~",
        ):

            text = text.replace(
                character,
                "\\" + character,
            )

        return text.replace("\n", " ")

    def render_markdown(
        self,
        data: dict,
    ) -> str:

        metadata = data["metadata"]

        summary = data["summary"]

        metrics = data["metrics"]

        escape = self.escape_markdown

        percentage = self.format_percentage

        lines = [
            "# VulnRecon A06 Evaluation Report",
            "",
            "## Benchmark Metadata",
            "",
            f"- Project: {escape(metadata['project'])}",
            f"- Module: {escape(metadata['module_id'])}",
            f"- Module name: {escape(metadata['module_name'])}",
            f"- Dataset version: {escape(metadata['dataset_version'])}",
            f"- Report schema: {escape(metadata['report_schema_version'])}",
            f"- Evaluation: {escape(metadata['evaluation_type'])}",
            f"- Generated: {escape(metadata['generated_at'])}",
            "",
            "## Executive Summary",
            "",
            "| Measurement | Result |",
            "|---|---:|",
            f"| Total scenarios | {summary['total_scenarios']} |",
            f"| Correct classifications | {summary['correct_classifications']} |",
            f"| Incorrect classifications | {summary['incorrect_classifications']} |",
            f"| Assessment errors | {metrics['errors']} |",
            "",
            "## Confusion Matrix",
            "",
            "| Ground truth | Predicted vulnerable | Predicted secure |",
            "|---|---:|---:|",
            f"| Vulnerable | {metrics['true_positives']} | {metrics['false_negatives']} |",
            f"| Secure | {metrics['false_positives']} | {metrics['true_negatives']} |",
            "",
            "## Additional Classifications",
            "",
            "| Measurement | Count |",
            "|---|---:|",
            f"| Classified determinate scenarios | {metrics['classified']} |",
            f"| Total determinate scenarios | {metrics['determinate_total']} |",
            f"| Total ambiguous scenarios | {metrics['ambiguous_total']} |",
            f"| Correct ambiguous classifications | {metrics['ambiguous_correct']} |",
            f"| Incorrect ambiguous classifications | {metrics['ambiguous_incorrect']} |",
            f"| Vulnerable abstentions | {metrics['vulnerable_abstentions']} |",
            f"| Secure abstentions | {metrics['secure_abstentions']} |",
            f"| Vulnerable errors | {metrics['vulnerable_errors']} |",
            f"| Secure errors | {metrics['secure_errors']} |",
            f"| Ambiguous errors | {metrics['ambiguous_errors']} |",
            "",
            "## Performance Metrics",
            "",
            "| Metric | Result |",
            "|---|---:|",
        ]

        metric_names = (
            ("Accuracy", "accuracy"),
            ("Precision", "precision"),
            ("Recall", "recall"),
            ("F1-score", "f1_score"),
            ("False-positive rate", "false_positive_rate"),
            ("False-negative rate", "false_negative_rate"),
            ("Determinate coverage", "coverage"),
            ("Overall detection rate", "overall_detection_rate"),
            ("Ambiguous handling rate", "ambiguous_handling_rate"),
            ("Overall correctness", "overall_correctness"),
        )

        for label, key in metric_names:

            lines.append(
                f"| {label} | {percentage(metrics[key])} |"
            )

        lines.extend([
            "",
            "## Category Results",
            "",
            "| Category | Total | TP | TN | FP | FN | "
            "Correct ambiguous | Abstentions | Errors | Correctness |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ])

        for category, result in data["category_results"].items():

            lines.append(
                f"| {escape(category)} "
                f"| {result['total']} "
                f"| {result['true_positives']} "
                f"| {result['true_negatives']} "
                f"| {result['false_positives']} "
                f"| {result['false_negatives']} "
                f"| {result['ambiguous_correct']} "
                f"| {result['unexpected_abstentions']} "
                f"| {result['errors']} "
                f"| {percentage(result['overall_correctness'])} |"
            )

        lines.extend([
            "",
            "## Individual Scenario Results",
            "",
            "| Scenario | Category | Ground truth | Observed | Correct |",
            "|---|---|---|---|---|",
        ])

        for item in data["outcomes"]:

            correctness = "Yes" if item["correct"] else "No"

            lines.append(
                f"| {escape(item['scenario_id'])} "
                f"| {escape(item['category'])} "
                f"| {escape(item['ground_truth'])} "
                f"| {escape(item['observed_status'])} "
                f"| {correctness} |"
            )

        lines.extend([
            "",
            "## Incorrect Classifications",
            "",
        ])

        incorrect = [
            item
            for item in data["outcomes"]
            if not item["correct"]
        ]

        if not incorrect:

            lines.append(
                "No incorrect classifications were observed."
            )

        else:

            for item in incorrect:

                lines.extend([
                    f"### {escape(item['scenario_id'])}",
                    "",
                    f"- Expected: {escape(item['ground_truth'])}",
                    f"- Observed: {escape(item['observed_status'])}",
                    f"- Reason: {escape(item['reason'])}",
                    "",
                ])

        lines.extend([
            "",
            "## Detailed Assessment Outcomes",
            "",
        ])

        for item in data["outcomes"]:

            lines.extend([
                f"### {escape(item['scenario_id'])}",
                "",
                f"- Requirement ID: {escape(item['requirement_id'])}",
                f"- Requirement: {escape(item['requirement_title'])}",
                f"- Expected behavior: {escape(item['expected_behavior'])}",
                f"- Endpoint: {escape(item['endpoint'])}",
                f"- Ground truth: {escape(item['ground_truth'])}",
                f"- Observed status: {escape(item['observed_status'])}",
                f"- Reason: {escape(item['reason'])}",
                "",
            ])

            finding = item["finding"]

            if finding is None:

                lines.extend([
                    "No vulnerability finding generated.",
                    "",
                ])

                continue

            lines.extend([
                f"**Finding:** {escape(finding['title'])}",
                "",
                f"- Severity: {escape(finding['severity'])}",
                f"- Status: {escape(finding['status'])}",
                f"- Affected URL: {escape(finding['affected_url'])}",
                f"- Description: {escape(finding['description'])}",
                f"- Recommendation: {escape(finding['recommendation'])}",
                "",
                "**Evidence**",
                "",
            ])

            for evidence in finding["evidence"]:

                lines.extend([
                    f"- Description: {escape(evidence['description'])}",
                    f"  - Source: {escape(evidence['source'])}",
                    f"  - Observed value: {escape(evidence['observed_value'])}",
                ])

            lines.append("")

        lines.extend([
            "",
            "## Evaluation Limitations",
            "",
        ])

        for limitation in data["limitations"]:

            lines.append(
                f"- {escape(limitation)}"
            )

        lines.append("")

        return "\n".join(lines)

    def generate(
        self,
        report: BenchmarkReport,
        output_directory: str | Path,
        *,
        dataset_version: str,
    ) -> tuple[Path, Path]:

        if not isinstance(
            output_directory,
            (str, Path),
        ):

            raise TypeError(
                "Invalid output directory."
            )

        if (
            isinstance(output_directory, str)
            and not output_directory.strip()
        ):

            raise ValueError(
                "Output directory cannot be empty."
            )

        data = self.build_report(
            report,
            dataset_version=dataset_version,
        )

        json_content = json.dumps(
            data,
            indent=4,
            ensure_ascii=False,
            allow_nan=False,
        )

        markdown_content = self.render_markdown(data)

        directory = Path(output_directory)

        directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        json_path = directory / JSON_FILENAME

        markdown_path = directory / MARKDOWN_FILENAME

        # Refuse symbolic-link destinations.
        for path in (json_path, markdown_path):

            if path.is_symlink():

                raise ValueError(
                    "Symbolic-link report destinations "
                    "are not supported."
                )

        json_path.write_text(
            json_content + "\n",
            encoding="utf-8",
        )

        markdown_path.write_text(
            markdown_content,
            encoding="utf-8",
        )

        return json_path, markdown_path


def main():

    report = run_combined_benchmark()

    generator = EvaluationReportGenerator()

    json_path, markdown_path = generator.generate(
        report,
        DEFAULT_OUTPUT_DIRECTORY,
        dataset_version=DATASET_VERSION,
    )

    print("=" * 60)
    print("VULNRECON - A06 EVALUATION REPORT GENERATION")
    print("=" * 60)

    print(f"Total scenarios: {report.total}")
    print(f"Correct classifications: {report.correct_count}")
    print(f"Incorrect classifications: {report.incorrect_count}")

    print(f"\nJSON report: {json_path.resolve()}")
    print(f"Markdown report: {markdown_path.resolve()}")

    print("\nEvaluation reports generated successfully.")

    print(
        "Synthetic laboratory results do not establish "
        "real-world vulnerability detection accuracy."
    )

    print("=" * 60)


if __name__ == "__main__":

    main()
