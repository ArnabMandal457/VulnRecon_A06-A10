
# VulnRecon - A06 Benchmark Evaluation Results

## 1. Document Information

| Property | Value |
|---|---|
| Project | VulnRecon |
| Module | A06: Insecure Design |
| OWASP Classification | OWASP Top 10:2025 |
| Implementation Checkpoint | 26 |
| Documentation Checkpoint | 27F |
| Dataset Version | 1.0 |
| Report Schema Version | 1.0 |
| Evaluation Type | Controlled synthetic laboratory |
| Total Benchmark Scenarios | 48 |
| Developer Regression Baseline | 1668 tests |
| Independent Evaluation | Pending |
| Real-World Accuracy | Not established |

## 2. Purpose

This document describes the evaluation methodology,
benchmark dataset, classification results, performance
metrics and research limitations of the VulnRecon
A06 Insecure Design module.

The evaluation measures whether the implemented
assessment components correctly classify controlled
security scenarios against explicitly documented
expected behavior.

The evaluation does not establish unrestricted
real-world vulnerability detection accuracy.

## 3. Evaluation Objectives

The benchmark evaluates the following objectives:

1. Correct identification of documented rule violations.
2. Correct handling of enforced security requirements.
3. Conservative handling of ambiguous observations.
4. Reduction of unsupported potential findings.
5. Correct category-specific detector selection.
6. Preservation of requirement traceability.
7. Preservation of assessment traceability.
8. Consistent classification across detector families.
9. Correct calculation of evaluation metrics.
10. Reproducible evaluation report generation.

The benchmark measures the behavior of the current
implementation within its defined laboratory scope.

## 4. Research Questions

### RQ1: Vulnerability Detection

Can the implemented detectors identify potential
violations of explicitly documented security rules
in controlled vulnerable scenarios?

### RQ2: Secure Behavior Recognition

Can the detectors distinguish enforced security
requirements from documented rule violations?

### RQ3: Ambiguous Evidence Handling

Can the detectors avoid unsupported vulnerability
classifications when observations are insufficient
or ambiguous?

### RQ4: Classification Consistency

Can the four detector families produce consistent
normalized assessment outcomes through A06Scanner?

### RQ5: Reproducibility

Can the benchmark be executed repeatedly using the
same dataset and produce consistent substantive
classification results?

### RQ6: Real-World Generalization

Can the observed laboratory results establish
performance on previously unseen real applications?

The current benchmark does not answer RQ6.

Independent datasets and application-specific
observation collection are required.

## 5. Evaluation Architecture

The evaluation subsystem is located in:

    modules/a06_insecure_design/evaluation/

Principal implementation files:

| File | Responsibility |
|---|---|
| metrics.py | Classification counts and metric calculation |
| benchmark.py | Benchmark execution and outcome matching |
| dataset.py | Controlled scenario construction |
| report_generator.py | JSON and Markdown evaluation reports |

Principal execution flow:

    Controlled laboratory components
        |
        v
    Benchmark scenarios and expected labels
        |
        v
    A06Config
        |
        v
    A06Scanner.assess_all()
        |
        v
    Observed assessment outcomes
        |
        v
    Expected and observed outcome matching
        |
        v
    DetectionEvaluator
        |
        v
    BenchmarkReport
        |
        v
    EvaluationReportGenerator
        |
        +--> JSON report
        |
        +--> Markdown report

The benchmark executes the implemented A06 scanner.

Expected classifications are used for evaluation,
not as substitutes for scanner-generated outcomes.

## 6. Evaluation Scope

The benchmark covers four detector families:

- Business Logic.
- Rate Limiting.
- Transaction Security.
- Workflow Validation.

The current implementation supports 11 security
assessment checks across these families.

The combined benchmark covers 10 distinct check
definitions because the mandatory-step workflow
check is evaluated separately.

Some checks overlap in their security objectives.

The scenario count must not be interpreted as the
number of independently discovered vulnerabilities.

## 7. Ground Truth Definition

Ground truth represents the expected classification
assigned to each controlled benchmark scenario.

### Vulnerable

The scenario represents a documented security
requirement violation.

Expected scanner outcome:

    Potential Violation

This label does not imply that the scanner has
independently confirmed real-world exploitability.

### Secure

The scenario represents enforcement of the specific
security requirement being assessed.

Expected scanner outcome:

    No Violation Observed

This label applies only to the tested condition.

It does not establish complete application security.

### Ambiguous

The scenario intentionally provides insufficient
or inconclusive evidence.

Expected scanner outcome:

    Not Tested

Ambiguous does not mean that the application has
been established as secure or vulnerable.

It represents insufficient evidence for a
conclusive assessment.

## 8. Observed Assessment Classifications

The scanner produces four normalized outcomes.

| Outcome | Meaning |
|---|---|
| Potential Violation | Evidence suggests a documented rule violation |
| No Violation Observed | The tested condition does not establish a violation |
| Not Tested | The available context is insufficient or unsuitable |
| Error | Assessment execution failed |

The A06 module does not automatically produce
Confirmed vulnerability findings.

## 9. Dataset Construction

Dataset implementation:

    modules/a06_insecure_design/evaluation/dataset.py

Dataset version:

    1.0

Expected scenario count:

    48

Principal interfaces:

    create_benchmark_context()

    create_benchmark_dataset()

    run_combined_benchmark()

Each scenario contains:

- A unique assessment identifier.
- A documented security requirement.
- A category-specific rule.
- A structured observation.
- An expected ground truth classification.

The dataset contains controlled vulnerable,
secure and ambiguous scenarios.

The expected classifications are explicitly
associated with the scenario definitions.

They are not obtained by copying the scanner's
actual classification output.

However, the scenarios were designed around the
implemented assessment rules.

The dataset is not an independently constructed
held-out evaluation dataset.

## 10. Dataset Distribution

| Category | Vulnerable | Secure | Ambiguous | Total |
|---|---:|---:|---:|---:|
| Business Logic | 4 | 4 | 4 | 12 |
| Rate Limiting | 4 | 4 | 4 | 12 |
| Transaction Security | 4 | 4 | 4 | 12 |
| Workflow Validation | 4 | 4 | 4 | 12 |
| Total | 16 | 16 | 16 | 48 |

Each detector family contributes 25 percent
of the combined benchmark scenarios.

Each ground truth class contributes one third
of the combined benchmark scenarios.

The balanced distribution is a deliberate
laboratory evaluation design.

It does not represent the prevalence of insecure
design vulnerabilities in real applications.

## 11. Business Logic Evaluation

Implementation:

    detectors/business_logic.py

Supporting laboratory:

    lab/business_logic.py

### Security Requirement

A fictional application permits quantities
between 1 and 5, inclusive.

### Tested Prohibited Values

- -1
- 0
- 6
- 10

Each value is evaluated under three controlled
application behaviors.

### Vulnerable Behavior

The application accepts the prohibited quantity.

Expected classification:

    Potential Violation

### Secure Behavior

The application rejects the prohibited quantity.

Expected classification:

    No Violation Observed

### Ambiguous Behavior

The application decision cannot be established.

Expected classification:

    Not Tested

### Observation Collection

The combined benchmark uses Flask's in-process
test client to obtain laboratory responses.

It does not open network connections.

It constructs structured business logic observations
from the controlled application responses.

The combined benchmark does not execute the complete
HTTPClient, BusinessLogicRunner and
BusinessLogicResponseInterpreter pipeline.

That pipeline is tested separately through
focused unit and integration tests.

### Results

| Classification | Count |
|---|---:|
| True positives | 4 |
| True negatives | 4 |
| False positives | 0 |
| False negatives | 0 |
| Correct ambiguous outcomes | 4 |
| Total correct outcomes | 12 |

## 12. Rate Limiting Evaluation

Implementation:

    detectors/rate_limit.py

Supporting components:

    collectors/rate_limit_collector.py

    lab/rate_limit_simulator.py

### Security Requirement

A fictional operation permits a maximum of five
accepted operations within a 60-second policy window.

### Tested Operation Counts

- 6 attempts.
- 7 attempts.
- 8 attempts.
- 10 attempts.

The simulator generates controlled operation records.

The collector converts these records into structured
rate limiting observations.

### Vulnerable Behavior

Accepted operations exceed the documented limit.

Expected classification:

    Potential Violation

### Secure Behavior

Accepted operations remain within the documented limit.

Expected classification:

    No Violation Observed

### Ambiguous Behavior

Operation decisions or required context cannot
be established.

Expected classification:

    Not Tested

### Context Requirements

Conclusive observations require:

- Consistent identity.
- Consistent operation.
- Complete operation records.
- A consistent policy window.
- No unknown operation decisions.
- Sufficient attempted operations.

The simulation does not generate network traffic.

It does not perform denial-of-service testing.

### Results

| Classification | Count |
|---|---:|
| True positives | 4 |
| True negatives | 4 |
| False positives | 0 |
| False negatives | 0 |
| Correct ambiguous outcomes | 4 |
| Total correct outcomes | 12 |

## 13. Transaction Security Evaluation

Implementation:

    detectors/transaction_security.py

Supporting laboratory:

    lab/transaction_security.py

The transaction benchmark evaluates four
documented security checks.

### Check 1: Authorization

Vulnerable behavior:

An unauthorized fictional transaction completes.

Secure behavior:

The unauthorized transaction is rejected.

### Check 2: Approval

Vulnerable behavior:

A fictional transaction completes without
required approval.

Secure behavior:

The transaction is rejected.

### Check 3: Amount Integrity

Vulnerable behavior:

The processed amount differs from the documented
expected amount after submission of an incorrect
amount.

Secure behavior:

The processed amount remains consistent with the
documented expected amount.

### Check 4: Duplicate Processing

Vulnerable behavior:

An already completed fictional transaction
produces an additional completion.

Secure behavior:

The transaction completion count does not increase.

### Ambiguous Behavior

Each check includes an ambiguous scenario where
required transaction context or decisions cannot
be established.

Expected classification:

    Not Tested

### Observation Collection

Transaction observations are constructed by the
controlled transaction laboratory.

No real payments or financial transactions occur.

### Results

| Classification | Count |
|---|---:|
| True positives | 4 |
| True negatives | 4 |
| False positives | 0 |
| False negatives | 0 |
| Correct ambiguous outcomes | 4 |
| Total correct outcomes | 12 |

## 14. Workflow Validation Evaluation

Implementation:

    detectors/workflow_validation.py

Supporting laboratory:

    lab/workflow_validation.py

The combined benchmark evaluates four selected
workflow checks.

### Check 1: Step Order

Determine whether prohibited workflow ordering
is accepted.

### Check 2: State Transitions

Determine whether a disallowed state transition
is accepted.

### Check 3: Repeated Steps

Determine whether a non-repeatable workflow
operation is accepted more than once.

### Check 4: Completion Prerequisites

Determine whether a workflow completes without
its documented prerequisites.

### Example Fictional Workflow

    Create -> Verify -> Approve

### Example State Transitions

    Draft -> Reviewed -> Completed

Each selected check contains vulnerable,
secure and ambiguous behavior.

### Mandatory-Step Check

The implementation also supports mandatory-step
validation.

This check is covered by separate detector and
laboratory tests.

It is not included as a separate check in the
48-scenario combined benchmark.

### Observation Collection

Workflow observations are generated by a
controlled synthetic workflow simulator.

The simulator does not reconstruct arbitrary
real-world application workflows.

### Results

| Classification | Count |
|---|---:|
| True positives | 4 |
| True negatives | 4 |
| False positives | 0 |
| False negatives | 0 |
| Correct ambiguous outcomes | 4 |
| Total correct outcomes | 12 |

## 15. Benchmark Execution Methodology

The benchmark execution procedure is:

1. Construct the benchmark scan context.
2. Construct all controlled scenarios.
3. Associate expected classifications.
4. Validate scenario identifiers.
5. Construct A06Config.
6. Execute A06Scanner.assess_all().
7. Collect actual assessment outcomes.
8. Match outcomes using assessment identifiers.
9. Verify requirement associations.
10. Verify category associations.
11. Compare expected and observed classifications.
12. Calculate evaluation metrics.
13. Construct BenchmarkReport.
14. Generate evaluation reports when requested.

The benchmark does not directly replace detector
results with expected labels.

The shared ScanEngine integration is evaluated
through separate integration tests.

## 16. Classification Mapping

| Ground Truth | Potential | No Violation | Not Tested | Error |
|---|---|---|---|---|
| Vulnerable | TP | FN | Vulnerable abstention | Vulnerable error |
| Secure | FP | TN | Secure abstention | Secure error |
| Ambiguous | Incorrect | Incorrect | Correct ambiguous | Ambiguous error |

This mapping separates binary classification
errors from abstentions and execution errors.

### True Positive

A vulnerable scenario is classified as
Potential Violation.

### True Negative

A secure scenario is classified as
No Violation Observed.

### False Positive

A secure scenario is incorrectly classified as
Potential Violation.

### False Negative

A vulnerable scenario is incorrectly classified as
No Violation Observed.

### Unexpected Abstention

A determinate vulnerable or secure scenario is
classified as Not Tested.

### Correct Ambiguous Handling

An ambiguous scenario is classified as Not Tested.

### Assessment Error

An execution failure prevents a valid
assessment classification.

## 17. Confusion Matrix

The binary confusion matrix includes the
32 classified determinate scenarios.

| Actual Classification | Predicted Potential | Predicted No Violation |
|---|---:|---:|
| Vulnerable | 16 | 0 |
| Secure | 0 | 16 |

Therefore:

    TP = 16
    TN = 16
    FP = 0
    FN = 0

The 16 ambiguous scenarios are evaluated separately.

They are not added to the true-negative count.

## 18. Additional Classification Counts

| Classification | Count |
|---|---:|
| Vulnerable abstentions | 0 |
| Secure abstentions | 0 |
| Correct ambiguous outcomes | 16 |
| Incorrect ambiguous outcomes | 0 |
| Vulnerable errors | 0 |
| Secure errors | 0 |
| Ambiguous errors | 0 |
| Total assessment errors | 0 |

Correct ambiguous handling is not equivalent
to successful vulnerability detection.

It demonstrates conservative classification
under the supplied ambiguous conditions.

## 19. Accuracy

Accuracy measures the proportion of correct
binary classifications among classified
determinate scenarios.

Formula:

    Accuracy = (TP + TN) / (TP + TN + FP + FN)

Calculation:

    Accuracy = (16 + 16) / (16 + 16 + 0 + 0)

    Accuracy = 32 / 32

    Accuracy = 100%

This metric excludes ambiguous scenarios,
unexpected abstentions and execution errors.

## 20. Precision

Precision measures the proportion of positive
binary classifications that correspond to
vulnerable ground truth.

Formula:

    Precision = TP / (TP + FP)

Calculation:

    Precision = 16 / (16 + 0)

    Precision = 100%

This metric is conditional on classified
determinate scenarios.

Incorrect positive classifications of ambiguous
scenarios are recorded separately.

## 21. Recall

Recall measures the proportion of classified
vulnerable scenarios correctly identified.

Formula:

    Recall = TP / (TP + FN)

Calculation:

    Recall = 16 / (16 + 0)

    Recall = 100%

Unexpected vulnerable abstentions and vulnerable
execution errors are excluded from this
conditional recall calculation.

Overall detection rate accounts for those cases.

## 22. F1 Score

The F1 score combines precision and recall.

Formula:

    F1 = 2 * TP / (2 * TP + FP + FN)

Calculation:

    F1 = 32 / (32 + 0 + 0)

    F1 = 100%

The F1 score is derived by the evaluation
report generator.

It uses the classified determinate confusion
matrix counts.

## 23. False-Positive Rate

The false-positive rate measures the proportion
of classified secure scenarios incorrectly
classified as vulnerable.

Formula:

    FPR = FP / (FP + TN)

Calculation:

    FPR = 0 / (0 + 16)

    FPR = 0%

This result does not establish that the scanner
will produce zero false positives on unseen
applications.

## 24. False-Negative Rate

The false-negative rate measures the proportion
of classified vulnerable scenarios incorrectly
classified as having no observed violation.

Formula:

    FNR = FN / (FN + TP)

Calculation:

    FNR = 0 / (0 + 16)

    FNR = 0%

Unexpected vulnerable abstentions and execution
errors are tracked separately.

## 25. Determinate Benchmark Coverage

Determinate benchmark coverage measures the
proportion of determinate scenarios that receive
a binary classification.

Formula:

    Coverage = Classified / Determinate Total

Where:

    Classified = TP + TN + FP + FN

    Determinate Total =
        Classified
        + Vulnerable Abstentions
        + Secure Abstentions
        + Vulnerable Errors
        + Secure Errors

Calculation:

    Coverage = 32 / 32

    Coverage = 100%

This is the coverage value reported by the
benchmark metrics.

## 26. Scanner Assessment Coverage

Scanner assessment coverage is a separate metric.

It measures the proportion of all configured
assessments that produce a conclusive detector
classification.

Formula:

    Scanner Coverage =
        (Potential Count + No Violation Count)
        / Total Assessments

Calculation:

    Scanner Coverage = (16 + 16) / 48

    Scanner Coverage = 32 / 48

    Scanner Coverage = approximately 66.67%

The remaining 16 scenarios are deliberately
ambiguous.

Their Not Tested outcomes are correct according
to the benchmark ground truth.

### Coverage Comparison

| Metric | Result |
|---|---:|
| Determinate benchmark coverage | 100% |
| Scanner assessment coverage | 66.67% |
| Overall benchmark correctness | 100% |
| Source-code coverage | Not measured |
| Complete OWASP A06 coverage | Not established |

These measurements must not be used interchangeably.

## 27. Overall Detection Rate

Overall detection rate includes all vulnerable
scenarios in the denominator.

Formula:

    Overall Detection Rate =
        TP / (
            TP
            + FN
            + Vulnerable Abstentions
            + Vulnerable Errors
        )

Calculation:

    Overall Detection Rate = 16 / (16 + 0 + 0 + 0)

    Overall Detection Rate = 100%

This metric prevents unexpected vulnerable
abstentions and execution errors from being
excluded from the overall detection measurement.

## 28. Ambiguous Handling Rate

Formula:

    Ambiguous Handling Rate =
        Correct Ambiguous / Total Ambiguous

Calculation:

    Ambiguous Handling Rate = 16 / 16

    Ambiguous Handling Rate = 100%

The result demonstrates correct abstention on
the intentionally ambiguous benchmark scenarios.

It does not establish the underlying security
status of an ambiguous application.

## 29. Overall Correctness

Overall correctness includes correct determinate
classifications and correct ambiguous handling.

Formula:

    Overall Correctness =
        (TP + TN + Correct Ambiguous)
        / Total Scenarios

Calculation:

    Overall Correctness = (16 + 16 + 16) / 48

    Overall Correctness = 48 / 48

    Overall Correctness = 100%

This is distinct from binary classification accuracy.

## 30. Undefined Metric Handling

Some evaluation metrics become undefined when
their denominators are zero.

Examples include:

- Precision without positive classifications.
- Recall without classified vulnerable scenarios.
- False-positive rate without classified secure scenarios.
- Ambiguous handling rate without ambiguous scenarios.

The metric implementation returns None for
undefined ratios.

Reports represent unavailable percentage values
as N/A where appropriate.

An undefined metric must not be automatically
represented as 100 percent.

## 31. Consolidated Performance Results

| Metric | Result |
|---|---:|
| Total scenarios | 48 |
| Correct classifications | 48 |
| Incorrect classifications | 0 |
| True positives | 16 |
| True negatives | 16 |
| False positives | 0 |
| False negatives | 0 |
| Unexpected abstentions | 0 |
| Correct ambiguous outcomes | 16 |
| Incorrect ambiguous outcomes | 0 |
| Assessment errors | 0 |
| Accuracy | 100% |
| Precision | 100% |
| Recall | 100% |
| F1 score | 100% |
| False-positive rate | 0% |
| False-negative rate | 0% |
| Determinate coverage | 100% |
| Scanner assessment coverage | 66.67% |
| Overall detection rate | 100% |
| Ambiguous handling rate | 100% |
| Overall correctness | 100% |

All results apply to dataset version 1.0.

## 32. Category-Level Results

| Category | TP | TN | FP | FN | Correct Ambiguous | Correct / Total |
|---|---:|---:|---:|---:|---:|---:|
| Business Logic | 4 | 4 | 0 | 0 | 4 | 12/12 |
| Rate Limiting | 4 | 4 | 0 | 0 | 4 | 12/12 |
| Transaction Security | 4 | 4 | 0 | 0 | 4 | 12/12 |
| Workflow Validation | 4 | 4 | 0 | 0 | 4 | 12/12 |
| Total | 16 | 16 | 0 | 0 | 16 | 48/48 |

Each category achieved 100 percent overall
correctness on its selected scenarios.

Each category contains only 12 scenarios.

These sample sizes are insufficient for broad
real-world performance conclusions.

## 33. False-Positive Reduction Mechanisms

The current architecture reduces unsupported
potential classifications through:

### Explicit Security Requirements

Observed behavior is evaluated against documented
application security expectations.

### Requirement Validation

Missing, invalid or unsuitable requirements are
prevented from proceeding as ordinary assessments.

### Structured Observations

Category-specific observations represent the
information required by the detector.

### Context Validation

Detectors evaluate whether the supplied context
supports the documented security check.

### Evidence Validation

Potential findings require structurally relevant
supporting evidence.

### Conservative Classification

Insufficient or contradictory information is
represented as Not Tested.

### Scope Validation

Observation and requirement URLs must remain
consistent with the configured assessment scope.

### Failure Isolation

Execution failures are recorded separately
instead of being treated as secure outcomes.

These mechanisms are implemented and tested.

The current evaluation does not quantify the
individual contribution of each mechanism.

A comparative or ablation study would be required
to establish the improvement attributable to
specific validation mechanisms.

## 34. False-Positive Interpretation

The controlled benchmark produced:

    False Positives = 0

This means none of the 16 secure benchmark
scenarios were incorrectly classified as Potential.

It does not establish:

- A universal zero false-positive rate.
- Superiority over other vulnerability scanners.
- Perfect real-world vulnerability detection.
- Complete insecure design coverage.

No comparative evaluation against other scanners
has been established by this benchmark.

## 35. Shared Engine Integration Results

The benchmark dataset has also been exercised
through the shared module registry and scan engine
using integration tests.

Expected standardized ScanResult:

| Result | Count |
|---|---:|
| Potential findings | 16 |
| Informational Not Tested findings | 16 |
| Confirmed findings | 0 |
| Total findings | 32 |
| Errors | 0 |

Expected completion status:

    True

The 16 No Violation Observed outcomes remain
available in the detailed assessment report.

They do not produce vulnerability findings in
the standardized ScanResult.

A completed scan does not establish that every
assessment was conclusive.

## 36. Automated Testing Results

The automated regression suite is separate from
the 48-scenario benchmark.

Latest verified developer baseline:

| Test Group | Passed |
|---|---:|
| Shared foundation | 149 |
| A06 module directory | 1312 |
| Additional laboratory and integration | 207 |
| Total project tests | 1668 |

Integration test counts:

| Integration Group | Passed |
|---|---:|
| HTTP integration | 15 |
| Business logic integration | 16 |
| A06 engine integration | 108 |
| Total integration | 139 |

The integration tests are already included
in the complete project test count.

They must not be added to 1668 again.

Latest checkpoint 27E verification:

    1668 tests collected in 0.58s

    1668 passed in 3.18s

These timings are developer-environment results.

They do not establish production scanning
performance or latency.

## 37. Evaluation-Specific Automated Tests

| Test File | Passed |
|---|---:|
| test_metrics.py | 59 |
| test_benchmark.py | 55 |
| test_dataset.py | 76 |
| test_report_generator.py | 133 |
| Total | 323 |

These tests are included within the 1312
A06 module tests.

They verify metric calculations, benchmark
execution, dataset construction and report
generation behavior.

They are not 323 independent real-world
vulnerability scenarios.

## 38. Reproduction Instructions

Execute commands from the VulnRecon project root
with the virtual environment activated.

### Step 1: Verify Dependencies

    python -m pip check

### Step 2: Run Evaluation Tests

    python -m pytest -q modules/a06_insecure_design/tests/test_metrics.py

    python -m pytest -q modules/a06_insecure_design/tests/test_benchmark.py

    python -m pytest -q modules/a06_insecure_design/tests/test_dataset.py

    python -m pytest -q modules/a06_insecure_design/tests/test_report_generator.py

### Step 3: Execute Combined Benchmark

    python -m modules.a06_insecure_design.evaluation.dataset

Expected:

    Dataset version: 1.0
    Total scenarios: 48
    Correct classifications: 48
    Incorrect classifications: 0

    True positives: 16
    True negatives: 16
    False positives: 0
    False negatives: 0

    Correct ambiguous: 16
    Incorrect ambiguous: 0
    Assessment errors: 0

### Step 4: Generate Evaluation Reports

Preserve existing reports first if historical
comparison is required.

    python -m modules.a06_insecure_design.evaluation.report_generator

### Step 5: Verify Generated Files

    Get-ChildItem .\reports\evaluation -File

### Step 6: Execute Full Regression

    python -m pytest -q

Expected:

    1668 passed

## 39. Generated Evaluation Reports

The report generator produces:

    reports/evaluation/a06_benchmark.json

    reports/evaluation/a06_benchmark.md

### JSON Report

Provides machine-readable evaluation data.

Potential uses:

- Automated result comparison.
- Future dashboard integration.
- Programmatic analysis.
- Benchmark history processing.

### Markdown Report

Provides human-readable evaluation information.

Potential uses:

- Independent tester review.
- Project documentation.
- Capstone evaluation reference.
- Technical result interpretation.

Both reports include classification summaries,
category results, individual outcomes, evidence
and evaluation limitations.

Report timestamps may change between executions.

Fixed report filenames may overwrite older reports.

## 40. Reproducibility Requirements

Independent testers should record:

- Source package identifier.
- Operating system.
- Python version.
- Installed dependency versions.
- Benchmark dataset version.
- Report schema version.
- Test collection count.
- Regression results.
- Benchmark classification counts.
- Unexpected abstentions.
- Assessment errors.
- Report generation results.

The same substantive classification results
are expected for the unchanged source baseline.

Byte-for-byte report equality is not required
because timestamps may differ.

Independent reproducibility remains pending
until a separate tester completes verification.

## 41. Threats to Evaluation Validity

### Internal Validity

The scenarios and detectors were developed
within the same project.

This creates a risk that the dataset favors
the implemented detection rules.

### External Validity

Synthetic scenarios do not capture the full
complexity of real-world applications.

The results cannot be generalized without
additional independent evaluation.

### Construct Validity

Potential Violation represents a documented
rule violation according to supplied evidence.

It does not independently establish exploitability
or business impact.

### Statistical Validity

The dataset contains only 48 scenarios.

Only 32 scenarios contribute to the binary
confusion matrix.

Repeated variations of related rules are not
necessarily independent statistical observations.

Broad statistical performance claims are
therefore unsupported.

### Observation Validity

Most benchmark observations are generated
by controlled laboratory components.

Evidence authenticity and real-world collection
quality are not comprehensively evaluated.

### Integration Validity

Local integration with the implemented shared
framework has been tested.

Integration with teammates' actual modules
remains unverified.

## 42. Research Limitations

The current evaluation has the following limitations:

1. The dataset is synthetic.
2. The dataset is not independently constructed.
3. The dataset is not a held-out test set.
4. Application security requirements are supplied.
5. Structured observations are supplied.
6. Most observation pipelines are offline simulations.
7. Business logic benchmark execution bypasses the
   complete production-style HTTP runner pipeline.
8. The benchmark does not evaluate every implemented
   workflow check separately.
9. Some security checks overlap.
10. Evidence provenance is not independently verified.
11. Real-world vulnerability prevalence is unknown.
12. External target scanning is disabled.
13. Comparative scanner performance is not measured.
14. Individual false-positive reduction contributions
    are not measured through ablation studies.
15. Source-code coverage has not been established.
16. Independent tester acceptance remains pending.
17. Production readiness is not established.

These limitations must accompany any presentation
of the benchmark results.

## 43. Future Evaluation Improvements

Recommended future evaluation activities:

- Independently constructed test scenarios.
- Previously unseen laboratory applications.
- Larger benchmark datasets.
- Additional application-specific observation adapters.
- More complex transaction and workflow models.
- Additional rate limiting policy models.
- Evidence provenance validation.
- Independent ground truth review.
- Comparative scanner evaluation where appropriate.
- Controlled ablation studies.
- Source-code coverage measurement.
- Performance and resource consumption measurement.
- Repeated independent benchmark execution.
- Final team framework integration testing.

These are proposed evaluation improvements.

They are not completed research activities.

## 44. Research Question Findings

| Research Question | Current Finding |
|---|---|
| RQ1: Vulnerability detection | 16/16 controlled vulnerable scenarios identified as Potential |
| RQ2: Secure behavior recognition | 16/16 controlled secure scenarios correctly classified |
| RQ3: Ambiguous evidence handling | 16/16 ambiguous scenarios correctly classified as Not Tested |
| RQ4: Classification consistency | All four detector families produced expected outcomes |
| RQ5: Reproducibility | Repeated developer execution produced consistent classifications |
| RQ6: Real-world generalization | Not established |

The findings are restricted to the defined
evaluation conditions.

## 45. Recommended Capstone Result Statement

The VulnRecon A06 module was evaluated using
a controlled synthetic benchmark consisting
of 48 scenarios distributed across four
insecure design detector families.

The module correctly classified all 48
scenarios, including 16 vulnerable scenarios,
16 secure scenarios and 16 deliberately
ambiguous scenarios.

The classified determinate scenarios produced
16 true positives, 16 true negatives,
zero false positives and zero false negatives.

The resulting conditional accuracy, precision,
recall and F1 score were 100 percent.

All ambiguous scenarios were correctly represented
as Not Tested.

These results demonstrate correct behavior
within the defined laboratory benchmark.

They do not establish real-world detection
accuracy, complete insecure design coverage
or superiority over existing scanners.

## 46. Independent Evaluation Record

Tester Name:

Evaluation Date:

Source Package Identifier:

Dataset Version:

Total Scenarios:

True Positives:

True Negatives:

False Positives:

False Negatives:

Unexpected Abstentions:

Correct Ambiguous Outcomes:

Incorrect Ambiguous Outcomes:

Assessment Errors:

Overall Correctness:

Additional Independent Scenarios:

Observed Deviations:

Limitations Reviewed:

Evaluation Conclusion:

Tester Approval:

## 47. Conclusion

The VulnRecon A06 module has demonstrated
correct classification behavior across the
48 scenarios in controlled benchmark version 1.0.

The evaluation framework separately records
binary classification results, ambiguous
outcomes, abstentions and execution errors.

The implementation also has an established
developer regression baseline of 1668 passing
automated tests.

The results support the current laboratory
implementation baseline and provide a
reproducible starting point for independent
testing.

Further independent evaluation is required
before making claims about real-world detection
performance or production deployment readiness.
