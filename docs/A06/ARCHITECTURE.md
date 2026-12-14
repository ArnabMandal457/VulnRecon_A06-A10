
# VulnRecon - A06 Technical Architecture

## 1. Document Information

| Property | Value |
|---|---|
| Project | VulnRecon |
| Module | A06: Insecure Design |
| OWASP Classification | OWASP Top 10:2025 |
| Architecture | Modular, context-aware assessment |
| Language | Python |
| Implementation Checkpoint | 26 |
| Documentation Checkpoint | 27D |
| Benchmark Dataset Version | 1.0 |
| Independent Acceptance | Pending |

## 2. Architecture Overview

The A06 module implements a modular security assessment
architecture that evaluates application behavior against
explicitly documented security requirements.

The architecture separates:

- Shared scanner infrastructure.
- Security requirement representation.
- Assessment configuration.
- Observation collection and interpretation.
- Requirement validation.
- Category-specific detection.
- Evidence representation and validation.
- Scanner orchestration.
- Benchmark evaluation.
- Evaluation report generation.

Each component has a defined responsibility and can
be tested independently.

The current architecture supports controlled laboratory
assessment and local scan engine integration.

It does not implement autonomous discovery of arbitrary
application security requirements.

## 3. Architectural Objectives

The architecture is designed to support:

1. Separation of responsibilities.
2. Modular detector implementation.
3. Reusable shared scanner infrastructure.
4. Explicit application security context.
5. Conservative vulnerability classification.
6. Evidence-based assessment.
7. Requirement and assessment traceability.
8. Independent component testing.
9. Controlled observation collection.
10. Scope-aware assessment.
11. Failure isolation.
12. Repeatable benchmark evaluation.
13. Standardized scan results.
14. Future team framework integration.

These objectives guide the current implementation.

They do not imply complete production readiness.

## 4. Architectural Layers

### Layer 1: Shared Scanner Infrastructure

Responsible for common scanner functionality.

Components:

    core/models.py
    core/base_module.py
    core/registry.py
    core/engine.py
    core/scope.py
    core/http_client.py
    core/request_policy.py

### Layer 2: Requirements and Configuration

Responsible for representing expected application
behavior and assessment inputs.

Components:

    requirements/security_requirements.py
    config.py

### Layer 3: Observation Collection and Validation

Responsible for collecting or interpreting controlled
observations and determining assessment eligibility.

Components:

    validators/requirement_validator.py
    interpreters/business_logic_response.py
    runners/business_logic_runner.py
    collectors/rate_limit_collector.py

Observation collection is not automatically performed
by the A06 scanner for every assessment.

### Layer 4: Detection

Responsible for evaluating category-specific security
rules against structured observations.

Components:

    detectors/business_logic.py
    detectors/rate_limit.py
    detectors/transaction_security.py
    detectors/workflow_validation.py

### Layer 5: Evidence and Orchestration

Responsible for representing evidence, validating
findings and coordinating assessments.

Components:

    models/design_finding.py
    validators/evidence_validator.py
    scanner.py

### Layer 6: Evaluation and Reporting

Responsible for measuring controlled benchmark
performance and generating evaluation reports.

Components:

    evaluation/metrics.py
    evaluation/benchmark.py
    evaluation/dataset.py
    evaluation/report_generator.py

The evaluation layer is separate from ordinary
module execution.

## 5. High-Level Component Relationships

```mermaid
flowchart TD
    Context[ScanContext] --> Engine[ScanEngine]
    Engine --> Registry[ModuleRegistry]
    Registry --> Scanner[A06Scanner]
    Config[A06Config] --> Scanner

    Scanner --> RV[RequirementValidator]
    RV --> Eligible{Eligible for assessment?}

    Eligible -->|No| NT[Not Tested]
    Eligible -->|Yes| Inputs{Required inputs available?}

    Inputs -->|No| NT
    Inputs -->|Yes| Select[Select category detector]

    Select --> BL[Business Logic]
    Select --> RL[Rate Limiting]
    Select --> TS[Transaction Security]
    Select --> WV[Workflow Validation]

    BL --> Outcome[Detector outcome]
    RL --> Outcome
    TS --> Outcome
    WV --> Outcome

    Outcome --> Potential{Potential violation?}
    Potential -->|Yes| EV[EvidenceValidator]
    Potential -->|No| Other[Other assessment outcome]

    EV --> Relevant{Evidence structurally relevant?}
    Relevant -->|Yes| PF[Potential finding]
    Relevant -->|No| NT

    PF --> Report[A06AssessmentReport]
    NT --> Report
    Other --> Report

    Report --> Result[ScanResult]
```

This diagram represents the principal assessment flow.

Execution failures are handled separately through
assessment-level and module-level error handling.

## 6. Shared Scanner Data Models

File:

    core/models.py

### ScanTarget

Represents the configured target URL.

Responsibilities:

- Validate the HTTP or HTTPS scheme.
- Require a valid hostname.
- Reject embedded URL credentials.
- Normalize trailing slashes.

A valid ScanTarget does not independently establish
authorization to assess the target.

### ScanContext

Represents information associated with a scan.

Principal fields:

| Field | Purpose |
|---|---|
| target | Configured ScanTarget |
| scan_id | Scan identifier |
| options | Additional scan configuration |

The same context is passed through the shared engine
to the registered module.

### Severity

Supported severity levels:

- Info.
- Low.
- Medium.
- High.
- Critical.

Severity represents the configured significance of a
finding, not independent confirmation of its impact.

### FindingStatus

Supported shared finding statuses:

- Potential.
- Confirmed.
- Not Tested.

A06 does not automatically generate Confirmed findings.

### Evidence

Represents supporting assessment information.

Fields:

- description
- source
- observed_value

### Finding

Represents a standardized security finding.

Principal fields:

- module_id
- title
- description
- severity
- status
- recommendation
- evidence
- affected_url
- timestamp

### ScanResult

Represents the standardized result of module execution.

Principal fields:

- module_id
- findings
- errors
- completed

The completed field indicates execution completion.

It does not indicate that every assessment was
conclusive or that the target is secure.

## 7. Shared Module Contract

File:

    core/base_module.py

Principal class:

    BaseModule

The BaseModule abstraction defines the common
interface implemented by vulnerability modules.

Required execution interface:

    scan(context: ScanContext) -> ScanResult

Modules also provide identifiers and names.

A06 implements this interface through A06Scanner.

The shared engine can therefore execute A06 without
requiring knowledge of its individual detectors.

## 8. Module Registry

File:

    core/registry.py

Principal class:

    ModuleRegistry

Responsibilities:

- Register BaseModule implementations.
- Validate module identifiers.
- Reject duplicate module registrations.
- Retrieve registered modules.
- List registered modules.
- List registered module identifiers.
- Unregister modules.

Principal methods:

| Method | Responsibility |
|---|---|
| register(module) | Register a module |
| get(module_id) | Retrieve a module |
| get_all() | Retrieve registered modules |
| get_all_ids() | Retrieve module identifiers |
| unregister(module_id) | Remove a registration |

A06 is registered using its module identifier:

    A06

The registry does not execute vulnerability detection.

## 9. Scan Engine

File:

    core/engine.py

Principal class:

    ScanEngine

Responsibilities:

- Retrieve registered modules.
- Execute module scan methods.
- Validate returned ScanResult objects.
- Validate returned module identifiers.
- Handle module execution failures.
- Execute all registered modules.
- Execute selected modules.
- Avoid duplicate selected module execution.

Principal execution interfaces:

    run_module(module_id, context)

    run_all(context)

    run_selected(context, module_ids)

The engine executes modules sequentially.

A failure in one module does not necessarily prevent
other registered modules from executing.

The current engine is not a concurrent scan scheduler.

Raw engine-level exception messages remain a
security-hardening concern.

## 10. Target Scope Architecture

File:

    core/scope.py

Principal components:

- ScanScope
- ScopeViolationError

ScanScope defines the allowed target origin using:

- URL scheme.
- Hostname.
- Effective port.

Scope validation checks whether a supplied URL belongs
to the configured origin.

Principal interfaces:

    is_allowed(url)

    validate(url)

The first interface returns a scope decision.

The second interface raises an exception when the URL
violates the configured scope.

Scope validation is used by the HTTP client and
A06 assessment components.

Same-origin validation is not equivalent to authorization
or complete external-network security.

## 11. HTTP Safety Architecture

### 11.1 HTTP Client

File:

    core/http_client.py

Principal class:

    HTTPClient

Supporting components include:

- HTTPClientError
- NoRedirectSession

The client provides controlled HTTP communication
for explicitly authorized laboratory targets.

Current restrictions:

- Loopback-only network targets.
- Explicit authorization.
- Same-origin scope enforcement.
- GET and HEAD methods.
- Disabled automatic redirects.
- Disabled environment proxy inheritance.
- Enabled TLS certificate verification.
- Bounded response reading.
- Request timeout.
- Request budget enforcement.
- Response resource cleanup.

Compressed responses are currently rejected.

The client is not intended for unrestricted
external website scanning.

### 11.2 Request Policy

File:

    core/request_policy.py

Principal components:

- RequestPolicy
- RequestBudget
- RequestBudgetExceededError
- ResponseTooLargeError

Default configuration:

| Setting | Default |
|---|---:|
| Maximum requests | 100 |
| Minimum request interval | 0.5 seconds |
| Maximum response body | 1048576 bytes |
| HTTP request timeout | 10 seconds |

The request timeout is configured through HTTPClient.

The remaining policy limits are represented by
RequestPolicy.

RequestBudget tracks request consumption and enforces
the configured request limits.

Budgets are maintained per HTTP client.

A shared concurrent request budget and hard total
scan deadline are not currently implemented.

## 12. Security Requirement Architecture

File:

    modules/a06_insecure_design/requirements/security_requirements.py

Principal components:

- RequirementCategory
- SecurityRequirement
- RequirementCatalog

### RequirementCategory

Defines the four supported assessment categories:

| Category | Responsibility |
|---|---|
| Business Logic | Numeric business rule enforcement |
| Rate Limiting | Operation limit enforcement |
| Transaction Security | Transaction requirement enforcement |
| Workflow Validation | Workflow requirement enforcement |

### SecurityRequirement

Represents documented expected application behavior.

Principal fields:

| Field | Responsibility |
|---|---|
| requirement_id | Unique requirement identifier |
| title | Requirement name |
| description | Requirement explanation |
| category | Supported assessment category |
| expected_behavior | Documented expected behavior |
| severity | Configured significance |
| endpoint | Associated relative endpoint |
| manual_review_required | Manual assessment requirement |

The requirement model is immutable.

The requirement defines what the application should
enforce.

It does not independently establish what the
application actually enforces.

### RequirementCatalog

Provides organized requirement storage.

Responsibilities:

- Add requirements.
- Reject duplicate requirement identifiers.
- Retrieve requirements.
- Retrieve all requirements.
- Filter requirements by category.
- Remove requirements.

## 13. Requirement Validation

File:

    modules/a06_insecure_design/validators/requirement_validator.py

Principal components:

- RequirementValidator
- RequirementValidationResult
- ValidationStatus

The validator determines whether a security requirement
is eligible for automated assessment.

Validation includes:

- Requirement type validation.
- Endpoint availability.
- Endpoint resolution.
- Scope consistency.
- Manual review requirements.
- Insufficient context handling.

Supported validation statuses:

| Status | Meaning |
|---|---|
| Eligible | Requirement may proceed to assessment |
| Manual Review | Human assessment is required |
| Insufficient Context | Required information is missing |
| Invalid | Requirement or endpoint is unsuitable |

An eligible requirement is not a vulnerability finding.

Eligibility only permits the next assessment stage.

## 14. Assessment Configuration

File:

    modules/a06_insecure_design/config.py

Principal components:

- AssessmentConfig
- A06Config

### AssessmentConfig

Associates one security requirement with the inputs
needed to perform a particular assessment.

Principal fields:

- assessment_id
- requirement
- rule
- observation

The rule and observation types must correspond to
the requirement category when supplied.

Missing rules and observations are permitted so that
incomplete assessments can be represented explicitly.

### A06Config

Contains a collection of AssessmentConfig objects.

Responsibilities:

- Validate assessment types.
- Reject duplicate assessment identifiers.
- Reject conflicting requirement definitions.
- Support consistent reuse of requirements.
- Retrieve assessments.
- Filter assessments by category.
- Represent empty configurations.
- Expose assessment readiness information.

The configuration is immutable.

### Requirement ID and Assessment ID

A requirement identifier identifies the documented
security requirement.

An assessment identifier identifies an individual
evaluation of that requirement.

One requirement may be assessed multiple times.

For example:

    Requirement: Maximum permitted quantity

    Assessment 1: Lower boundary violation
    Assessment 2: Upper boundary violation

Both assessments may reference the same requirement
while maintaining distinct assessment identifiers.

This supports traceability without duplicating
requirement definitions.

## 15. Common Detector Architecture

Each detector evaluates:

    SecurityRequirement
        + Category-specific rule
        + Category-specific observation
        + ScanScope
        = Category-specific assessment result

The detector responsibilities include:

- Validate input compatibility.
- Validate relevant assessment context.
- Check requirement and observation association.
- Evaluate the documented security rule.
- Classify the observed behavior.
- Generate supporting evidence when appropriate.
- Explain the assessment decision.

The detector result normally contains:

- Requirement identifier.
- Assessment status.
- Assessment reason.
- Optional DesignFinding.

The four detectors use category-specific result types.

Their status values are normalized by A06Scanner.

The common assessment meanings are:

- Potential Violation.
- No Violation Observed.
- Not Tested.

Detector execution failures are handled by the
scanner orchestration layer.

## 16. Business Logic Detector

File:

    modules/a06_insecure_design/detectors/business_logic.py

Principal components:

- NumericBusinessRule
- BusinessLogicObservation
- BusinessDecision
- BusinessLogicStatus
- BusinessLogicResult
- BusinessLogicDetector

### NumericBusinessRule

Represents an inclusive numeric range.

Principal fields:

- minimum
- maximum

The minimum and maximum values must form a valid
numeric range.

### BusinessLogicObservation

Represents an observed application decision.

Principal fields:

- value
- decision
- affected_url

Supported decisions:

- Accepted.
- Rejected.
- Unknown.

### Detection Logic

The detector evaluates whether a prohibited numeric
value was accepted by the application.

| Tested Condition | Decision | Result |
|---|---|---|
| Prohibited value | Accepted | Potential Violation |
| Prohibited value | Rejected | No Violation Observed |
| Prohibited value | Unknown | Not Tested |
| Allowed value | Any | Not Tested |
| Insufficient context | Any | Not Tested |

This table assumes all other assessment eligibility
and scope requirements are satisfied.

An allowed value does not exercise the prohibited
behavior being assessed.

### Supporting Components

Business logic laboratory:

    lab/business_logic.py

HTTP response interpreter:

    interpreters/business_logic_response.py

Controlled assessment runner:

    runners/business_logic_runner.py

## 17. Business Logic Observation Pipeline

```mermaid
flowchart TD
    R[Documented business rule] --> Runner[BusinessLogicRunner]
    Runner --> V[Requirement and endpoint validation]
    V --> HTTP[Controlled HTTPClient]
    HTTP --> Lab[Loopback Flask laboratory]
    Lab --> Response[HTTP response]
    Response --> Interpreter[BusinessLogicResponseInterpreter]
    Interpreter --> Observation[BusinessLogicObservation]
    Observation --> Detector[BusinessLogicDetector]
    R --> Detector
    Detector --> Evidence[Evidence validation]
    Evidence --> Result[Assessment result]
```

This pipeline represents the separate controlled
business logic runner.

It is not automatically invoked by every A06Scanner
assessment.

### Response Interpreter

The BusinessLogicResponseInterpreter checks:

- Expected response URL.
- Scope consistency.
- Redirect history.
- Supported HTTP status.
- JSON content type.
- Response body size.
- UTF-8 decoding.
- JSON structure.
- Duplicate JSON keys.
- Invalid numeric constants.
- Matching tested quantity.
- Explicit application decision.

The maximum interpreted response body is 64 KiB.

HTTP success alone does not establish acceptance of
a prohibited business operation.

### Controlled Runner

The BusinessLogicRunner coordinates the laboratory
assessment process.

Current restrictions include:

- Explicitly allowed laboratory endpoints.
- Controlled integer test values.
- Test value range from -10 to 10.
- Scope validation.
- Request budget enforcement.
- No real transactions.

Inconclusive or failed observations are handled
conservatively.

The combined benchmark uses an in-process Flask test
client rather than this complete HTTP runner pipeline.

Separate integration tests exercise the HTTP pipeline.

## 18. Rate Limiting Detector

File:

    modules/a06_insecure_design/detectors/rate_limit.py

Principal components:

- RateLimitRule
- RateLimitObservation
- RateLimitStatus
- RateLimitResult
- RateLimitDetector

### RateLimitRule

Represents a documented operation limit.

Principal fields:

- max_operations
- window_seconds

### RateLimitObservation

Represents structured operation outcomes.

Principal fields:

- attempted
- accepted
- rejected
- unknown
- elapsed_seconds
- affected_url
- same_identity
- same_operation
- complete_observation
- same_policy_window

The observation validates count consistency.

The accepted, rejected and unknown counts must
correspond to the attempted operation count.

### Detection Logic

A meaningful assessment requires:

- A documented operation limit.
- Sufficient attempted operations.
- Consistent operation identity.
- Consistent operation type.
- A complete observation.
- A consistent policy window.
- No unresolved operation decisions.
- An observation duration within the policy window.

When the required context is established:

| Observed Condition | Result |
|---|---|
| Accepted operations exceed limit | Potential Violation |
| Accepted operations remain within limit | No Violation Observed |
| Insufficient or ambiguous context | Not Tested |

The detector does not generate network traffic.

It evaluates supplied observations.

## 19. Rate Limiting Observation Pipeline

Supporting files:

    lab/rate_limit_simulator.py

    collectors/rate_limit_collector.py

Principal components:

- RateLimitSimulator
- OperationRecord
- SimulationResult
- RateLimitCollector

```mermaid
flowchart TD
    Rule[Rate limit policy] --> Simulator[RateLimitSimulator]
    Simulator --> Records[Synthetic operation records]
    Records --> Collector[RateLimitCollector]
    Collector --> Observation[RateLimitObservation]
    Observation --> Detector[RateLimitDetector]
    Rule --> Detector
    Detector --> Result[Assessment result]
```

The simulator supports controlled secure, insecure
and ambiguous behavior.

The collector evaluates operation record consistency
and constructs a structured observation.

The simulator currently uses fixed policy windows.

It does not model all possible production rate
limiting algorithms.

The collector depends on laboratory record models.

Moving reusable record definitions into a shared
observation model is a future improvement.

## 20. Transaction Security Detector

File:

    modules/a06_insecure_design/detectors/transaction_security.py

Principal components:

- TransactionCheck
- TransactionRule
- TransactionObservation
- TransactionDecision
- TransactionStatus
- TransactionResult
- TransactionSecurityDetector

### Supported Transaction Checks

| Check | Purpose |
|---|---|
| Authorization | Evaluate unauthorized completion |
| Approval | Evaluate completion without required approval |
| Amount Integrity | Evaluate incorrect processed amounts |
| Duplicate Processing | Evaluate repeated transaction completion |

### TransactionObservation

Principal fields include:

- affected_url
- decision
- authorized
- approved
- expected_amount
- submitted_amount
- processed_amount
- previous_completions
- final_completions
- same_transaction
- context_verified
- complete_observation

Supported decisions:

- Completed.
- Rejected.
- Unknown.

### Detection Principles

Authorization assessment:

A completed transaction without required authorization
may produce a potential violation.

Approval assessment:

A completed transaction without required approval
may produce a potential violation.

Amount integrity assessment:

A completed transaction with an incorrect processed
amount may produce a potential violation.

Duplicate processing assessment:

Additional completion of an already completed
transaction may produce a potential violation.

These conclusions require the corresponding
documented rule and sufficient observation context.

Contradictory or incomplete observations may
produce Not Tested.

The detector does not perform real transactions.

### Transaction Laboratory

File:

    lab/transaction_security.py

The laboratory constructs controlled transaction
scenarios with explicit expected classifications.

The scenarios represent secure, insecure and
ambiguous behavior.

Transaction amounts use integer values.

Consistent monetary units are assumed.

## 21. Workflow Validation Detector

File:

    modules/a06_insecure_design/detectors/workflow_validation.py

Principal components:

- WorkflowCheck
- WorkflowRule
- WorkflowObservation
- WorkflowDecision
- WorkflowStatus
- WorkflowResult
- WorkflowValidationDetector

### Supported Workflow Checks

| Check | Responsibility |
|---|---|
| Mandatory Steps | Evaluate missing required operations |
| Step Order | Evaluate prohibited operation ordering |
| State Transitions | Evaluate disallowed state changes |
| Repeated Steps | Evaluate prohibited operation repetition |
| Completion Prerequisites | Evaluate premature workflow completion |

### WorkflowRule

Principal fields:

- check
- required_steps
- allowed_transitions
- non_repeatable_steps

The required rule fields depend on the selected
workflow check.

### WorkflowObservation

Principal fields:

- affected_url
- decision
- attempted_steps
- attempted_transitions
- completion_attempted
- completed
- same_workflow
- context_verified
- complete_observation

Supported decisions:

- Accepted.
- Rejected.
- Unknown.

### Detection Principles

The detector evaluates whether observed workflow
behavior violates documented workflow requirements.

Potential violations may include:

- Acceptance of a prohibited step sequence.
- Acceptance of a disallowed state transition.
- Acceptance of a prohibited repeated operation.
- Completion without mandatory prerequisites.

The detector checks context consistency and handles
ambiguous or contradictory observations conservatively.

Valid behavior that does not exercise the prohibited
condition may produce Not Tested.

### Workflow Laboratory

File:

    lab/workflow_validation.py

The laboratory models a fictional document approval
workflow.

Example required steps:

    Create -> Verify -> Approve

Example allowed state transitions:

    Draft -> Reviewed -> Completed

The simulator supports secure, insecure and
ambiguous behavior.

The simulator does not reconstruct arbitrary
application workflows.

Concurrency, complex branching and persistent
application state are not comprehensively modelled.

Mandatory-step and completion-prerequisite checks
may overlap.

## 22. Design Finding Architecture

File:

    modules/a06_insecure_design/models/design_finding.py

Principal components:

- DesignEvidence
- DesignFinding

### DesignEvidence

Represents structured evidence associated with a
design assessment.

Principal fields:

- description
- source
- observed_value

The evidence model validates required content.

DesignEvidence can be converted to the shared
Evidence model.

### DesignFinding

Represents a requirement-associated assessment finding.

Principal fields:

- requirement
- title
- observed_behavior
- recommendation
- status
- evidence
- affected_url
- assessment_notes

DesignFinding associates the observed behavior with
the original documented security requirement.

Potential findings require supporting evidence.

Manual review requirements cannot automatically
produce confirmed vulnerability findings.

The model prevents initial automatic confirmation.

DesignFinding can be converted to the shared
Finding representation.

## 23. Evidence Validation Architecture

File:

    modules/a06_insecure_design/validators/evidence_validator.py

Principal components:

- EvidenceValidator
- EvidenceValidationResult
- EvidenceValidationStatus

Supported evidence validation meanings:

- Relevant.
- Insufficient.
- Manual Review.
- Invalid.

Validation responsibilities:

- Check requirement association.
- Check affected URL availability.
- Check target scope.
- Check endpoint consistency.
- Check manual review restrictions.
- Check evidence availability.
- Identify duplicate evidence.
- Preserve conservative finding classification.

A structurally relevant finding may remain Potential.

Insufficient or invalid evidence may cause the
assessment to be represented as Not Tested.

Invalid evidence is not treated as proof of a
vulnerability.

Structural validation does not independently
authenticate observation sources.

Evidence provenance verification and redaction
remain future improvements.

## 24. Scanner Orchestration

File:

    modules/a06_insecure_design/scanner.py

Principal components:

- AssessmentStatus
- AssessmentOutcome
- A06AssessmentReport
- A06Scanner

### AssessmentStatus

Defines normalized assessment outcomes:

- Potential Violation.
- No Violation Observed.
- Not Tested.
- Error.

### AssessmentOutcome

Represents the result of one configured assessment.

Principal fields:

- assessment_id
- requirement_id
- category
- status
- reason
- finding

### A06AssessmentReport

Represents the detailed outcomes of configured
A06 assessments.

The report provides:

- Total assessment count.
- Potential violation count.
- No violation observed count.
- Not Tested count.
- Error count.
- Assessed count.
- Assessment coverage.

Assessed count includes Potential Violation and
No Violation Observed outcomes.

Coverage is calculated as:

    Assessed count / Total configured assessments

An empty report has zero assessment coverage.

### A06Scanner

Implements BaseModule.

Module identifier:

    A06

Module name:

    Insecure Design

Principal interfaces:

    assess_all(context: ScanContext) -> A06AssessmentReport

    scan(context: ScanContext) -> ScanResult

The first interface returns detailed assessment
outcomes.

The second interface returns the standardized
shared scanner result.

### Orchestration Responsibilities

1. Establish the target scope.
2. Initialize requirement and evidence validators.
3. Initialize category-specific detectors.
4. Retrieve configured assessments.
5. Validate each requirement.
6. Check required rule and observation availability.
7. Select the appropriate detector.
8. Execute the assessment.
9. Validate returned requirement association.
10. Normalize the detector status.
11. Validate potential finding evidence.
12. Preserve assessment traceability.
13. Record individual execution failures.
14. Construct the detailed assessment report.
15. Convert outcomes into the shared ScanResult.

The scanner does not automatically collect all
required observations from the target URL.

## 25. Assessment-to-Finding Conversion

| Assessment Status | Shared ScanResult Representation |
|---|---|
| Potential Violation | Potential finding |
| No Violation Observed | No finding |
| Not Tested | Informational Not Tested finding |
| Error | Recorded error and informational Not Tested finding |

No Violation Observed outcomes remain available in
the detailed assessment report.

They are not represented as vulnerability findings.

Not Tested findings must not be counted as
confirmed or potential vulnerabilities.

### Benchmark Example

The combined benchmark produces:

- 16 Potential Violation outcomes.
- 16 No Violation Observed outcomes.
- 16 Not Tested outcomes.
- 0 Error outcomes.

The standard ScanResult therefore contains:

- 16 Potential findings.
- 16 informational Not Tested findings.
- 0 Confirmed findings.
- 32 total findings.
- 0 errors.

The detailed assessment report retains all
48 outcomes.

## 26. Scanner Execution Sequence

```mermaid
sequenceDiagram
    participant C as Caller
    participant E as ScanEngine
    participant R as ModuleRegistry
    participant S as A06Scanner
    participant V as RequirementValidator
    participant D as Detector
    participant EV as EvidenceValidator

    C->>E: run_module(A06, context)
    E->>R: get(A06)
    R-->>E: Registered A06Scanner
    E->>S: scan(context)

    loop Each configured assessment
        S->>V: Validate requirement
        V-->>S: Validation result

        alt Eligible with required inputs
            S->>D: assess(requirement, rule, observation)
            D-->>S: Detector result

            opt Potential finding
                S->>EV: Validate and convert evidence
                EV-->>S: Validated finding
            end
        else Missing or unsuitable context
            S->>S: Record Not Tested
        end

        S->>S: Record assessment outcome
    end

    S-->>E: ScanResult
    E-->>C: Standardized module result
```

The sequence describes the normal execution path.

Assessment exceptions are caught and represented
as error outcomes.

Module-level exceptions are handled by ScanEngine.

## 27. Error Isolation Architecture

The architecture provides two principal levels
of error isolation.

### Assessment-Level Isolation

A06Scanner handles exceptions raised during
individual assessment execution.

The affected assessment is recorded as Error.

Other configured assessments can continue.

Assessment-level error messages are sanitized
to avoid including raw exception details.

### Module-Level Isolation

ScanEngine handles exceptions raised during
module execution.

The affected module returns an unsuccessful
ScanResult containing error information.

Other registered modules can continue.

Engine-level errors currently may contain raw
exception messages.

This requires additional security hardening
before production deployment.

### Verified Failure Example

When all 12 business logic benchmark assessments
experience a simulated detector failure:

| Result | Expected Count |
|---|---:|
| Recorded assessment errors | 12 |
| Remaining Potential findings | 12 |
| Informational Not Tested findings | 24 |
| Total findings | 36 |
| Scan completed | False |

The other three detector categories continue
processing their configured assessments.

## 28. Evaluation Architecture

The evaluation subsystem measures scanner outcomes
against explicit expected classifications.

It is not required for normal module execution.

```mermaid
flowchart TD
    Labs[Controlled laboratory components] --> Dataset[Benchmark dataset]
    Labels[Explicit expected classifications] --> Dataset

    Dataset --> Benchmark[A06Benchmark]
    Benchmark --> Config[A06Config]
    Config --> Scanner[A06Scanner]
    Scanner --> Outcomes[Observed assessment outcomes]

    Outcomes --> Match[Match expected and observed outcomes]
    Dataset --> Match

    Match --> Metrics[DetectionEvaluator]
    Metrics --> Report[BenchmarkReport]
    Report --> Generator[EvaluationReportGenerator]

    Generator --> JSON[JSON report]
    Generator --> MD[Markdown report]
```

The evaluation pipeline executes the actual A06Scanner.

Expected classifications are represented separately
from the scanner's observed classifications.

The dataset is nevertheless designed around the
implemented rules and is not an independent
held-out evaluation dataset.

## 29. Evaluation Metrics

File:

    modules/a06_insecure_design/evaluation/metrics.py

Principal components:

- GroundTruth
- EvaluationCase
- EvaluationMetrics
- DetectionEvaluator

### GroundTruth

Supported expected classifications:

- Vulnerable.
- Secure.
- Ambiguous.

Ambiguous represents a scenario where the supplied
evidence is intentionally insufficient for a
conclusive assessment.

### EvaluationCase

Associates:

- Case identifier.
- Expected classification.
- Observed assessment status.

### DetectionEvaluator

Compares expected and observed classifications.

The evaluator separately records:

- True positives.
- True negatives.
- False positives.
- False negatives.
- Vulnerable abstentions.
- Secure abstentions.
- Correct ambiguous abstentions.
- Incorrect ambiguous classifications.
- Vulnerable assessment errors.
- Secure assessment errors.
- Ambiguous assessment errors.

### Classification Mapping

| Ground Truth | Potential | No Violation | Not Tested | Error |
|---|---|---|---|---|
| Vulnerable | TP | FN | Abstention | Error |
| Secure | FP | TN | Abstention | Error |
| Ambiguous | Incorrect | Incorrect | Correct | Error |

Abstentions and errors are not silently converted
into correct classifications.

Binary precision, recall and accuracy are calculated
from classified determinate cases.

Overall detection rate includes vulnerable abstentions
and vulnerable assessment errors in its denominator.

Undefined metric denominators return an unavailable
result rather than an assumed perfect score.

## 30. Benchmark Framework

File:

    modules/a06_insecure_design/evaluation/benchmark.py

Principal components:

- BenchmarkScenario
- BenchmarkOutcome
- BenchmarkReport
- A06Benchmark

### BenchmarkScenario

Associates an AssessmentConfig with its expected
GroundTruth classification.

### BenchmarkOutcome

Associates the original benchmark scenario with
the observed AssessmentOutcome.

The outcome supports correctness evaluation and
conversion into an EvaluationCase.

### BenchmarkReport

Contains the collected benchmark outcomes.

Supports:

- Total scenario count.
- Correct classification count.
- Incorrect classification count.
- Overall evaluation metrics.
- Category-specific outcome retrieval.
- Category-specific metrics.
- Incorrect classification retrieval.

### A06Benchmark

Coordinates benchmark execution.

Responsibilities:

1. Validate benchmark scenarios.
2. Construct A06Config.
3. Execute A06Scanner.
4. Match outcomes by assessment identifier.
5. Validate outcome identifiers.
6. Validate requirement association.
7. Validate category association.
8. Preserve scenario order.
9. Construct BenchmarkReport.

The benchmark does not substitute expected labels
for actual scanner outcomes.

## 31. Combined Benchmark Dataset

File:

    modules/a06_insecure_design/evaluation/dataset.py

Dataset version:

    1.0

Principal interfaces:

    create_benchmark_context()

    create_benchmark_dataset()

    run_combined_benchmark()

The dataset contains:

| Category | Vulnerable | Secure | Ambiguous | Total |
|---|---:|---:|---:|---:|
| Business Logic | 4 | 4 | 4 | 12 |
| Rate Limiting | 4 | 4 | 4 | 12 |
| Transaction Security | 4 | 4 | 4 | 12 |
| Workflow Validation | 4 | 4 | 4 | 12 |
| Total | 16 | 16 | 16 | 48 |

The business logic scenarios use a Flask test client
without opening network connections.

Rate limiting scenarios use synthetic operation
records and the structured observation collector.

Transaction scenarios use controlled transaction
observations.

Workflow scenarios use controlled workflow
observations.

The combined workflow dataset covers four selected
checks. Mandatory-step assessment is covered by
separate detector and laboratory tests.

The benchmark is deterministic and operates offline.

Simulation URLs may represent observation identifiers
rather than actual HTTP endpoints.

## 32. Evaluation Report Generation

File:

    modules/a06_insecure_design/evaluation/report_generator.py

Principal class:

    EvaluationReportGenerator

Responsibilities:

- Serialize evaluation metrics.
- Serialize benchmark outcomes.
- Serialize findings and supporting evidence.
- Construct report metadata.
- Construct category-level summaries.
- Render human-readable Markdown.
- Write machine-readable JSON.
- Record evaluation limitations.

Generated files:

    reports/evaluation/a06_benchmark.json

    reports/evaluation/a06_benchmark.md

Report schema version:

    1.0

The report includes:

- Project and module metadata.
- Dataset version.
- Generation timestamp.
- Classification summary.
- Confusion matrix counts.
- Additional classification counts.
- Performance metrics.
- Category-level results.
- Individual assessment outcomes.
- Incorrect classification information.
- Supporting evidence.
- Evaluation limitations.

The report generator derives the F1 score from
the classified confusion matrix counts.

The generator does not rerun individual assessments
when serializing an existing BenchmarkReport.

The command-line entry point runs the combined
benchmark and generates both report formats.

### Report Generation Limitations

- Fixed output filenames may overwrite older reports.
- Output paths are relative to the working directory
  when relative paths are supplied.
- The two report writes are not transactional.
- Evidence redaction is not comprehensively implemented.
- Markdown escaping is not a complete security sanitizer.
- Output path security requires further review.

Generated reports must not be treated as independent
evidence of real-world detection performance.

## 33. Architectural Traceability

The architecture maintains relationships between:

    Requirement ID
        -> Assessment ID
        -> Detector result
        -> Assessment outcome
        -> Finding description and evidence
        -> Benchmark scenario outcome

Requirement identifiers associate findings with
documented expected behavior.

Assessment identifiers distinguish individual
evaluations of a requirement.

The shared Finding model does not currently contain
dedicated requirement_id or assessment_id fields.

These identifiers are preserved through finding
descriptions and assessment reporting.

Structured identifier fields may be considered
during future shared framework integration.

## 34. Data Flow Example

Consider a fictional quantity restriction:

    Allowed quantity: 1 through 5

The security requirement documents this restriction.

The numeric rule represents the inclusive range.

A controlled observation represents:

    Tested quantity: 6
    Application decision: Accepted

The assessment proceeds as follows:

1. Validate the requirement.
2. Validate the assessment configuration.
3. Validate the observation scope.
4. Determine whether the quantity is prohibited.
5. Evaluate the application decision.
6. Produce a potential design finding.
7. Associate evidence with the requirement.
8. Validate evidence relevance.
9. Preserve the assessment identifier.
10. Convert the result to a shared Potential finding.

The result indicates a possible violation of the
documented fictional business rule.

It does not independently establish exploitability
or real-world business impact.

If the observation instead contains an unknown
application decision, the detector returns Not Tested.

## 35. Dependency Relationships

The principal dependency direction is:

    Shared core models
        -> Used by A06 requirement and finding models

    Requirement and finding models
        -> Used by detectors and validators

    Category-specific rules and observations
        -> Used by A06 configuration

    Configuration, detectors and validators
        -> Used by A06Scanner

    A06Scanner
        -> Executed through the shared module interface

    A06Scanner and laboratory components
        -> Used by the evaluation subsystem

The shared engine does not require direct knowledge
of the four A06 detectors.

The detector implementations do not require the
benchmark report generator.

The evaluation subsystem depends on the implemented
scanner and controlled laboratory components.

One current coupling concern is the rate limiting
collector's dependency on laboratory record models.

The architecture is modular but does not claim
complete dependency independence.

## 36. Security Boundaries

The architecture contains several distinct
security boundaries.

### Authorization Boundary

The HTTP client requires explicit authorization
before performing controlled network communication.

A target URL alone does not establish authorization.

### Network Boundary

The current HTTP client restricts requests to
approved loopback hosts.

Automatic redirects are disabled.

### Scope Boundary

Relevant assessment URLs must match the configured
target origin.

### Request Boundary

Request budgets, request intervals, supported methods
and response limits constrain laboratory communication.

### Context Boundary

Assessments require documented rules and sufficient
category-specific observation context.

### Evidence Boundary

Potential findings require structurally relevant
supporting evidence.

### Classification Boundary

Insufficient information is represented conservatively.

Automatic Confirmed findings are not generated.

### Evaluation Boundary

Synthetic benchmark outcomes remain separate from
independent real-world detection measurements.

These boundaries reduce certain risks but do not
establish complete production security.

## 37. Testing Architecture

The automated testing strategy includes:

- Shared model tests.
- Base module contract tests.
- Registry tests.
- Engine tests.
- Scope validation tests.
- HTTP client tests.
- Request policy tests.
- HTTP safety tests.
- Requirement validation tests.
- Evidence validation tests.
- Individual detector tests.
- Laboratory tests.
- Configuration tests.
- Scanner orchestration tests.
- Evaluation metric tests.
- Benchmark framework tests.
- Combined dataset tests.
- Report generator tests.
- Shared engine integration tests.

The architecture uses controlled fixtures and
synthetic observations.

Network-related integration tests use controlled
local laboratory environments.

Offline benchmark tests block common network
connection methods to detect unintended access.

These tests do not constitute a comprehensive
operating-system-level network isolation guarantee.

## 38. Verified Testing Baseline

| Test Group | Passed |
|---|---:|
| Shared foundation | 149 |
| A06 module directory | 1312 |
| Additional laboratory and integration | 207 |
| Complete project | 1668 |

The integration directory contains 139 tests.

The A06 engine integration file contains 108 tests.

Both counts are already included in the complete
project total.

The latest checkpoint 27C regression execution
completed successfully with 1668 passing tests.

The combined benchmark produced 48 correct outcomes
from 48 controlled scenarios.

Automated test counts are not equivalent to
source-code coverage or vulnerability coverage.

## 39. Architectural Design Decisions

### Explicit Security Requirements

Decision:

Require documented application security expectations.

Benefit:

Avoid treating unusual behavior as sufficient
evidence of a vulnerability.

Trade-off:

Application-specific information must be supplied.

### Structured Observations

Decision:

Represent observed behavior using category-specific
data models.

Benefit:

Support context validation and repeatable testing.

Trade-off:

Observation collection requires application-specific
adapters or trusted external sources.

### Separate Detectors

Decision:

Implement the four assessment categories independently.

Benefit:

Improve testability and maintainability.

Trade-off:

Cross-category correlation requires additional
orchestration.

### Conservative Classification

Decision:

Use Not Tested when required information is missing
or ambiguous.

Benefit:

Reduce unsupported vulnerability classifications.

Trade-off:

Some actual vulnerabilities may remain unclassified.

### Standardized Module Interface

Decision:

Implement the shared BaseModule contract.

Benefit:

Allow the shared engine to execute A06 without
understanding individual detector implementations.

Trade-off:

Detailed assessment outcomes require a separate
report representation.

### Separate Evaluation Subsystem

Decision:

Keep benchmark metrics and reporting outside the
ordinary scanner execution contract.

Benefit:

Separate evaluation responsibilities from normal
assessment execution.

Trade-off:

Benchmark reporting requires an additional execution
or reporting workflow.

### Controlled Laboratory Scope

Decision:

Restrict active HTTP assessment to approved
loopback laboratory environments.

Benefit:

Reduce unintended external network activity.

Trade-off:

General external website assessment is not supported.

## 40. Future Architectural Improvements

Potential improvements include:

- Trusted observation collection interfaces.
- Application-specific assessment adapters.
- Shared observation record models.
- Structured requirement and assessment identifiers
  in the common finding model.
- Evidence provenance verification.
- Evidence redaction.
- Cross-category correlation.
- Multi-endpoint correlation.
- Complex workflow state modelling.
- Additional rate limiting policy models.
- Expanded transaction context modelling.
- Shared scan-wide request budgets.
- Concurrent execution safety.
- Hard total scan deadlines.
- Shared engine error sanitization.
- Stronger response interpretation checks.
- External network security review.
- Independent benchmark datasets.
- Integration with teammates' actual modules.

These items are proposed improvements rather than
completed architectural features.

## 41. Current Architecture Limitations

The current implementation:

- Requires explicitly supplied security requirements.
- Requires structured assessment observations.
- Does not automatically discover arbitrary business rules.
- Does not automatically reconstruct application workflows.
- Does not independently authenticate all evidence sources.
- Does not establish complete application security.
- Does not support unrestricted external scanning.
- Does not provide independently measured real-world
  detection accuracy.
- Does not establish compatibility with the final
  team-wide framework.
- Does not establish production deployment readiness.

Further limitations are documented in:

    docs/A06/LIMITATIONS.md

## 42. Related Documentation

- README.md: Module overview and usage.
- TESTER_GUIDE.md: Independent verification procedures.
- BENCHMARK_RESULTS.md: Evaluation methodology and results.
- LIMITATIONS.md: Restrictions and future improvements.
- ../../TESTING.md: Project-wide testing history.

## 43. Conclusion

The VulnRecon A06 architecture separates security
requirements, structured observations, validation,
detection, evidence handling, orchestration and
evaluation into independently testable components.

The architecture supports conservative assessment
classification and standardized local scan engine
integration.

The implemented components have passed the current
developer regression baseline of 1668 tests.

The controlled benchmark has correctly classified
all 48 scenarios in dataset version 1.0.

These results establish a tested implementation
baseline within the defined laboratory scope.

Independent tester acceptance, broader observation
collection, team integration and production security
hardening remain necessary.
