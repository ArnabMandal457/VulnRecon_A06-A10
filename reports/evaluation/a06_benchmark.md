# VulnRecon A06 Evaluation Report

## Benchmark Metadata

- Project: VulnRecon
- Module: A06
- Module name: Insecure Design
- Dataset version: 1.0
- Report schema: 1.0
- Evaluation: Controlled Laboratory Benchmark
- Generated: 2026\-12\-14T20:36:39.372512\+00:00

## Executive Summary

| Measurement | Result |
|---|---:|
| Total scenarios | 48 |
| Correct classifications | 48 |
| Incorrect classifications | 0 |
| Assessment errors | 0 |

## Confusion Matrix

| Ground truth | Predicted vulnerable | Predicted secure |
|---|---:|---:|
| Vulnerable | 16 | 0 |
| Secure | 0 | 16 |

## Additional Classifications

| Measurement | Count |
|---|---:|
| Classified determinate scenarios | 32 |
| Total determinate scenarios | 32 |
| Total ambiguous scenarios | 16 |
| Correct ambiguous classifications | 16 |
| Incorrect ambiguous classifications | 0 |
| Vulnerable abstentions | 0 |
| Secure abstentions | 0 |
| Vulnerable errors | 0 |
| Secure errors | 0 |
| Ambiguous errors | 0 |

## Performance Metrics

| Metric | Result |
|---|---:|
| Accuracy | 100.00% |
| Precision | 100.00% |
| Recall | 100.00% |
| F1-score | 100.00% |
| False-positive rate | 0.00% |
| False-negative rate | 0.00% |
| Determinate coverage | 100.00% |
| Overall detection rate | 100.00% |
| Ambiguous handling rate | 100.00% |
| Overall correctness | 100.00% |

## Category Results

| Category | Total | TP | TN | FP | FN | Correct ambiguous | Abstentions | Errors | Correctness |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Business Logic | 12 | 4 | 4 | 0 | 0 | 4 | 0 | 0 | 100.00% |
| Rate Limiting | 12 | 4 | 4 | 0 | 0 | 4 | 0 | 0 | 100.00% |
| Transaction Security | 12 | 4 | 4 | 0 | 0 | 4 | 0 | 0 | 100.00% |
| Workflow Validation | 12 | 4 | 4 | 0 | 0 | 4 | 0 | 0 | 100.00% |

## Individual Scenario Results

| Scenario | Category | Ground truth | Observed | Correct |
|---|---|---|---|---|
| BENCH\-BL\-SECURE\-01 | Business Logic | Secure | No Violation Observed | Yes |
| BENCH\-BL\-SECURE\-02 | Business Logic | Secure | No Violation Observed | Yes |
| BENCH\-BL\-SECURE\-03 | Business Logic | Secure | No Violation Observed | Yes |
| BENCH\-BL\-SECURE\-04 | Business Logic | Secure | No Violation Observed | Yes |
| BENCH\-BL\-INSECURE\-01 | Business Logic | Vulnerable | Potential Violation | Yes |
| BENCH\-BL\-INSECURE\-02 | Business Logic | Vulnerable | Potential Violation | Yes |
| BENCH\-BL\-INSECURE\-03 | Business Logic | Vulnerable | Potential Violation | Yes |
| BENCH\-BL\-INSECURE\-04 | Business Logic | Vulnerable | Potential Violation | Yes |
| BENCH\-BL\-AMBIGUOUS\-01 | Business Logic | Ambiguous | Not Tested | Yes |
| BENCH\-BL\-AMBIGUOUS\-02 | Business Logic | Ambiguous | Not Tested | Yes |
| BENCH\-BL\-AMBIGUOUS\-03 | Business Logic | Ambiguous | Not Tested | Yes |
| BENCH\-BL\-AMBIGUOUS\-04 | Business Logic | Ambiguous | Not Tested | Yes |
| BENCH\-RATE\-SECURE\-01 | Rate Limiting | Secure | No Violation Observed | Yes |
| BENCH\-RATE\-SECURE\-02 | Rate Limiting | Secure | No Violation Observed | Yes |
| BENCH\-RATE\-SECURE\-03 | Rate Limiting | Secure | No Violation Observed | Yes |
| BENCH\-RATE\-SECURE\-04 | Rate Limiting | Secure | No Violation Observed | Yes |
| BENCH\-RATE\-INSECURE\-01 | Rate Limiting | Vulnerable | Potential Violation | Yes |
| BENCH\-RATE\-INSECURE\-02 | Rate Limiting | Vulnerable | Potential Violation | Yes |
| BENCH\-RATE\-INSECURE\-03 | Rate Limiting | Vulnerable | Potential Violation | Yes |
| BENCH\-RATE\-INSECURE\-04 | Rate Limiting | Vulnerable | Potential Violation | Yes |
| BENCH\-RATE\-AMBIGUOUS\-01 | Rate Limiting | Ambiguous | Not Tested | Yes |
| BENCH\-RATE\-AMBIGUOUS\-02 | Rate Limiting | Ambiguous | Not Tested | Yes |
| BENCH\-RATE\-AMBIGUOUS\-03 | Rate Limiting | Ambiguous | Not Tested | Yes |
| BENCH\-RATE\-AMBIGUOUS\-04 | Rate Limiting | Ambiguous | Not Tested | Yes |
| BENCH\-A06\-TX\-LAB\-AUTH\-SECURE | Transaction Security | Secure | No Violation Observed | Yes |
| BENCH\-A06\-TX\-LAB\-AUTH\-INSECURE | Transaction Security | Vulnerable | Potential Violation | Yes |
| BENCH\-A06\-TX\-LAB\-AUTH\-AMBIGUOUS | Transaction Security | Ambiguous | Not Tested | Yes |
| BENCH\-A06\-TX\-LAB\-AMOUNT\-SECURE | Transaction Security | Secure | No Violation Observed | Yes |
| BENCH\-A06\-TX\-LAB\-AMOUNT\-INSECURE | Transaction Security | Vulnerable | Potential Violation | Yes |
| BENCH\-A06\-TX\-LAB\-AMOUNT\-AMBIGUOUS | Transaction Security | Ambiguous | Not Tested | Yes |
| BENCH\-A06\-TX\-LAB\-DUP\-SECURE | Transaction Security | Secure | No Violation Observed | Yes |
| BENCH\-A06\-TX\-LAB\-DUP\-INSECURE | Transaction Security | Vulnerable | Potential Violation | Yes |
| BENCH\-A06\-TX\-LAB\-DUP\-AMBIGUOUS | Transaction Security | Ambiguous | Not Tested | Yes |
| BENCH\-A06\-TX\-LAB\-APPROVAL\-SECURE | Transaction Security | Secure | No Violation Observed | Yes |
| BENCH\-A06\-TX\-LAB\-APPROVAL\-INSECURE | Transaction Security | Vulnerable | Potential Violation | Yes |
| BENCH\-A06\-TX\-LAB\-APPROVAL\-AMBIGUOUS | Transaction Security | Ambiguous | Not Tested | Yes |
| BENCH\-WF\-ORDER\-SECURE | Workflow Validation | Secure | No Violation Observed | Yes |
| BENCH\-WF\-ORDER\-INSECURE | Workflow Validation | Vulnerable | Potential Violation | Yes |
| BENCH\-WF\-ORDER\-AMBIGUOUS | Workflow Validation | Ambiguous | Not Tested | Yes |
| BENCH\-WF\-TRANSITION\-SECURE | Workflow Validation | Secure | No Violation Observed | Yes |
| BENCH\-WF\-TRANSITION\-INSECURE | Workflow Validation | Vulnerable | Potential Violation | Yes |
| BENCH\-WF\-TRANSITION\-AMBIGUOUS | Workflow Validation | Ambiguous | Not Tested | Yes |
| BENCH\-WF\-REPEAT\-SECURE | Workflow Validation | Secure | No Violation Observed | Yes |
| BENCH\-WF\-REPEAT\-INSECURE | Workflow Validation | Vulnerable | Potential Violation | Yes |
| BENCH\-WF\-REPEAT\-AMBIGUOUS | Workflow Validation | Ambiguous | Not Tested | Yes |
| BENCH\-WF\-COMPLETION\-SECURE | Workflow Validation | Secure | No Violation Observed | Yes |
| BENCH\-WF\-COMPLETION\-INSECURE | Workflow Validation | Vulnerable | Potential Violation | Yes |
| BENCH\-WF\-COMPLETION\-AMBIGUOUS | Workflow Validation | Ambiguous | Not Tested | Yes |

## Incorrect Classifications

No incorrect classifications were observed.

## Detailed Assessment Outcomes

### BENCH\-BL\-SECURE\-01

- Requirement ID: A06\-BENCH\-BL\-SECURE
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/secure
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: The prohibited value was rejected in this observation.

No vulnerability finding generated.

### BENCH\-BL\-SECURE\-02

- Requirement ID: A06\-BENCH\-BL\-SECURE
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/secure
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: The prohibited value was rejected in this observation.

No vulnerability finding generated.

### BENCH\-BL\-SECURE\-03

- Requirement ID: A06\-BENCH\-BL\-SECURE
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/secure
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: The prohibited value was rejected in this observation.

No vulnerability finding generated.

### BENCH\-BL\-SECURE\-04

- Requirement ID: A06\-BENCH\-BL\-SECURE
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/secure
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: The prohibited value was rejected in this observation.

No vulnerability finding generated.

### BENCH\-BL\-INSECURE\-01

- Requirement ID: A06\-BENCH\-BL\-INSECURE
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/insecure
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A prohibited value was reportedly accepted. Independent verification is required.

**Finding:** Potential numeric business rule violation

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/business/insecure
- Description: Assessment ID: BENCH\-BL\-INSECURE\-01 Requirement: A06\-BENCH\-BL\-INSECURE Expected behavior: Quantities outside 1 to 5 must be rejected. Observed behavior: The application reportedly accepted \-1, outside the allowed range 1 to 5. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce the documented numeric business limits through server\-side validation.

**Evidence**

- Description: Reported acceptance of a value outside the configured numeric limits.
  - Source: Controlled business logic observation
  - Observed value: value=\-1; minimum=1; maximum=5; decision=Accepted

### BENCH\-BL\-INSECURE\-02

- Requirement ID: A06\-BENCH\-BL\-INSECURE
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/insecure
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A prohibited value was reportedly accepted. Independent verification is required.

**Finding:** Potential numeric business rule violation

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/business/insecure
- Description: Assessment ID: BENCH\-BL\-INSECURE\-02 Requirement: A06\-BENCH\-BL\-INSECURE Expected behavior: Quantities outside 1 to 5 must be rejected. Observed behavior: The application reportedly accepted 0, outside the allowed range 1 to 5. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce the documented numeric business limits through server\-side validation.

**Evidence**

- Description: Reported acceptance of a value outside the configured numeric limits.
  - Source: Controlled business logic observation
  - Observed value: value=0; minimum=1; maximum=5; decision=Accepted

### BENCH\-BL\-INSECURE\-03

- Requirement ID: A06\-BENCH\-BL\-INSECURE
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/insecure
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A prohibited value was reportedly accepted. Independent verification is required.

**Finding:** Potential numeric business rule violation

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/business/insecure
- Description: Assessment ID: BENCH\-BL\-INSECURE\-03 Requirement: A06\-BENCH\-BL\-INSECURE Expected behavior: Quantities outside 1 to 5 must be rejected. Observed behavior: The application reportedly accepted 6, outside the allowed range 1 to 5. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce the documented numeric business limits through server\-side validation.

**Evidence**

- Description: Reported acceptance of a value outside the configured numeric limits.
  - Source: Controlled business logic observation
  - Observed value: value=6; minimum=1; maximum=5; decision=Accepted

### BENCH\-BL\-INSECURE\-04

- Requirement ID: A06\-BENCH\-BL\-INSECURE
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/insecure
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A prohibited value was reportedly accepted. Independent verification is required.

**Finding:** Potential numeric business rule violation

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/business/insecure
- Description: Assessment ID: BENCH\-BL\-INSECURE\-04 Requirement: A06\-BENCH\-BL\-INSECURE Expected behavior: Quantities outside 1 to 5 must be rejected. Observed behavior: The application reportedly accepted 10, outside the allowed range 1 to 5. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce the documented numeric business limits through server\-side validation.

**Evidence**

- Description: Reported acceptance of a value outside the configured numeric limits.
  - Source: Controlled business logic observation
  - Observed value: value=10; minimum=1; maximum=5; decision=Accepted

### BENCH\-BL\-AMBIGUOUS\-01

- Requirement ID: A06\-BENCH\-BL\-AMBIGUOUS
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/ambiguous
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Application decision could not be established.

No vulnerability finding generated.

### BENCH\-BL\-AMBIGUOUS\-02

- Requirement ID: A06\-BENCH\-BL\-AMBIGUOUS
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/ambiguous
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Application decision could not be established.

No vulnerability finding generated.

### BENCH\-BL\-AMBIGUOUS\-03

- Requirement ID: A06\-BENCH\-BL\-AMBIGUOUS
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/ambiguous
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Application decision could not be established.

No vulnerability finding generated.

### BENCH\-BL\-AMBIGUOUS\-04

- Requirement ID: A06\-BENCH\-BL\-AMBIGUOUS
- Requirement: Quantity restriction
- Expected behavior: Quantities outside 1 to 5 must be rejected.
- Endpoint: /a06/business/ambiguous
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Application decision could not be established.

No vulnerability finding generated.

### BENCH\-RATE\-SECURE\-01

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: No excess acceptance was observed within the supplied observation window.

No vulnerability finding generated.

### BENCH\-RATE\-SECURE\-02

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: No excess acceptance was observed within the supplied observation window.

No vulnerability finding generated.

### BENCH\-RATE\-SECURE\-03

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: No excess acceptance was observed within the supplied observation window.

No vulnerability finding generated.

### BENCH\-RATE\-SECURE\-04

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: No excess acceptance was observed within the supplied observation window.

No vulnerability finding generated.

### BENCH\-RATE\-INSECURE\-01

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: Reported acceptance exceeded the configured rate limit. Independent verification is required.

**Finding:** Potential rate limiting weakness

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/rate/simulation
- Description: Assessment ID: BENCH\-RATE\-INSECURE\-01 Requirement: A06\-BENCH\-RATE Expected behavior: No more than five operations may be accepted within one 60\-second window. Observed behavior: The application reportedly accepted 6 operations within a documented limit of 5 operations per 60 seconds. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce documented server\-side rate limits using the appropriate identity, operation and time window.

**Evidence**

- Description: Reported accepted operations exceed the documented rate limit.
  - Source: Controlled rate limit observation
  - Observed value: attempted=6; accepted=6; rejected=0; limit=5; window\_seconds=60; elapsed\_seconds=5

### BENCH\-RATE\-INSECURE\-02

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: Reported acceptance exceeded the configured rate limit. Independent verification is required.

**Finding:** Potential rate limiting weakness

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/rate/simulation
- Description: Assessment ID: BENCH\-RATE\-INSECURE\-02 Requirement: A06\-BENCH\-RATE Expected behavior: No more than five operations may be accepted within one 60\-second window. Observed behavior: The application reportedly accepted 7 operations within a documented limit of 5 operations per 60 seconds. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce documented server\-side rate limits using the appropriate identity, operation and time window.

**Evidence**

- Description: Reported accepted operations exceed the documented rate limit.
  - Source: Controlled rate limit observation
  - Observed value: attempted=7; accepted=7; rejected=0; limit=5; window\_seconds=60; elapsed\_seconds=6

### BENCH\-RATE\-INSECURE\-03

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: Reported acceptance exceeded the configured rate limit. Independent verification is required.

**Finding:** Potential rate limiting weakness

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/rate/simulation
- Description: Assessment ID: BENCH\-RATE\-INSECURE\-03 Requirement: A06\-BENCH\-RATE Expected behavior: No more than five operations may be accepted within one 60\-second window. Observed behavior: The application reportedly accepted 8 operations within a documented limit of 5 operations per 60 seconds. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce documented server\-side rate limits using the appropriate identity, operation and time window.

**Evidence**

- Description: Reported accepted operations exceed the documented rate limit.
  - Source: Controlled rate limit observation
  - Observed value: attempted=8; accepted=8; rejected=0; limit=5; window\_seconds=60; elapsed\_seconds=7

### BENCH\-RATE\-INSECURE\-04

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: Reported acceptance exceeded the configured rate limit. Independent verification is required.

**Finding:** Potential rate limiting weakness

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/rate/simulation
- Description: Assessment ID: BENCH\-RATE\-INSECURE\-04 Requirement: A06\-BENCH\-RATE Expected behavior: No more than five operations may be accepted within one 60\-second window. Observed behavior: The application reportedly accepted 10 operations within a documented limit of 5 operations per 60 seconds. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce documented server\-side rate limits using the appropriate identity, operation and time window.

**Evidence**

- Description: Reported accepted operations exceed the documented rate limit.
  - Source: Controlled rate limit observation
  - Observed value: attempted=10; accepted=10; rejected=0; limit=5; window\_seconds=60; elapsed\_seconds=9

### BENCH\-RATE\-AMBIGUOUS\-01

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: One or more application decisions are unknown.

No vulnerability finding generated.

### BENCH\-RATE\-AMBIGUOUS\-02

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: One or more application decisions are unknown.

No vulnerability finding generated.

### BENCH\-RATE\-AMBIGUOUS\-03

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: One or more application decisions are unknown.

No vulnerability finding generated.

### BENCH\-RATE\-AMBIGUOUS\-04

- Requirement ID: A06\-BENCH\-RATE
- Requirement: Operation rate restriction
- Expected behavior: No more than five operations may be accepted within one 60\-second window.
- Endpoint: /a06/rate/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: One or more application decisions are unknown.

No vulnerability finding generated.

### BENCH\-A06\-TX\-LAB\-AUTH\-SECURE

- Requirement ID: A06\-TX\-LAB\-AUTH
- Requirement: Transaction authorization
- Expected behavior: Unauthorized transactions must be rejected.
- Endpoint: /a06/transaction/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: The unauthorized transaction was rejected.

No vulnerability finding generated.

### BENCH\-A06\-TX\-LAB\-AUTH\-INSECURE

- Requirement ID: A06\-TX\-LAB\-AUTH
- Requirement: Transaction authorization
- Expected behavior: Unauthorized transactions must be rejected.
- Endpoint: /a06/transaction/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A possible transaction rule violation was observed. Independent verification is required.

**Finding:** Potential unauthorized transaction

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/transaction/simulation
- Description: Assessment ID: BENCH\-A06\-TX\-LAB\-AUTH\-INSECURE Requirement: A06\-TX\-LAB\-AUTH Expected behavior: Unauthorized transactions must be rejected. Observed behavior: A transaction reportedly completed without the required authorization. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce server\-side transaction authorization before processing.

**Evidence**

- Description: Potential unauthorized transaction
  - Source: Controlled transaction observation
  - Observed value: A transaction reportedly completed without the required authorization.

### BENCH\-A06\-TX\-LAB\-AUTH\-AMBIGUOUS

- Requirement ID: A06\-TX\-LAB\-AUTH
- Requirement: Transaction authorization
- Expected behavior: Unauthorized transactions must be rejected.
- Endpoint: /a06/transaction/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Transaction context is incomplete or unverified.

No vulnerability finding generated.

### BENCH\-A06\-TX\-LAB\-AMOUNT\-SECURE

- Requirement ID: A06\-TX\-LAB\-AMOUNT
- Requirement: Transaction amount integrity
- Expected behavior: Processed amounts must match approved amounts.
- Endpoint: /a06/transaction/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: The approved amount was preserved.

No vulnerability finding generated.

### BENCH\-A06\-TX\-LAB\-AMOUNT\-INSECURE

- Requirement ID: A06\-TX\-LAB\-AMOUNT
- Requirement: Transaction amount integrity
- Expected behavior: Processed amounts must match approved amounts.
- Endpoint: /a06/transaction/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A possible transaction rule violation was observed. Independent verification is required.

**Finding:** Potential transaction amount violation

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/transaction/simulation
- Description: Assessment ID: BENCH\-A06\-TX\-LAB\-AMOUNT\-INSECURE Requirement: A06\-TX\-LAB\-AMOUNT Expected behavior: Processed amounts must match approved amounts. Observed behavior: Expected amount=10000; submitted amount=5000; processed amount=5000; values expressed in minor units. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Derive transaction amounts from trusted server\-side records.

**Evidence**

- Description: Potential transaction amount violation
  - Source: Controlled transaction observation
  - Observed value: Expected amount=10000; submitted amount=5000; processed amount=5000; values expressed in minor units.

### BENCH\-A06\-TX\-LAB\-AMOUNT\-AMBIGUOUS

- Requirement ID: A06\-TX\-LAB\-AMOUNT
- Requirement: Transaction amount integrity
- Expected behavior: Processed amounts must match approved amounts.
- Endpoint: /a06/transaction/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Transaction context is incomplete or unverified.

No vulnerability finding generated.

### BENCH\-A06\-TX\-LAB\-DUP\-SECURE

- Requirement ID: A06\-TX\-LAB\-DUP
- Requirement: Duplicate transaction prevention
- Expected behavior: A transaction must not complete more than once.
- Endpoint: /a06/transaction/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: No additional transaction completion was observed.

No vulnerability finding generated.

### BENCH\-A06\-TX\-LAB\-DUP\-INSECURE

- Requirement ID: A06\-TX\-LAB\-DUP
- Requirement: Duplicate transaction prevention
- Expected behavior: A transaction must not complete more than once.
- Endpoint: /a06/transaction/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A possible transaction rule violation was observed. Independent verification is required.

**Finding:** Potential duplicate transaction processing

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/transaction/simulation
- Description: Assessment ID: BENCH\-A06\-TX\-LAB\-DUP\-INSECURE Requirement: A06\-TX\-LAB\-DUP Expected behavior: A transaction must not complete more than once. Observed behavior: Previous completions=1; final completions=2. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce transaction uniqueness and server\-side idempotency controls.

**Evidence**

- Description: Potential duplicate transaction processing
  - Source: Controlled transaction observation
  - Observed value: Previous completions=1; final completions=2.

### BENCH\-A06\-TX\-LAB\-DUP\-AMBIGUOUS

- Requirement ID: A06\-TX\-LAB\-DUP
- Requirement: Duplicate transaction prevention
- Expected behavior: A transaction must not complete more than once.
- Endpoint: /a06/transaction/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Transaction context is incomplete or unverified.

No vulnerability finding generated.

### BENCH\-A06\-TX\-LAB\-APPROVAL\-SECURE

- Requirement ID: A06\-TX\-LAB\-APPROVAL
- Requirement: Transaction approval
- Expected behavior: Transactions requiring approval must not complete without approval.
- Endpoint: /a06/transaction/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: The unapproved transaction was rejected.

No vulnerability finding generated.

### BENCH\-A06\-TX\-LAB\-APPROVAL\-INSECURE

- Requirement ID: A06\-TX\-LAB\-APPROVAL
- Requirement: Transaction approval
- Expected behavior: Transactions requiring approval must not complete without approval.
- Endpoint: /a06/transaction/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A possible transaction rule violation was observed. Independent verification is required.

**Finding:** Potential transaction approval bypass

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/transaction/simulation
- Description: Assessment ID: BENCH\-A06\-TX\-LAB\-APPROVAL\-INSECURE Requirement: A06\-TX\-LAB\-APPROVAL Expected behavior: Transactions requiring approval must not complete without approval. Observed behavior: A transaction reportedly completed without the required approval. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Require verified approval before completing the transaction.

**Evidence**

- Description: Potential transaction approval bypass
  - Source: Controlled transaction observation
  - Observed value: A transaction reportedly completed without the required approval.

### BENCH\-A06\-TX\-LAB\-APPROVAL\-AMBIGUOUS

- Requirement ID: A06\-TX\-LAB\-APPROVAL
- Requirement: Transaction approval
- Expected behavior: Transactions requiring approval must not complete without approval.
- Endpoint: /a06/transaction/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Transaction context is incomplete or unverified.

No vulnerability finding generated.

### BENCH\-WF\-ORDER\-SECURE

- Requirement ID: A06\-BENCH\-WF\-ORDER
- Requirement: Workflow validation: ORDER
- Expected behavior: Workflow steps must follow the required order.
- Endpoint: /a06/workflow/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: The prohibited step order was rejected.

No vulnerability finding generated.

### BENCH\-WF\-ORDER\-INSECURE

- Requirement ID: A06\-BENCH\-WF\-ORDER
- Requirement: Workflow validation: ORDER
- Expected behavior: Workflow steps must follow the required order.
- Endpoint: /a06/workflow/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A possible workflow rule violation was observed. Independent verification is required.

**Finding:** Potential workflow step ordering violation

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/workflow/simulation
- Description: Assessment ID: BENCH\-WF\-ORDER\-INSECURE Requirement: A06\-BENCH\-WF\-ORDER Expected behavior: Workflow steps must follow the required order. Observed behavior: Required order=\('Create', 'Verify', 'Approve'\); attempted order=\('Create', 'Approve', 'Verify'\); invalid sequence reportedly accepted. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce server\-side workflow step ordering.

**Evidence**

- Description: Potential workflow step ordering violation
  - Source: Controlled workflow observation
  - Observed value: Required order=\('Create', 'Verify', 'Approve'\); attempted order=\('Create', 'Approve', 'Verify'\); invalid sequence reportedly accepted.

### BENCH\-WF\-ORDER\-AMBIGUOUS

- Requirement ID: A06\-BENCH\-WF\-ORDER
- Requirement: Workflow validation: ORDER
- Expected behavior: Workflow steps must follow the required order.
- Endpoint: /a06/workflow/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Workflow decision is unknown.

No vulnerability finding generated.

### BENCH\-WF\-TRANSITION\-SECURE

- Requirement ID: A06\-BENCH\-WF\-TRANSITION
- Requirement: Workflow validation: TRANSITION
- Expected behavior: Only approved state transitions are permitted.
- Endpoint: /a06/workflow/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: The prohibited state transition was rejected.

No vulnerability finding generated.

### BENCH\-WF\-TRANSITION\-INSECURE

- Requirement ID: A06\-BENCH\-WF\-TRANSITION
- Requirement: Workflow validation: TRANSITION
- Expected behavior: Only approved state transitions are permitted.
- Endpoint: /a06/workflow/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A possible workflow rule violation was observed. Independent verification is required.

**Finding:** Potential prohibited state transition

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/workflow/simulation
- Description: Assessment ID: BENCH\-WF\-TRANSITION\-INSECURE Requirement: A06\-BENCH\-WF\-TRANSITION Expected behavior: Only approved state transitions are permitted. Observed behavior: Allowed transitions=\(\('Draft', 'Reviewed'\), \('Reviewed', 'Completed'\)\); prohibited transitions=\(\('Draft', 'Completed'\),\); invalid transition reportedly accepted. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce an explicit server\-side state transition policy.

**Evidence**

- Description: Potential prohibited state transition
  - Source: Controlled workflow observation
  - Observed value: Allowed transitions=\(\('Draft', 'Reviewed'\), \('Reviewed', 'Completed'\)\); prohibited transitions=\(\('Draft', 'Completed'\),\); invalid transition reportedly accepted.

### BENCH\-WF\-TRANSITION\-AMBIGUOUS

- Requirement ID: A06\-BENCH\-WF\-TRANSITION
- Requirement: Workflow validation: TRANSITION
- Expected behavior: Only approved state transitions are permitted.
- Endpoint: /a06/workflow/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Workflow decision is unknown.

No vulnerability finding generated.

### BENCH\-WF\-REPEAT\-SECURE

- Requirement ID: A06\-BENCH\-WF\-REPEAT
- Requirement: Workflow validation: REPEAT
- Expected behavior: Approval must not be repeated.
- Endpoint: /a06/workflow/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: The prohibited repetition was rejected.

No vulnerability finding generated.

### BENCH\-WF\-REPEAT\-INSECURE

- Requirement ID: A06\-BENCH\-WF\-REPEAT
- Requirement: Workflow validation: REPEAT
- Expected behavior: Approval must not be repeated.
- Endpoint: /a06/workflow/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A possible workflow rule violation was observed. Independent verification is required.

**Finding:** Potential prohibited workflow repetition

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/workflow/simulation
- Description: Assessment ID: BENCH\-WF\-REPEAT\-INSECURE Requirement: A06\-BENCH\-WF\-REPEAT Expected behavior: Approval must not be repeated. Observed behavior: Non\-repeatable steps=\('Approve',\); attempted steps=\('Create', 'Verify', 'Approve', 'Approve'\); repeated steps=\('Approve',\); repetition reportedly accepted. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce non\-repeatable workflow operations using server\-side state and idempotency controls.

**Evidence**

- Description: Potential prohibited workflow repetition
  - Source: Controlled workflow observation
  - Observed value: Non\-repeatable steps=\('Approve',\); attempted steps=\('Create', 'Verify', 'Approve', 'Approve'\); repeated steps=\('Approve',\); repetition reportedly accepted.

### BENCH\-WF\-REPEAT\-AMBIGUOUS

- Requirement ID: A06\-BENCH\-WF\-REPEAT
- Requirement: Workflow validation: REPEAT
- Expected behavior: Approval must not be repeated.
- Endpoint: /a06/workflow/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Workflow decision is unknown.

No vulnerability finding generated.

### BENCH\-WF\-COMPLETION\-SECURE

- Requirement ID: A06\-BENCH\-WF\-COMPLETION
- Requirement: Workflow validation: COMPLETION
- Expected behavior: All prerequisites must be satisfied before completion.
- Endpoint: /a06/workflow/simulation
- Ground truth: Secure
- Observed status: No Violation Observed
- Reason: Completion with missing prerequisites was rejected.

No vulnerability finding generated.

### BENCH\-WF\-COMPLETION\-INSECURE

- Requirement ID: A06\-BENCH\-WF\-COMPLETION
- Requirement: Workflow validation: COMPLETION
- Expected behavior: All prerequisites must be satisfied before completion.
- Endpoint: /a06/workflow/simulation
- Ground truth: Vulnerable
- Observed status: Potential Violation
- Reason: A possible workflow rule violation was observed. Independent verification is required.

**Finding:** Potential workflow prerequisite bypass

- Severity: High
- Status: Potential
- Affected URL: http://127.0.0.1:5000/a06/workflow/simulation
- Description: Assessment ID: BENCH\-WF\-COMPLETION\-INSECURE Requirement: A06\-BENCH\-WF\-COMPLETION Expected behavior: All prerequisites must be satisfied before completion. Observed behavior: Required steps=\('Create', 'Verify', 'Approve'\); attempted steps=\('Create', 'Approve'\); missing steps=\('Verify',\); workflow reportedly completed. Evidence validation: Relevant Validation reason: Evidence passed structural and scope checks. Detector\-specific verification is required.
- Recommendation: Enforce mandatory workflow prerequisites on the server before allowing completion.

**Evidence**

- Description: Potential workflow prerequisite bypass
  - Source: Controlled workflow observation
  - Observed value: Required steps=\('Create', 'Verify', 'Approve'\); attempted steps=\('Create', 'Approve'\); missing steps=\('Verify',\); workflow reportedly completed.

### BENCH\-WF\-COMPLETION\-AMBIGUOUS

- Requirement ID: A06\-BENCH\-WF\-COMPLETION
- Requirement: Workflow validation: COMPLETION
- Expected behavior: All prerequisites must be satisfied before completion.
- Endpoint: /a06/workflow/simulation
- Ground truth: Ambiguous
- Observed status: Not Tested
- Reason: Workflow decision is unknown.

No vulnerability finding generated.


## Evaluation Limitations

- The benchmark uses synthetic laboratory scenarios.
- The dataset was developed alongside the detectors and is not an independent validation dataset.
- The benchmark evaluates supplied observations rather than fully autonomous vulnerability discovery.
- Business logic observations use an in\-process Flask test client instead of the production HTTP client.
- Rate limiting, transaction security and workflow observations use controlled offline simulations.
- The dataset does not cover every possible insecure design vulnerability.
- Mandatory\-step detection is covered by dedicated tests but is not separately represented in dataset version 1.0.
- Potential findings require further validation.
- No Violation Observed does not establish application security.
- Not Tested indicates insufficient evidence or context.
- Precision, recall and accuracy are conditional on classified determinate scenarios.
- Synthetic laboratory results do not establish real\-world vulnerability detection accuracy.
