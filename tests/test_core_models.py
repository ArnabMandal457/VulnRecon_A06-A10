import pytest
from datetime import timezone

from core.models import (
    ScanTarget,
    ScanContext,
    Evidence,
    Finding,
    FindingStatus,
    Severity,
    ScanResult,
)


def test_valid_https_target():
    target = ScanTarget("https://example.com")

    assert target.base_url == "https://example.com"


def test_valid_http_target():
    target = ScanTarget("http://example.com")

    assert target.base_url == "http://example.com"


def test_trailing_slash_is_removed():
    target = ScanTarget("https://example.com/")

    assert target.base_url == "https://example.com"


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com",
        "example.com",
        "https://",
        "",
    ],
)
def test_invalid_target_urls_are_rejected(url):
    with pytest.raises(ValueError):
        ScanTarget(url)


def test_credentials_in_url_are_rejected():
    with pytest.raises(ValueError):
        ScanTarget("https://user:password@example.com")


def test_scan_context_defaults():
    target = ScanTarget("https://example.com")
    context = ScanContext(
        target=target,
        scan_id="test-scan-001",
    )

    assert context.target == target
    assert context.scan_id == "test-scan-001"
    assert context.options == {}


def test_evidence_defaults():
    evidence = Evidence(description="Test evidence")

    assert evidence.description == "Test evidence"
    assert evidence.source == ""
    assert evidence.observed_value == ""


def test_finding_creation():
    finding = Finding(
        module_id="A06",
        title="Test finding",
        description="A test security observation",
        severity=Severity.MEDIUM,
        status=FindingStatus.POTENTIAL,
        recommendation="Review the application behavior.",
    )

    assert finding.module_id == "A06"
    assert finding.severity == Severity.MEDIUM
    assert finding.status == FindingStatus.POTENTIAL
    assert finding.evidence == []
    assert finding.timestamp.tzinfo == timezone.utc


def test_scan_result_defaults():
    result = ScanResult(module_id="A06")

    assert result.module_id == "A06"
    assert result.findings == []
    assert result.errors == []
    assert result.completed is True