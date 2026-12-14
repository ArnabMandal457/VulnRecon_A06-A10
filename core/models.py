
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from urllib.parse import urlparse


class Severity(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class FindingStatus(str, Enum):
    POTENTIAL = "Potential"
    CONFIRMED = "Confirmed"
    NOT_TESTED = "Not Tested"


@dataclass
class ScanTarget:
    """Represents the website selected for scanning."""

    base_url: str

    def __post_init__(self):
        parsed = urlparse(self.base_url)

        if parsed.scheme not in ("http", "https"):
            raise ValueError("Target URL must use HTTP or HTTPS.")

        if not parsed.hostname:
            raise ValueError("A valid target hostname is required.")

        if parsed.username or parsed.password:
            raise ValueError("Credentials must not be included in the target URL.")

        # Remove a trailing slash for consistency.
        self.base_url = self.base_url.rstrip("/")


@dataclass
class ScanContext:
    """Information shared with every scanning module."""

    target: ScanTarget
    scan_id: str
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class Evidence:
    """Evidence supporting a security finding."""

    description: str
    source: str = ""
    observed_value: str = ""


@dataclass
class Finding:
    """A vulnerability or security observation."""

    module_id: str
    title: str
    description: str
    severity: Severity
    status: FindingStatus
    recommendation: str
    evidence: list[Evidence] = field(default_factory=list)
    affected_url: str = ""
    timestamp: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


@dataclass
class ScanResult:
    """The result produced by a scanning module."""

    module_id: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    completed: bool = True
