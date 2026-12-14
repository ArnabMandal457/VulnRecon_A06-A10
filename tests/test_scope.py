
import pytest

from core.models import ScanTarget
from core.scope import ScanScope, ScopeViolationError


@pytest.fixture
def scope():
    return ScanScope(
        ScanTarget("https://example.com")
    )


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "https://example.com/",
        "https://example.com/login",
        "https://example.com/api/users",
        "https://example.com/search?q=test",
        "https://EXAMPLE.COM",
        "https://example.com:443",
    ],
)
def test_allowed_urls(scope, url):
    assert scope.is_allowed(url) is True


@pytest.mark.parametrize(
    "url",
    [
        "https://another.com",
        "https://sub.example.com",
        "https://example.com.evil.com",
        "http://example.com",
        "https://example.com:8080",
        "ftp://example.com",
        "https://example.com@another.com",
        "https://user:password@example.com",
        "https://@example.com",
        "https://example.com:invalid",
        "https://example.com:99999",
        "https://example.com:0",
        "https://",
        "",
        "/login",
        "//another.com",
        "https://example.com\\@another.com",
        "https://example.com/\nlogin",
        "https://%65xample.com",
    ],
)
def test_blocked_urls(scope, url):
    assert scope.is_allowed(url) is False


def test_validate_allowed_url(scope):
    assert scope.validate(
        "https://example.com/login"
    ) is None


def test_validate_blocked_url(scope):
    with pytest.raises(ScopeViolationError):
        scope.validate("https://another.com")


def test_custom_port_allowed():
    scope = ScanScope(
        ScanTarget("https://example.com:8443")
    )

    assert scope.is_allowed(
        "https://example.com:8443/login"
    ) is True


def test_custom_port_mismatch():
    scope = ScanScope(
        ScanTarget("https://example.com:8443")
    )

    assert scope.is_allowed(
        "https://example.com:443"
    ) is False


def test_http_default_port():
    scope = ScanScope(
        ScanTarget("http://example.com")
    )

    assert scope.is_allowed(
        "http://example.com:80/login"
    ) is True


def test_invalid_target_port():
    with pytest.raises(ValueError):
        ScanScope(
            ScanTarget("https://example.com:99999")
        )


def test_non_string_url(scope):
    assert scope.is_allowed(None) is False
