
from urllib.parse import urlsplit

from core.models import ScanTarget


class ScopeViolationError(ValueError):
    """
    Raised when a requested URL is outside
    the approved scanning scope.
    """


class ScanScope:
    """
    Validates URLs against the approved target origin.
    """

    def __init__(self, target: ScanTarget):
        self.target = target
        self._allowed_origin = self._get_origin(
            target.base_url
        )

    @staticmethod
    def _get_origin(url: str) -> tuple[str, str, int]:
        """
        Extract the scheme, hostname and effective port.
        """
        if not isinstance(url, str) or not url:
            raise ValueError("URL must be a non-empty string.")

        if "\\" in url or any(
            character.isspace() or ord(character) < 32
            or ord(character) == 127
            for character in url
        ):
            raise ValueError("URL contains invalid characters.")

        parsed = urlsplit(url)

        scheme = parsed.scheme.lower()

        if scheme not in ("http", "https"):
            raise ValueError("Unsupported URL scheme.")

        if not parsed.hostname:
            raise ValueError("URL hostname is missing.")

        if (
            parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError(
                "Credentials are not allowed in URLs."
            )

        hostname = parsed.hostname.lower()

        if "%" in hostname:
            raise ValueError("Encoded hostnames are not allowed.")

        port = parsed.port

        if port is None:
            port = 443 if scheme == "https" else 80

        if not 1 <= port <= 65535:
            raise ValueError("Invalid port number.")

        return scheme, hostname, port

    def is_allowed(self, url: str) -> bool:
        """
        Return True if the URL matches the approved origin.
        """
        try:
            requested_origin = self._get_origin(url)

            return requested_origin == self._allowed_origin

        except (ValueError, TypeError):
            return False

    def validate(self, url: str) -> None:
        """
        Reject URLs that are outside the approved scope.
        """
        if not self.is_allowed(url):
            raise ScopeViolationError(
                "Requested URL is outside the approved scope "
                "or is invalid."
            )
