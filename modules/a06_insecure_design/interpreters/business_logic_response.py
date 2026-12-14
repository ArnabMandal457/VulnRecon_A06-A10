
import json

from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit

from requests import Response

from core.scope import ScanScope

from modules.a06_insecure_design.detectors.business_logic import (
    BusinessDecision,
    BusinessLogicObservation,
)


@dataclass(frozen=True)
class ResponseInterpretationResult:
    """Stores the interpreted observation and its reason."""

    observation: BusinessLogicObservation
    reason: str

    @property
    def conclusive(self) -> bool:
        return (
            self.observation.decision
            != BusinessDecision.UNKNOWN
        )


def reject_duplicate_keys(pairs):
    """Reject ambiguous JSON objects with duplicate keys."""

    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key.")

        result[key] = value

    return result


def reject_invalid_constant(value):
    """Reject non-standard JSON numeric constants."""

    raise ValueError("Invalid JSON constant.")


class BusinessLogicResponseInterpreter:
    """
    Interprets responses from the controlled A06
    business logic laboratory.

    This component does not perform HTTP requests.
    """

    MAX_BODY_BYTES = 64 * 1024

    def __init__(self, scope: ScanScope):

        if not isinstance(scope, ScanScope):
            raise TypeError(
                "scope must be a ScanScope object."
            )

        self.scope = scope

    def build_request_url(
        self,
        endpoint_url: str,
        tested_quantity: int,
    ) -> str:
        """Construct a scoped laboratory request URL."""

        if type(tested_quantity) is not int:
            raise ValueError(
                "Tested quantity must be an integer."
            )

        self.scope.validate(endpoint_url)

        parsed = urlsplit(endpoint_url)

        if parsed.hostname not in ("127.0.0.1", "::1"):
            raise ValueError(
                "Only local laboratory hosts are supported."
            )

        if "?" in endpoint_url or "#" in endpoint_url:
            raise ValueError(
                "Endpoint must not contain query "
                "parameters or fragments."
            )

        query = urlencode({
            "quantity": tested_quantity,
        })

        return f"{endpoint_url}?{query}"

    def interpret(
        self,
        response: Response,
        tested_quantity: int,
        endpoint_url: str,
    ) -> ResponseInterpretationResult:

        if not isinstance(response, Response):
            raise TypeError(
                "Expected a Requests Response object."
            )

        expected_request_url = self.build_request_url(
            endpoint_url,
            tested_quantity,
        )

        def make_result(decision, reason):

            observation = BusinessLogicObservation(
                value=tested_quantity,
                decision=decision,
                affected_url=endpoint_url,
            )

            return ResponseInterpretationResult(
                observation=observation,
                reason=reason,
            )

        def unknown(reason):
            return make_result(
                BusinessDecision.UNKNOWN,
                reason,
            )

        if response.history:
            return unknown(
                "Redirected responses are unsupported."
            )

        if not self.scope.is_allowed(response.url):
            return unknown(
                "Response URL is invalid or outside scope."
            )

        if response.url != expected_request_url:
            return unknown(
                "Response URL does not match "
                "the expected test request."
            )

        if response.status_code not in (200, 422):
            return unknown(
                "Unsupported HTTP response status."
            )

        content_type = response.headers.get(
            "Content-Type",
            "",
        )

        media_type = (
            content_type
            .split(";", 1)[0]
            .strip()
            .lower()
        )

        if media_type != "application/json":
            return unknown(
                "Response is not application/json."
            )

        body = response.content

        if len(body) > self.MAX_BODY_BYTES:
            return unknown(
                "Response exceeds interpreter size limit."
            )

        try:
            data = json.loads(
                body.decode("utf-8"),
                object_pairs_hook=reject_duplicate_keys,
                parse_constant=reject_invalid_constant,
            )

        except (
            ValueError,
            UnicodeError,
            RecursionError,
        ):
            return unknown(
                "Response contains invalid JSON."
            )

        if not isinstance(data, dict):
            return unknown(
                "JSON response must be an object."
            )

        if "quantity" not in data:
            return unknown(
                "Response quantity is missing."
            )

        if type(data["quantity"]) is not int:
            return unknown(
                "Response quantity must be an integer."
            )

        if data["quantity"] != tested_quantity:
            return unknown(
                "Response quantity does not match "
                "the tested quantity."
            )

        if "decision" not in data:
            return unknown(
                "Application decision is missing."
            )

        if not isinstance(data["decision"], str):
            return unknown(
                "Application decision must be a string."
            )

        decision = data["decision"]

        if (
            decision == BusinessDecision.ACCEPTED.value
            and response.status_code == 200
        ):
            return make_result(
                BusinessDecision.ACCEPTED,
                "Application reported acceptance "
                "of the tested quantity.",
            )

        if (
            decision == BusinessDecision.REJECTED.value
            and response.status_code == 422
        ):
            return make_result(
                BusinessDecision.REJECTED,
                "Application reported rejection "
                "of the tested quantity.",
            )

        if decision == BusinessDecision.UNKNOWN.value:
            return unknown(
                "Application reported an unknown decision."
            )

        return unknown(
            "Application decision is unsupported "
            "or inconsistent with the HTTP status."
        )
