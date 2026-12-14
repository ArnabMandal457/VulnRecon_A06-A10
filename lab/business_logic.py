
from flask import Blueprint, jsonify, request


business_logic_lab = Blueprint(
    "business_logic_lab",
    __name__,
    url_prefix="/a06/business",
)


MINIMUM_QUANTITY = 1
MAXIMUM_QUANTITY = 5


def get_quantity():
    """Read one integer quantity from the request."""

    values = request.args.getlist("quantity")

    if len(values) != 1:
        return None

    try:
        return int(values[0])

    except (ValueError, TypeError):
        return None


def invalid_quantity_response():
    """Return a response for malformed input."""

    return jsonify({
        "decision": "Unknown",
        "reason": "Invalid quantity input",
    }), 400


@business_logic_lab.get("/secure")
def secure_checkout():
    """
    Simulate a checkout that correctly enforces
    the documented business rule.
    """

    quantity = get_quantity()

    if quantity is None:
        return invalid_quantity_response()

    if not (
        MINIMUM_QUANTITY
        <= quantity
        <= MAXIMUM_QUANTITY
    ):
        return jsonify({
            "quantity": quantity,
            "decision": "Rejected",
            "reason": "Quantity outside allowed limits",
        }), 422

    return jsonify({
        "quantity": quantity,
        "decision": "Accepted",
        "reason": "Quantity within allowed limits",
    }), 200


@business_logic_lab.get("/insecure")
def insecure_checkout():
    """
    Intentionally insecure local simulation.

    Numeric business limits are not enforced.
    No real transaction is performed.
    """

    quantity = get_quantity()

    if quantity is None:
        return invalid_quantity_response()

    return jsonify({
        "quantity": quantity,
        "decision": "Accepted",
        "reason": "Simulated quantity accepted",
    }), 200


@business_logic_lab.get("/ambiguous")
def ambiguous_checkout():
    """Simulate an inconclusive application response."""

    quantity = get_quantity()

    if quantity is None:
        return invalid_quantity_response()

    return jsonify({
        "quantity": quantity,
        "decision": "Unknown",
        "reason": "Application decision unavailable",
    }), 200
