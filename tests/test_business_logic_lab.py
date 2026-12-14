
import pytest

from lab.app import create_app


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True

    with app.test_client() as test_client:
        yield test_client


@pytest.mark.parametrize(
    "quantity",
    [1, 2, 3, 4, 5],
)
def test_secure_accepts_allowed_quantity(
    client,
    quantity,
):
    response = client.get(
        "/a06/business/secure",
        query_string={"quantity": quantity},
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["decision"] == "Accepted"
    assert data["quantity"] == quantity


@pytest.mark.parametrize(
    "quantity",
    [-1, 0, 6, 10],
)
def test_secure_rejects_prohibited_quantity(
    client,
    quantity,
):
    response = client.get(
        "/a06/business/secure",
        query_string={"quantity": quantity},
    )

    assert response.status_code == 422

    data = response.get_json()

    assert data["decision"] == "Rejected"
    assert data["quantity"] == quantity


@pytest.mark.parametrize(
    "quantity",
    [-1, 0, 1, 3, 5, 6, 10],
)
def test_insecure_accepts_quantity(
    client,
    quantity,
):
    response = client.get(
        "/a06/business/insecure",
        query_string={"quantity": quantity},
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["decision"] == "Accepted"
    assert data["quantity"] == quantity


@pytest.mark.parametrize(
    "quantity",
    [0, 3, 6],
)
def test_ambiguous_decision(
    client,
    quantity,
):
    response = client.get(
        "/a06/business/ambiguous",
        query_string={"quantity": quantity},
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["decision"] == "Unknown"
    assert data["quantity"] == quantity


@pytest.mark.parametrize(
    "endpoint",
    ["secure", "insecure", "ambiguous"],
)
@pytest.mark.parametrize(
    "quantity",
    ["", "abc", "1.5", "NaN"],
)
def test_invalid_quantity(
    client,
    endpoint,
    quantity,
):
    response = client.get(
        f"/a06/business/{endpoint}",
        query_string={"quantity": quantity},
    )

    assert response.status_code == 400

    assert (
        response.get_json()["decision"]
        == "Unknown"
    )


@pytest.mark.parametrize(
    "endpoint",
    ["secure", "insecure", "ambiguous"],
)
def test_missing_quantity(client, endpoint):
    response = client.get(
        f"/a06/business/{endpoint}"
    )

    assert response.status_code == 400

    assert (
        response.get_json()["decision"]
        == "Unknown"
    )


@pytest.mark.parametrize(
    "endpoint",
    ["secure", "insecure", "ambiguous"],
)
def test_duplicate_quantity(client, endpoint):
    response = client.get(
        f"/a06/business/{endpoint}"
        "?quantity=3&quantity=6"
    )

    assert response.status_code == 400

    assert (
        response.get_json()["decision"]
        == "Unknown"
    )


def test_existing_health_endpoint(client):
    response = client.get("/health")

    assert response.status_code == 200


def test_existing_home_endpoint(client):
    response = client.get("/")

    assert response.status_code == 200


def test_post_method_not_supported(client):
    response = client.post(
        "/a06/business/secure",
        data={"quantity": 6},
    )

    assert response.status_code == 405
