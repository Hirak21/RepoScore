from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
TOKEN = {"Authorization": "Bearer test-token"}


def test_health() -> None:
    assert client.get("/health").json() == {"status": "ok"}


def test_list_rooms() -> None:
    response = client.get("/api/rooms")
    assert response.status_code == 200
    assert response.json()[0]["number"] == "101"


def test_create_requires_token() -> None:
    assert client.post("/api/rooms", json={"id": "r2", "number": "102"}).status_code == 401


def test_create_room() -> None:
    response = client.post("/api/rooms", json={"id": "r2", "number": "102"}, headers=TOKEN)
    assert response.status_code == 200
    assert response.json()["number"] == "102"


def test_invalid_status_rejected() -> None:
    payload = {"id": "r3", "number": "103", "status": "exploded"}
    assert client.post("/api/rooms", json=payload, headers=TOKEN).status_code == 422
