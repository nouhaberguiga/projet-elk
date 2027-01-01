from unittest.mock import patch, MagicMock

import pytest

from app import create_app


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True

    with app.test_client() as client:
        yield client


def test_detect_alerts_success(client):
    fake_alerts = [{
        "source_ip": "203.0.113.10",
        "failed_attempts": 5,
        "alert_type": "multiple_failed_logins"
    }]

    with patch(
        "app.routes.alerts.detect_failed_logins",
        return_value=fake_alerts
    ):
        response = client.post("/api/alerts/detect")

    assert response.status_code == 200
    assert response.json["detected_count"] == 1
    assert response.json["alerts"][0]["failed_attempts"] == 5


def test_get_alerts_success(client):
    fake_db = MagicMock()
    fake_db.__getitem__.return_value.find.return_value.sort.return_value.limit.return_value = []

    with patch("app.routes.alerts.get_db", return_value=fake_db):
        response = client.get("/api/alerts")

    assert response.status_code == 200
    assert response.json["count"] == 0


def test_close_alert_invalid_id(client):
    response = client.patch("/api/alerts/invalid-id/close")

    assert response.status_code == 400
    assert response.json["status"] == "error"
