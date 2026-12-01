import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import API_KEY, app
from app import main
from app.models import User
from app.security import hash_password, create_access_token


@pytest.fixture
def client(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    monkeypatch.setattr(main, "SessionLocal", TestingSession)
    Base.metadata.create_all(engine)
    with TestingSession() as setup_db:
        setup_db.add(User(username="test-analyst", password_hash=hash_password("test-password"), is_active=True))
        setup_db.commit()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        test_client.headers.update({"X-API-Key": API_KEY, "Authorization": f"Bearer {create_access_token('test-analyst')}"})
        yield test_client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)


def sample_alert():
    return {
        "source_ip": "192.0.2.14",
        "destination_ip": "198.51.100.8",
        "destination_port": 22,
        "protocol": "tcp",
        "attack_type": "ml_intrusion",
        "severity": "block",
        "attack_probability": 0.91,
        "confidence": 0.91,
        "decision_threshold": 0.4,
        "action": "blocked",
        "model_version": "test-model",
        "evidence": {"feature_values": {"count": 8}, "explanation_scope": "test evidence"},
    }


def test_ingest_status_notes_and_explanation(client):
    created = client.post("/api/v1/ingest/alerts", json=sample_alert())
    assert created.status_code == 201
    alert_id = created.json()["id"]

    listing = client.get("/api/v1/alerts?status=open&severity=block")
    assert listing.status_code == 200
    assert listing.json()[0]["id"] == alert_id

    updated = client.patch(f"/api/v1/alerts/{alert_id}/status", json={"status": "investigating"})
    assert updated.status_code == 200
    assert updated.json()["status"] == "investigating"

    note = client.post(f"/api/v1/alerts/{alert_id}/notes", json={"body": "Reviewed the SSH connection pattern."})
    assert note.status_code == 201

    explanation = client.get(f"/api/v1/alerts/{alert_id}/explanation").json()
    assert explanation["attack_probability"] == 0.91
    assert explanation["evidence"]["feature_values"]["count"] == 8

    activity = client.get(f"/api/v1/alerts/{alert_id}/activity").json()
    assert [event["event_type"] for event in activity["events"]] == ["created", "status_changed", "note_added"]
    assert activity["events"][1]["actor"] == "test-analyst"
    assert activity["notes"][0]["body"].startswith("Reviewed")


def test_rejects_invalid_status_transition(client):
    alert_id = client.post("/api/v1/ingest/alerts", json=sample_alert()).json()["id"]
    response = client.patch(f"/api/v1/alerts/{alert_id}/status", json={"status": "false_positive"})
    assert response.status_code == 200
    invalid = client.patch(f"/api/v1/alerts/{alert_id}/status", json={"status": "investigating"})
    assert invalid.status_code == 409


def test_analytics_aggregate_persisted_alerts(client):
    client.post("/api/v1/ingest/alerts", json=sample_alert())
    second = sample_alert()
    second.update(source_ip="192.0.2.15", attack_type="dos_attack", severity="alert", attack_probability=0.72)
    client.post("/api/v1/ingest/alerts", json=second)

    summary = client.get("/api/v1/analytics/summary").json()
    assert summary["total"] == 2
    assert summary["by_severity"] == {"alert": 1, "block": 1}
    assert summary["by_status"] == {"open": 2}
    assert len(client.get("/api/v1/analytics/timeseries?interval=hour").json()["points"]) == 1
    breakdown = client.get("/api/v1/analytics/breakdown?group_by=attack_type").json()
    assert {item["key"] for item in breakdown["items"]} == {"ml_intrusion", "dos_attack"}
    assert len(client.get("/api/v1/analytics/top-sources").json()["items"]) == 2


def test_api_key_required(client):
    response = client.post("/api/v1/ingest/alerts", json=sample_alert(), headers={"X-API-Key": "wrong"})
    assert response.status_code == 401


def test_login_returns_bearer_token(client):
    response = client.post("/api/v1/auth/login", json={"username": "test-analyst", "password": "test-password"})
    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"
    assert response.json()["access_token"]


def test_analyst_routes_require_bearer_token(client):
    response = client.get("/api/v1/analytics/summary", headers={"Authorization": ""})
    assert response.status_code == 401


def test_websocket_requires_a_valid_first_message_token(client, monkeypatch):
    monkeypatch.setattr(main, "REDIS_URL", None)
    with pytest.raises(WebSocketDisconnect) as closed:
        with client.websocket_connect("/ws/alerts") as websocket:
            websocket.send_json({"access_token": "invalid"})
            websocket.receive_json()
    assert closed.value.code == 4401


def test_websocket_authenticates_before_reporting_missing_redis(client, monkeypatch):
    monkeypatch.setattr(main, "REDIS_URL", None)
    token = create_access_token("test-analyst")
    with pytest.raises(WebSocketDisconnect) as closed:
        with client.websocket_connect("/ws/alerts") as websocket:
            websocket.send_json({"access_token": token})
            websocket.receive_json()
    assert closed.value.code == 1013
