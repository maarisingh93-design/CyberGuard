"""Automated tests for CyberGuard. Run from the project folder with:

    python -m pytest tests/ -q

Every test uses a temporary database, so real data is never touched.
"""
import json
import sqlite3
from pathlib import Path

import pytest

from app import db, main

TESTS_DIR = Path(__file__).resolve().parent
PASSWORD = "correct-horse-battery"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    db.init_db()
    db.create_user("tester", PASSWORD, role="analyst")
    main.failed_logins.clear()
    main.app.config["TESTING"] = True
    return main.app.test_client()


def login(client, username="tester", password=PASSWORD):
    return client.post("/login", data={"username": username, "password": password})


def load_sample(name):
    path = TESTS_DIR / f"sample_{name}.json"
    if not path.exists():
        pytest.skip(f"{path.name} not found (run src/10_make_samples.py)")
    return json.loads(path.read_text())


# --- public pages ---------------------------------------------------------

def test_health_and_login_page_are_public(client):
    assert client.get("/health").status_code == 200
    assert client.get("/login").status_code == 200


def test_security_headers_are_sent(client):
    headers = client.get("/login").headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "same-origin"


# --- protection -----------------------------------------------------------

@pytest.mark.parametrize("path", ["/dashboard", "/models", "/report.pdf"])
def test_pages_redirect_to_login_when_signed_out(client, path):
    response = client.get(path)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


@pytest.mark.parametrize("path", ["/api/history", "/api/simulate", "/predict", "/predict_batch"])
def test_api_returns_401_when_signed_out(client, path):
    response = client.get(path) if path.startswith("/api") else client.post(path, json={})
    assert response.status_code == 401
    assert response.get_json() == {"error": "Login required"}


# --- login ----------------------------------------------------------------

def test_wrong_password_and_unknown_user_get_the_same_message(client):
    wrong_password = login(client, password="wrong-password-1")
    unknown_user = login(client, username="nobody")
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert b"Invalid username or password" in wrong_password.data
    assert b"Invalid username or password" in unknown_user.data


def test_login_logout_flow(client):
    response = login(client)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/dashboard")
    assert client.get("/dashboard").status_code == 200
    assert client.post("/logout").status_code == 302
    assert client.get("/dashboard").status_code == 302


def test_lockout_after_five_failed_attempts(client):
    for _ in range(5):
        assert login(client, username="intruder", password="guess-guess-1").status_code == 401
    assert login(client, username="intruder", password="guess-guess-1").status_code == 429


def test_session_is_not_extended_by_activity(client):
    login(client)
    response = client.get("/api/history")
    assert response.status_code == 200
    assert "Set-Cookie" not in response.headers


def test_short_password_and_duplicate_username_are_rejected(client):
    with pytest.raises(ValueError):
        db.create_user("another", "short")
    with pytest.raises(ValueError):
        db.create_user("tester", PASSWORD)


# --- prediction API -------------------------------------------------------

def test_predict_rejects_bad_input(client):
    login(client)
    assert client.post("/predict", json={"features": {"Protocol": 6}}).status_code == 400
    assert client.post("/predict", data="hello", content_type="application/json").status_code == 400
    assert client.get("/predict").status_code == 405


def test_batch_rejects_bad_input(client):
    login(client)
    assert client.post("/predict_batch", json={"flows": []}).status_code == 400
    response = client.post("/predict_batch", json={"flows": [{"Protocol": 6}]})
    assert response.status_code == 400
    assert "Flow 0" in response.get_json()["error"]


def test_predict_benign_and_attack_samples(client):
    login(client)
    benign = client.post("/predict", json=load_sample("benign")).get_json()
    attack = client.post("/predict", json=load_sample("ddos")).get_json()
    assert benign["prediction"] == "Normal" and benign["risk"] == "None"
    assert attack["prediction"] == "Attack" and attack["risk"] in ("High", "Medium")


def test_risk_is_consistent_with_the_verdict(client):
    login(client)
    flows = [load_sample(n)["features"] for n in ("benign", "ddos", "portscan")]
    results = client.post("/predict_batch", json={"flows": flows}).get_json()["results"]
    for result in results:
        if result["prediction"] == "Normal":
            assert result["risk"] == "None"
        else:
            assert result["risk"] in ("High", "Medium")


# --- history, models page, report ----------------------------------------

def test_simulate_then_history_match(client):
    if main.DEMO is None:
        pytest.skip("demo_flows.parquet not found (run src/12_make_demo_flows.py)")
    login(client)
    simulated = client.get("/api/simulate?n=40").get_json()
    history = client.get("/api/history").get_json()
    assert simulated["count"] == 40
    assert sum(history["summary"].values()) == 40
    assert history["summary"]["Attack"] == simulated["summary"]["attack"]
    assert sum(history["risk_counts"].values()) == history["summary"]["Attack"]
    assert sum(t["count"] for t in history["attack_types"]) == history["summary"]["Attack"]


def test_simulate_size_is_limited(client):
    if main.DEMO is None:
        pytest.skip("demo_flows.parquet not found")
    login(client)
    assert client.get("/api/simulate?n=1000").get_json()["count"] == min(200, len(main.DEMO))


def test_models_page_shows_the_comparison(client):
    login(client)
    response = client.get("/models")
    assert response.status_code == 200
    assert b"Decision Tree" in response.data and b"Random Forest" in response.data


def test_report_needs_data_then_returns_a_pdf(client):
    if main.DEMO is None:
        pytest.skip("demo_flows.parquet not found")
    login(client)
    assert client.get("/report.pdf").status_code == 400
    client.get("/api/simulate?n=30")
    response = client.get("/report.pdf")
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.data.startswith(b"%PDF")


# --- database -------------------------------------------------------------

def test_old_database_without_risk_column_is_upgraded(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.executescript(
        """
        CREATE TABLE detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, source TEXT NOT NULL,
            model TEXT NOT NULL, prediction TEXT NOT NULL, attack_probability REAL NOT NULL, true_label TEXT);
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, detection_id INTEGER NOT NULL,
            created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open');
        INSERT INTO detections VALUES (1, '2026-11-28T00:00:00+00:00', 'simulation', 'decision_tree', 'Attack', 1.0, 'DDoS');
        INSERT INTO alerts VALUES (1, 1, '2026-11-28T00:00:00+00:00', 'open');
        """
    )
    old.commit()
    old.close()

    monkeypatch.setattr(db, "DB_PATH", path)
    db.init_db()
    assert db.risk_counts() == {"Unknown": 1}
    assert db.recent_alerts(1)[0]["risk"] is None
    db.save_detections([{"prediction": "Attack", "attack_probability": 1.0, "risk": "High"}], source="test")
    assert db.risk_counts() == {"Unknown": 1, "High": 1}
