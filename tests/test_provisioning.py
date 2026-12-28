import json
import os

from fastapi.testclient import TestClient

from app.docker_manager import DockerManager
from app.main import create_app
from app.users import UserStore

API_KEY = "ohw-employees-test-key-32chars"


def _auth_headers(style="bearer"):
    if style == "header":
        return {"X-API-Key": API_KEY}
    return {"Authorization": f"Bearer {API_KEY}"}


def _provisioning_client(settings, fake_client, api_key=API_KEY):
    settings.ohw_employees_api_key = api_key
    app = create_app(settings, DockerManager(fake_client))
    return app


def test_provisioning_fails_closed_when_key_unset_or_empty(settings, fake_client):
    for key in ("", "   "):
        app = _provisioning_client(settings, fake_client, api_key=key)
        with TestClient(app) as tc:
            for method, path in [
                ("GET", "/api/provisioning/users"),
                ("POST", "/api/provisioning/users"),
                ("POST", "/api/provisioning/users/admin/deactivate"),
            ]:
                r = tc.request(method, path, headers=_auth_headers(), json={})
                assert r.status_code == 503, f"{method} {path} with key={key!r} -> {r.status_code}"


def test_provisioning_rejects_missing_or_wrong_key(settings, fake_client):
    app = _provisioning_client(settings, fake_client)
    with TestClient(app) as tc:
        assert tc.get("/api/provisioning/users").status_code == 401
        assert tc.get("/api/provisioning/users", headers={"Authorization": "Bearer wrong-key"}).status_code == 401
        assert tc.get("/api/provisioning/users", headers={"X-API-Key": "wrong-key"}).status_code == 401
        # A normal admin session is not enough for the provisioning API.
        assert tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"}).status_code == 201
        assert tc.get("/api/provisioning/users").status_code == 401


def test_provisioning_accepts_bearer_and_api_key_header(settings, fake_client):
    app = _provisioning_client(settings, fake_client)
    with TestClient(app) as tc:
        assert tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"}).status_code == 201
        r1 = tc.get("/api/provisioning/users", headers=_auth_headers("bearer"))
        r2 = tc.get("/api/provisioning/users", headers=_auth_headers("header"))
        assert r1.status_code == 200 and r2.status_code == 200
        users = r1.json()["users"]
        assert len(users) == 1
        assert users[0]["username"] == "admin"
        assert users[0]["role"] == "admin"
        assert users[0]["active"] is True
        assert users[0]["status"] == "active"
        assert "password_hash" not in users[0]
        assert "password" not in users[0]


def test_provisioning_upsert_defaults_to_viewer_and_is_idempotent(settings, fake_client):
    app = _provisioning_client(settings, fake_client)
    with TestClient(app) as tc:
        assert tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"}).status_code == 201

        created = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={
                "email": "Jane.Doe@OliveHillWelding.com",
                "name": "Jane Doe",
                "password": "viewerpass123",
            },
        )
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["username"] == "jane.doe"
        assert body["email"] == "jane.doe@olivehillwelding.com"
        assert body["name"] == "Jane Doe"
        assert body["role"] == "viewer"
        assert body["active"] is True
        assert "password_hash" not in body

        # Same payload again updates in place.
        again = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers("header"),
            json={
                "email": "jane.doe@olivehillwelding.com",
                "name": "Jane Doe",
                "password": "viewerpass123",
            },
        )
        assert again.status_code == 200, again.text
        assert again.json()["username"] == "jane.doe"
        assert again.json()["role"] == "viewer"

        listed = tc.get("/api/provisioning/users", headers=_auth_headers()).json()["users"]
        assert len(listed) == 2
        jane = next(u for u in listed if u["username"] == "jane.doe")
        assert jane["email"] == "jane.doe@olivehillwelding.com"

        # Provisioned viewer can log in with the supplied password.
        assert tc.post("/api/auth/login", json={"username": "jane.doe", "password": "viewerpass123"}).status_code == 200

        stored = json.loads(open(settings.users_file, encoding="utf-8").read())
        rec = stored["users"]["jane.doe"]
        assert rec["password_hash"].startswith("$2")
        assert rec["role"] == "viewer"
        assert rec["active"] is True
        mode = os.stat(settings.users_file).st_mode & 0o777
        assert mode == 0o600


def test_provisioning_create_without_password_blocks_login_until_password_set(settings, fake_client):
    app = _provisioning_client(settings, fake_client)
    with TestClient(app) as tc:
        tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        r = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "shopfloor", "name": "Shop Floor"},
        )
        assert r.status_code == 201, r.text
        assert r.json()["role"] == "viewer"
        assert tc.post("/api/auth/login", json={"username": "shopfloor", "password": "password123"}).status_code == 401

        updated = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "shopfloor", "password": "shopfloor1"},
        )
        assert updated.status_code == 200
        assert tc.post("/api/auth/login", json={"username": "shopfloor", "password": "shopfloor1"}).status_code == 200


def test_provisioning_deactivate_disables_login_and_is_idempotent(settings, fake_client):
    app = _provisioning_client(settings, fake_client)
    with TestClient(app) as tc:
        tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "welder1", "email": "welder1@ohw.example", "password": "welderpass1", "name": "Welder One"},
        )
        assert tc.post("/api/auth/login", json={"username": "welder1", "password": "welderpass1"}).status_code == 200
        assert tc.get("/api/auth/status").json()["authenticated"] is True

        deactivated = tc.post(
            "/api/provisioning/users/welder1@ohw.example/deactivate",
            headers=_auth_headers(),
        )
        assert deactivated.status_code == 200, deactivated.text
        body = deactivated.json()
        assert body["username"] == "welder1"
        assert body["active"] is False
        assert body["status"] == "disabled"
        assert body["deactivated"] is True
        assert "password_hash" not in body

        # Existing session is rejected and login stays blocked.
        assert tc.get("/api/auth/status").json()["authenticated"] is False
        assert tc.post("/api/auth/login", json={"username": "welder1", "password": "welderpass1"}).status_code == 401

        again = tc.post("/api/provisioning/users/welder1/deactivate", headers=_auth_headers())
        assert again.status_code == 200
        assert again.json()["active"] is False

        listed = tc.get("/api/provisioning/users", headers=_auth_headers()).json()["users"]
        welder = next(u for u in listed if u["username"] == "welder1")
        assert welder["status"] == "disabled"

        # Re-provisioning reactivates the same record.
        restored = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"email": "welder1@ohw.example", "name": "Welder One", "password": "welderpass1"},
        )
        assert restored.status_code == 200
        assert restored.json()["active"] is True
        assert tc.post("/api/auth/login", json={"username": "welder1", "password": "welderpass1"}).status_code == 200

        missing = tc.post("/api/provisioning/users/nobody/deactivate", headers=_auth_headers())
        assert missing.status_code == 404


def test_provisioning_cannot_deactivate_or_demote_last_admin(settings, fake_client):
    app = _provisioning_client(settings, fake_client)
    with TestClient(app) as tc:
        tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        assert tc.post("/api/provisioning/users/admin/deactivate", headers=_auth_headers()).status_code == 409
        r = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "admin", "role": "viewer"},
        )
        assert r.status_code == 409


def test_provisioning_rejects_username_email_conflict(settings, fake_client):
    app = _provisioning_client(settings, fake_client)
    with TestClient(app) as tc:
        tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        assert tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "alpha", "email": "alpha@ohw.example", "password": "alphapass1"},
        ).status_code == 201
        assert tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "bravo", "email": "bravo@ohw.example", "password": "bravopass1"},
        ).status_code == 201
        conflict = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "alpha", "email": "bravo@ohw.example"},
        )
        assert conflict.status_code == 409


def test_existing_users_json_without_active_flag_still_authenticates(settings):
    store = UserStore(settings.users_file)
    store.setup_initial_admin("admin", "adminpassword123")
    raw = json.loads(open(settings.users_file, encoding="utf-8").read())
    raw["users"]["admin"].pop("active", None)
    raw["users"]["admin"].pop("email", None)
    raw["users"]["admin"].pop("name", None)
    with open(settings.users_file, "w", encoding="utf-8") as f:
        json.dump(raw, f)
    reloaded = UserStore(settings.users_file)
    user = reloaded.authenticate("admin", "adminpassword123")
    assert user is not None
    assert user["active"] is True
    assert user["status"] == "active"
