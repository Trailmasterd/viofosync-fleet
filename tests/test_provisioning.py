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
                ("PATCH", "/api/provisioning/users/admin/employee-id"),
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
        assert users[0]["paychex_employee_id"] is None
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


def test_provisioning_and_oidc_work_together(settings, fake_client):
    from oidc_fake import FakeOidcProvider
    from tests.test_oidc import complete_login, error_location, make_oidc_app

    provider = FakeOidcProvider()
    settings.ohw_employees_api_key = API_KEY
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        assert tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"}).status_code == 201
        created = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "welder1", "email": "welder1@ohw.example", "password": "welderpass1", "name": "Welder One"},
        )
        assert created.status_code == 201, created.text
        assert created.json()["auth_provider"] == "local"
        assert created.json()["has_local_password"] is True

        oidc = complete_login(
            tc,
            provider,
            {
                "sub": "office-1",
                "preferred_username": "pat",
                "email": "pat@example.com",
                "email_verified": True,
                "groups": ["Office"],
            },
        )
        assert oidc.status_code == 302, oidc.text
        status = tc.get("/api/auth/status").json()
        assert status["authenticated"] is True
        assert status["oidc_session"] is True
        oidc_name = status["user"]["username"]

        listed = {u["username"]: u for u in tc.get("/api/provisioning/users", headers=_auth_headers()).json()["users"]}
        assert listed["admin"]["has_local_password"] is True
        assert listed["welder1"]["email"] == "welder1@ohw.example"
        assert listed[oidc_name]["auth_provider"] == "oidc"
        assert listed[oidc_name]["has_local_password"] is False
        assert "password_hash" not in listed[oidc_name]

        # Provisioning must not turn an SSO account into a local password account.
        blocked = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": oidc_name, "password": "shouldnotwork1"},
        )
        assert blocked.status_code == 403

        deactivated = tc.post(f"/api/provisioning/users/{oidc_name}/deactivate", headers=_auth_headers())
        assert deactivated.status_code == 200
        assert deactivated.json()["active"] is False
        assert tc.get("/api/auth/status").json()["authenticated"] is False

        retry = complete_login(
            tc,
            provider,
            {
                "sub": "office-1",
                "preferred_username": "pat",
                "email": "pat@example.com",
                "email_verified": True,
                "groups": ["Office"],
            },
        )
        assert retry.status_code == 302
        assert "deactivated" in error_location(retry).lower()
        assert tc.get("/api/auth/status").json()["authenticated"] is False

        # Local fallback admin and provisioned employee still work.
        assert tc.post("/api/auth/login", json={"username": "admin", "password": "adminpassword123"}).status_code == 200
        tc.post("/api/auth/logout")
        assert tc.post("/api/auth/login", json={"username": "welder1", "password": "welderpass1"}).status_code == 200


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
    assert user["paychex_employee_id"] is None
    assert reloaded.get("admin")["paychex_employee_id"] is None


def test_provisioning_upsert_accepts_employee_id_and_matches_it_first(settings, fake_client):
    app = _provisioning_client(settings, fake_client)
    with TestClient(app) as tc:
        tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        created = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={
                "username": "jane.doe",
                "email": "jane.doe@olivehillwelding.com",
                "name": "Jane Doe",
                "employeeId": "1042",
                "password": "viewerpass123",
            },
        )
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["paychex_employee_id"] == "1042"
        assert body["username"] == "jane.doe"

        # Matching by employee ID updates the same record even if email is omitted.
        updated = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"paychex_employee_id": "1042", "name": "Jane D. Doe"},
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["username"] == "jane.doe"
        assert updated.json()["name"] == "Jane D. Doe"
        assert updated.json()["paychex_employee_id"] == "1042"
        assert updated.json()["email"] == "jane.doe@olivehillwelding.com"

        # Omitting the employee ID preserves the stored value.
        preserved = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "jane.doe", "name": "Jane Doe"},
        )
        assert preserved.status_code == 200
        assert preserved.json()["paychex_employee_id"] == "1042"

        stored = json.loads(open(settings.users_file, encoding="utf-8").read())
        assert stored["users"]["jane.doe"]["paychex_employee_id"] == "1042"


def test_provisioning_employee_id_conflicts_return_409(settings, fake_client):
    app = _provisioning_client(settings, fake_client)
    with TestClient(app) as tc:
        tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        assert tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "alpha", "email": "alpha@ohw.example", "employeeId": "1001", "password": "alphapass1"},
        ).status_code == 201
        assert tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "bravo", "email": "bravo@ohw.example", "employeeId": "1002", "password": "bravopass1"},
        ).status_code == 201

        split = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "bravo", "employeeId": "1001"},
        )
        assert split.status_code == 409
        assert "different users" in split.json()["detail"].lower()

        taken = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "charlie", "email": "charlie@ohw.example", "employeeId": "1001"},
        )
        assert taken.status_code == 409
        listed = {u["username"]: u for u in tc.get("/api/provisioning/users", headers=_auth_headers()).json()["users"]}
        assert "charlie" not in listed
        assert listed["alpha"]["paychex_employee_id"] == "1001"
        assert listed["bravo"]["paychex_employee_id"] == "1002"


def test_provisioning_patch_employee_id_updates_only_that_field(settings, fake_client):
    app = _provisioning_client(settings, fake_client)
    with TestClient(app) as tc:
        tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        created = tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={
                "username": "welder1",
                "email": "welder1@ohw.example",
                "name": "Welder One",
                "role": "viewer",
                "password": "welderpass1",
            },
        )
        assert created.status_code == 201, created.text
        assert created.json()["paychex_employee_id"] is None

        patched = tc.patch(
            "/api/provisioning/users/welder1@ohw.example/employee-id",
            headers=_auth_headers(),
            json={"employeeId": "2048"},
        )
        assert patched.status_code == 200, patched.text
        body = patched.json()
        assert body["username"] == "welder1"
        assert body["paychex_employee_id"] == "2048"
        assert body["role"] == "viewer"
        assert body["active"] is True
        assert body["email"] == "welder1@ohw.example"
        assert body["name"] == "Welder One"
        assert "password_hash" not in body
        assert tc.post("/api/auth/login", json={"username": "welder1", "password": "welderpass1"}).status_code == 200

        renamed = tc.patch(
            "/api/provisioning/users/welder1/employee-id",
            headers=_auth_headers("header"),
            json={"paychex_employee_id": "2049"},
        )
        assert renamed.status_code == 200
        assert renamed.json()["paychex_employee_id"] == "2049"
        assert renamed.json()["role"] == "viewer"
        assert renamed.json()["active"] is True

        stored = json.loads(open(settings.users_file, encoding="utf-8").read())["users"]["welder1"]
        assert stored["paychex_employee_id"] == "2049"
        assert stored["role"] == "viewer"
        assert stored["active"] is True
        assert stored["password_hash"].startswith("$2")

        missing = tc.patch(
            "/api/provisioning/users/nobody/employee-id",
            headers=_auth_headers(),
            json={"employeeId": "1"},
        )
        assert missing.status_code == 404

        tc.post(
            "/api/provisioning/users",
            headers=_auth_headers(),
            json={"username": "welder2", "employeeId": "3000", "password": "welderpass2"},
        )
        conflict = tc.patch(
            "/api/provisioning/users/welder1/employee-id",
            headers=_auth_headers(),
            json={"employeeId": "3000"},
        )
        assert conflict.status_code == 409
        listed = {u["username"]: u for u in tc.get("/api/provisioning/users", headers=_auth_headers()).json()["users"]}
        assert listed["welder1"]["paychex_employee_id"] == "2049"
        assert listed["welder2"]["paychex_employee_id"] == "3000"

        assert tc.patch("/api/provisioning/users/welder1/employee-id", json={"employeeId": "1"}).status_code == 401
