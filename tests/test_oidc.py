import base64
import hashlib
from urllib.parse import parse_qs, unquote, urlparse

import pytest
from fastapi.testclient import TestClient

from app.auth import OIDC_COOKIE, SESSION_COOKIE
from app.config import Settings
from app.docker_manager import DockerManager
from app.main import create_app
from app.oidc import discovery_urls, extract_groups, map_role, pkce_pair
from oidc_fake import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeOidcProvider


def oidc_settings(settings: Settings, **overrides) -> Settings:
    settings.oidc_issuer = overrides.get("oidc_issuer", ISSUER)
    settings.oidc_client_id = overrides.get("oidc_client_id", CLIENT_ID)
    settings.oidc_client_secret = overrides.get("oidc_client_secret", CLIENT_SECRET)
    settings.oidc_redirect_uri = overrides.get("oidc_redirect_uri")
    settings.oidc_scopes = overrides.get("oidc_scopes", "openid profile email groups")
    settings.oidc_admin_groups = overrides.get("oidc_admin_groups", ("Admins",))
    settings.oidc_viewer_groups = overrides.get("oidc_viewer_groups", ("Office",))
    settings.oidc_provider_name = overrides.get("oidc_provider_name", "Authentik")
    settings.oidc_allow_local_login = overrides.get("oidc_allow_local_login", True)
    return settings


def make_oidc_app(settings, fake_client, provider: FakeOidcProvider, **overrides):
    oidc_settings(settings, **overrides)
    app = create_app(settings, DockerManager(fake_client))
    app.state.oidc._http = provider.http_client()
    app.state.oidc._owns_http = False
    return app


def start_login(tc: TestClient, headers=None):
    response = tc.get("/api/auth/oidc/login", follow_redirects=False, headers=headers or {})
    assert response.status_code == 302, response.text
    location = response.headers["location"]
    query = parse_qs(urlparse(location).query)
    return response, query


def complete_login(tc: TestClient, provider: FakeOidcProvider, user: dict, headers=None):
    login, query = start_login(tc, headers=headers)
    code = provider.issue_code(
        nonce=query["nonce"][0],
        challenge=query["code_challenge"][0],
        redirect_uri=query["redirect_uri"][0],
        user=user,
    )
    request_headers = dict(headers or {})
    oidc_cookie = login.cookies.get(OIDC_COOKIE)
    if oidc_cookie:
        request_headers["Cookie"] = f"{OIDC_COOKIE}={oidc_cookie}"
    return tc.get(
        "/api/auth/oidc/callback",
        params={"code": code, "state": query["state"][0]},
        follow_redirects=False,
        headers=request_headers,
    )


def error_location(response) -> str:
    return unquote(response.headers["location"])


def test_discovery_urls_handle_trailing_slashes():
    with_slash = discovery_urls("https://portal.example/application/o/dashcams/")
    without = discovery_urls("https://portal.example/application/o/dashcams")
    assert with_slash[0] == "https://portal.example/application/o/dashcams/.well-known/openid-configuration"
    assert without[0] == with_slash[0]


def test_pkce_s256_and_role_mapping():
    verifier, challenge = pkce_pair()
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    assert challenge == expected
    assert map_role(["Admins"], ("Admins",), ("Office",)) == "admin"
    assert map_role(["Office"], ("Admins",), ("Office",)) == "viewer"
    assert map_role(["Shop Floor"], ("Admins",), ("Office",)) is None
    assert extract_groups({"groups": [{"name": "Office"}]}) == ["Office"]


def test_oidc_disabled_mode_matches_local_only(anon_client):
    status = anon_client.get("/api/auth/status").json()
    assert status["oidc_enabled"] is False
    assert status["oidc_provider_name"] == "SSO"
    assert status["allow_local_login"] is True
    assert anon_client.get("/api/auth/oidc/login", follow_redirects=False).status_code == 404
    assert anon_client.get("/api/auth/oidc/callback", follow_redirects=False).status_code == 404
    html = anon_client.get("/").text
    assert "Sign in with" in html
    assert "/api/auth/oidc/login" in html


def test_oidc_status_and_login_redirect_pkce_state_nonce(settings, fake_client):
    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        status = tc.get("/api/auth/status").json()
        assert status["oidc_enabled"] is True
        assert status["oidc_provider_name"] == "Authentik"
        assert status["allow_local_login"] is True
        assert status["setup_required"] is True

        response, query = start_login(tc)
        assert query["response_type"] == ["code"]
        assert query["client_id"] == [CLIENT_ID]
        assert query["code_challenge_method"] == ["S256"]
        assert query["scope"] == ["openid profile email groups"]
        assert query["redirect_uri"] == ["http://testserver/api/auth/oidc/callback"]
        assert query["state"][0]
        assert query["nonce"][0]
        assert query["code_challenge"][0]
        assert OIDC_COOKIE in response.cookies
        cookie = response.headers.get("set-cookie", "")
        assert "HttpOnly" in cookie
        assert "Secure" not in cookie
        assert provider.discovery_hits
        assert provider.discovery_hits[0].endswith("/.well-known/openid-configuration")


def test_oidc_redirect_uri_and_secure_cookie_from_forwarded_headers(settings, fake_client):
    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    headers = {
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "dashcams.example.com",
    }
    with TestClient(app) as tc:
        response, query = start_login(tc, headers=headers)
        assert query["redirect_uri"] == ["https://dashcams.example.com/api/auth/oidc/callback"]
        assert "Secure" in response.headers.get("set-cookie", "")

        callback = complete_login(
            tc,
            provider,
            {
                "sub": "admin-1",
                "preferred_username": "olive",
                "email": "olive@example.com",
                "email_verified": True,
                "groups": ["Admins"],
            },
            headers=headers,
        )
        assert callback.status_code == 302
        assert callback.headers["location"] == "/"
        session_cookie = callback.headers.get("set-cookie", "")
        assert SESSION_COOKIE in session_cookie
        assert "Secure" in session_cookie


def test_explicit_redirect_uri_override(settings, fake_client):
    provider = FakeOidcProvider()
    app = make_oidc_app(
        settings,
        fake_client,
        provider,
        oidc_redirect_uri="https://dashcams.example.com/api/auth/oidc/callback",
    )
    with TestClient(app) as tc:
        _, query = start_login(tc, headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "ignored.example"})
        assert query["redirect_uri"] == ["https://dashcams.example.com/api/auth/oidc/callback"]


@pytest.mark.parametrize(
    "groups,email_verified,expected_role",
    [
        (["Admins"], True, "admin"),
        (["Office"], False, "viewer"),
        (["Admins", "Office"], False, "admin"),
    ],
)
def test_oidc_callback_role_mapping(settings, fake_client, groups, email_verified, expected_role):
    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    user = {
        "sub": "sub-" + expected_role + "-" + groups[0],
        "preferred_username": "person" + expected_role,
        "email": f"{expected_role}@example.com",
        "email_verified": email_verified,
        "groups": groups,
    }
    with TestClient(app) as tc:
        response = complete_login(tc, provider, user)
        assert response.status_code == 302, response.text
        assert response.headers["location"] == "/"
        assert SESSION_COOKIE in tc.cookies
        status = tc.get("/api/auth/status").json()
        assert status["authenticated"] is True
        assert status["user"]["role"] == expected_role
        assert status["oidc_session"] is True
        assert status["setup_required"] is True
        assert tc.get("/api/system").status_code == 200
        if expected_role == "viewer":
            assert tc.get("/api/users").status_code == 403
        else:
            assert tc.get("/api/users").status_code == 200
        assert tc.post("/api/auth/password", json={
            "current_password": "whatever1",
            "new_password": "whatever2",
        }).status_code == 403


@pytest.mark.parametrize("groups", [["Shop Floor"], []])
def test_oidc_denies_unmapped_groups(settings, fake_client, groups):
    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        response = complete_login(
            tc,
            provider,
            {
                "sub": "denied-1",
                "preferred_username": "shop",
                "email": "shop@example.com",
                "email_verified": False,
                "groups": groups,
            },
        )
        assert response.status_code == 302
        assert response.headers["location"].startswith("/?oidc_error=")
        assert "Access denied" in error_location(response)
        assert SESSION_COOKIE not in tc.cookies
        assert tc.get("/api/auth/status").json()["authenticated"] is False
        assert tc.get("/api/system").status_code == 401


def test_oidc_fetches_userinfo_when_groups_missing_from_id_token(settings, fake_client):
    provider = FakeOidcProvider(include_groups_in_id_token=False)
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        response = complete_login(
            tc,
            provider,
            {
                "sub": "office-2",
                "preferred_username": "pat",
                "email": "pat@example.com",
                "email_verified": False,
                "groups": ["Office"],
            },
        )
        assert response.status_code == 302
        assert response.headers["location"] == "/"
        assert provider.userinfo_hits >= 1
        assert tc.get("/api/auth/status").json()["user"]["role"] == "viewer"


def test_oidc_error_handling(settings, fake_client):
    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        missing = tc.get("/api/auth/oidc/callback", follow_redirects=False)
        assert missing.status_code == 302
        assert "oidc_error=" in missing.headers["location"]

        _, query = start_login(tc)
        bad_state = tc.get(
            "/api/auth/oidc/callback",
            params={"code": "abc", "state": "wrong-state"},
            follow_redirects=False,
        )
        assert bad_state.status_code == 302
        assert "invalid or expired login state" in error_location(bad_state)

        provider.tamper_nonce = True
        nonce_fail = complete_login(
            tc,
            provider,
            {
                "sub": "admin-2",
                "preferred_username": "boss",
                "email": "boss@example.com",
                "email_verified": True,
                "groups": ["Admins"],
            },
        )
        assert nonce_fail.status_code == 302
        assert "SSO sign-in failed" in error_location(nonce_fail)
        assert SESSION_COOKIE not in tc.cookies

        idp_error = tc.get(
            "/api/auth/oidc/callback",
            params={"error": "access_denied", "error_description": "User cancelled"},
            follow_redirects=False,
        )
        assert "User cancelled" in error_location(idp_error)


def test_local_fallback_login_and_setup_after_oidc(settings, fake_client):
    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        oidc = complete_login(
            tc,
            provider,
            {
                "sub": "admin-3",
                "preferred_username": "ssoadmin",
                "email": "ssoadmin@example.com",
                "email_verified": True,
                "groups": ["Admins"],
            },
        )
        assert oidc.status_code == 302
        assert tc.get("/api/auth/status").json()["authenticated"] is True
        tc.post("/api/auth/logout")

        setup = tc.post("/api/auth/setup", json={"username": "localadmin", "password": "localpassword"})
        assert setup.status_code == 201, setup.text
        assert tc.get("/api/auth/status").json()["setup_required"] is False
        tc.post("/api/auth/logout")

        login = tc.post("/api/auth/login", json={"username": "localadmin", "password": "localpassword"})
        assert login.status_code == 200
        status = tc.get("/api/auth/status").json()
        assert status["authenticated"] is True
        assert status["oidc_session"] is False
        assert tc.post("/api/auth/password", json={
            "current_password": "localpassword",
            "new_password": "localpassword2",
        }).status_code == 200
        assert tc.delete("/api/users/localadmin").status_code == 409


def test_oidc_session_works_for_proxy_and_logout(settings, fake_client):
    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        complete_login(
            tc,
            provider,
            {
                "sub": "admin-4",
                "preferred_username": "proxyadmin",
                "email": "proxyadmin@example.com",
                "email_verified": True,
                "groups": ["Admins"],
            },
        )
        created = tc.post("/api/trucks", json={"name": "Truck 1"})
        assert created.status_code == 201, created.text
        proxied = tc.get("/t/truck-1", follow_redirects=False)
        assert proxied.status_code == 307

        logout = tc.post("/api/auth/logout")
        assert logout.status_code == 200
        body = logout.json()
        assert body["ok"] is True
        assert "logout_url" in body
        assert "post_logout_redirect_uri=" in body["logout_url"]
        assert tc.get("/api/auth/status").json()["authenticated"] is False
        assert tc.get("/t/truck-1", follow_redirects=False).status_code == 401


def test_local_login_can_be_disabled(settings, fake_client):
    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider, oidc_allow_local_login=False)
    with TestClient(app) as tc:
        status = tc.get("/api/auth/status").json()
        assert status["allow_local_login"] is False
        assert tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"}).status_code == 403
        assert tc.post("/api/auth/login", json={"username": "admin", "password": "adminpassword123"}).status_code == 403
        response = complete_login(
            tc,
            provider,
            {
                "sub": "admin-5",
                "preferred_username": "onlysso",
                "email": "onlysso@example.com",
                "email_verified": True,
                "groups": ["Admins"],
            },
        )
        assert response.status_code == 302
        assert tc.get("/api/system").status_code == 200


def test_office_oidc_user_cannot_inherit_local_admin_by_username_or_email(settings, fake_client):
    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        setup = tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        assert setup.status_code == 201, setup.text
        # Simulate a stored email on the local fallback admin.
        raw = app.state.users._users["admin"]
        raw["email"] = "admin@example.com"
        app.state.users._save()
        tc.post("/api/auth/logout")

        response = complete_login(
            tc,
            provider,
            {
                "sub": "office-collide",
                "preferred_username": "admin",
                "email": "admin@example.com",
                "email_verified": False,
                "groups": ["Office"],
            },
        )
        assert response.status_code == 302, response.text
        assert response.headers["location"] == "/"
        status = tc.get("/api/auth/status").json()
        assert status["authenticated"] is True
        assert status["user"]["role"] == "viewer"
        assert status["user"]["username"] != "admin"
        assert status["oidc_session"] is True
        assert tc.get("/api/users").status_code == 403

        tc.post("/api/auth/logout")
        local = tc.post("/api/auth/login", json={"username": "admin", "password": "adminpassword123"})
        assert local.status_code == 200
        assert local.json()["user"] == {"username": "admin", "role": "admin"}
        users = {u["username"]: u for u in tc.get("/api/users").json()["users"]}
        assert users["admin"]["role"] == "admin"
        assert users["admin"]["has_local_password"] is True
        assert users[status["user"]["username"]]["role"] == "viewer"
        assert users[status["user"]["username"]]["has_local_password"] is False


def test_admins_oidc_user_does_not_hijack_local_admin_account(settings, fake_client):
    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        setup = tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        assert setup.status_code == 201, setup.text
        tc.post("/api/auth/logout")

        response = complete_login(
            tc,
            provider,
            {
                "sub": "admins-collide",
                "preferred_username": "admin",
                "email": "other-admin@example.com",
                "email_verified": True,
                "groups": ["Admins"],
            },
        )
        assert response.status_code == 302, response.text
        status = tc.get("/api/auth/status").json()
        assert status["user"]["role"] == "admin"
        assert status["user"]["username"] != "admin"
        assert status["oidc_session"] is True

        tc.post("/api/auth/logout")
        local = tc.post("/api/auth/login", json={"username": "admin", "password": "adminpassword123"})
        assert local.status_code == 200
        assert local.json()["user"]["role"] == "admin"
        users = {u["username"]: u for u in tc.get("/api/users").json()["users"]}
        assert users["admin"]["role"] == "admin"
        assert users["admin"]["has_local_password"] is True
        assert users["admin"]["auth_provider"] == "local"
        oidc_name = status["user"]["username"]
        assert users[oidc_name]["auth_provider"] == "oidc"
        assert users[oidc_name]["has_local_password"] is False


def test_oidc_viewer_login_cannot_retain_admin_role(settings, fake_client):
    from app.users import UserStore

    store = UserStore(settings.users_file)
    store.setup_initial_admin("admin", "adminpassword123")
    created = store.upsert_oidc_user(
        sub="flip-1",
        username_hint="flipuser",
        email="flip@example.com",
        role="admin",
    )
    assert created["role"] == "admin"
    updated = store.upsert_oidc_user(
        sub="flip-1",
        username_hint="flipuser",
        email="flip@example.com",
        role="viewer",
    )
    assert updated["username"] == created["username"]
    assert updated["role"] == "viewer"
    local = store.get("admin")
    assert local["role"] == "admin"
    assert store.authenticate("admin", "adminpassword123")["role"] == "admin"


def test_oidc_login_discovery_failure_redirects(settings, fake_client):
    provider = FakeOidcProvider()
    provider.fail_discovery = True
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        response = tc.get("/api/auth/oidc/login", follow_redirects=False)
        assert response.status_code == 302
        assert "oidc_error=" in response.headers["location"]


def test_oidc_login_persists_paychex_employee_id_from_claims(settings, fake_client):
    from app.users import UserStore

    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        response = complete_login(
            tc,
            provider,
            {
                "sub": "paychex-1",
                "preferred_username": "casey",
                "email": "casey@example.com",
                "email_verified": True,
                "groups": ["Office"],
                "paychex_employee_id": "7788",
            },
        )
        assert response.status_code == 302, response.text
        assert response.headers["location"] == "/"
        store = UserStore(settings.users_file)
        user = store.get("casey")
        assert user is not None
        assert user["paychex_employee_id"] == "7788"
        assert user["auth_provider"] == "oidc"

        again = complete_login(
            tc,
            provider,
            {
                "sub": "paychex-1",
                "preferred_username": "casey",
                "email": "casey@example.com",
                "email_verified": True,
                "groups": ["Office"],
            },
        )
        assert again.status_code == 302
        assert UserStore(settings.users_file).get("casey")["paychex_employee_id"] == "7788"


def test_oidc_login_skips_conflicting_paychex_employee_id(settings, fake_client):
    from app.users import UserStore

    store = UserStore(settings.users_file)
    store.setup_initial_admin("admin", "adminpassword123")
    store.upsert(username="welder1", email="welder1@ohw.example", paychex_employee_id="7788")

    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        response = complete_login(
            tc,
            provider,
            {
                "sub": "paychex-2",
                "preferred_username": "casey",
                "email": "casey@example.com",
                "email_verified": True,
                "groups": ["Office"],
                "employeeId": "7788",
            },
        )
        assert response.status_code == 302, response.text
        assert response.headers["location"] == "/"
        users = {u["username"]: u for u in UserStore(settings.users_file).list()}
        assert users["welder1"]["paychex_employee_id"] == "7788"
        assert users["casey"]["paychex_employee_id"] is None
        assert users["casey"]["auth_provider"] == "oidc"


def test_oidc_login_reads_paychex_employee_id_from_userinfo(settings, fake_client):
    from app.users import UserStore

    provider = FakeOidcProvider()
    app = make_oidc_app(settings, fake_client, provider)
    with TestClient(app) as tc:
        response = complete_login(
            tc,
            provider,
            {
                "sub": "paychex-3",
                "preferred_username": "riley",
                "email": "riley@example.com",
                "email_verified": True,
                "groups": ["Office"],
                "paychex_employee_id": "8899",
                "_userinfo_only_employee_id": True,
            },
        )
        assert response.status_code == 302, response.text
        assert response.headers["location"] == "/"
        assert provider.userinfo_hits >= 1
        user = UserStore(settings.users_file).get("riley")
        assert user is not None
        assert user["paychex_employee_id"] == "8899"
