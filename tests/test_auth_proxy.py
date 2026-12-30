import json
import os
import stat

import bcrypt
import httpx
import pytest
from fastapi.testclient import TestClient

from app.auth import AuthManager, SESSION_COOKIE
from app.docker_manager import DockerManager
from app.main import create_app
from app.proxy import rewrite_html, rewrite_location, rewrite_set_cookie, strip_portal_cookie
from app.users import UserStore


# ---- first-run setup & permanent lock ----------------------------------
def test_first_run_setup_and_permanent_lock(anon_client):
    st = anon_client.get("/api/auth/status").json()
    assert st["setup_required"] is True
    assert st["authenticated"] is False
    assert st["user"] is None
    assert st["oidc_enabled"] is False
    assert st["allow_local_login"] is True
    assert st["oidc_session"] is False

    # Login before setup is rejected
    assert anon_client.post("/api/auth/login", json={"username": "admin", "password": "password123"}).status_code == 403

    # Setup creates initial admin and signs in immediately
    r = anon_client.post("/api/auth/setup", json={"username": "David", "password": "password123"})
    assert r.status_code == 201, r.text
    assert r.json()["user"] == {"username": "David", "role": "admin"}
    assert SESSION_COOKIE in anon_client.cookies

    st2 = anon_client.get("/api/auth/status").json()
    assert st2["setup_required"] is False
    assert st2["authenticated"] is True
    assert st2["user"] == {"username": "David", "role": "admin"}
    assert st2["oidc_enabled"] is False
    assert st2["oidc_session"] is False

    # Second setup attempt is permanently locked (403)
    r2 = anon_client.post("/api/auth/setup", json={"username": "hacker", "password": "password123"})
    assert r2.status_code == 403


def test_session_secret_persists_with_0600(settings, fake_client):
    users = UserStore(settings.users_file)
    users.setup_initial_admin("admin", "secretpass1")
    a1 = AuthManager(users, settings.session_secret_file)
    token = a1.sign("admin", "admin")

    assert os.path.isfile(settings.session_secret_file)
    mode = stat.S_IMODE(os.stat(settings.session_secret_file).st_mode)
    assert mode == 0o600

    # A fresh AuthManager after restart verifies the same session token
    a2 = AuthManager(UserStore(settings.users_file), settings.session_secret_file)
    verified = a2.verify(token)
    assert verified is not None and verified["username"] == "admin" and verified["role"] == "admin"


# ---- login, logout, password change, rate limiting ---------------------
def test_login_logout_and_password_change(app_instance):
    with TestClient(app_instance) as tc:
        assert tc.post("/api/auth/setup", json={"username": "Admin", "password": "oldpassword1"}).status_code == 201
        assert tc.post("/api/auth/logout").status_code == 200
        assert tc.get("/api/auth/status").json()["authenticated"] is False

        # Wrong password -> 401
        assert tc.post("/api/auth/login", json={"username": "admin", "password": "wrongpassword"}).status_code == 401

        # Case-insensitive username login -> 200
        r = tc.post("/api/auth/login", json={"username": "admin", "password": "oldpassword1"})
        assert r.status_code == 200 and r.json()["user"]["username"] == "Admin"

        # Change own password
        assert tc.post("/api/auth/password", json={
            "current_password": "wrong", "new_password": "newpassword1"
        }).status_code == 403
        assert tc.post("/api/auth/password", json={
            "current_password": "oldpassword1", "new_password": "newpassword1"
        }).status_code == 200

        tc.post("/api/auth/logout")
        assert tc.post("/api/auth/login", json={"username": "admin", "password": "oldpassword1"}).status_code == 401
        assert tc.post("/api/auth/login", json={"username": "admin", "password": "newpassword1"}).status_code == 200


def test_login_rate_limiting(app_instance):
    with TestClient(app_instance) as tc:
        tc.post("/api/auth/setup", json={"username": "admin", "password": "correctpassword"})
        tc.post("/api/auth/logout")
        for _ in range(10):
            r = tc.post("/api/auth/login", json={"username": "admin", "password": "badpassword"})
            assert r.status_code == 401
        r = tc.post("/api/auth/login", json={"username": "admin", "password": "correctpassword"})
        assert r.status_code == 429
        assert "retry-after" in {k.lower() for k in r.headers.keys()}


# ---- unauthenticated 401 enforcement -----------------------------------
def test_unauthenticated_blocked_on_api_and_proxy(app_instance):
    with TestClient(app_instance) as admin:
        admin.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        admin.post("/api/trucks", json={"name": "Truck 1"})

    with TestClient(app_instance) as anon:
        # Public routes still work
        assert anon.get("/api/health").status_code == 200
        assert anon.get("/api/auth/status").status_code == 200

        # Protected API routes return 401
        for method, path in [
            ("GET", "/api/system"),
            ("GET", "/api/trucks"),
            ("GET", "/api/trucks/truck-1"),
            ("POST", "/api/trucks"),
            ("GET", "/api/users"),
            ("POST", "/api/image/pull"),
            ("GET", "/t/truck-1"),
            ("GET", "/t/truck-1/"),
            ("GET", "/t/truck-1/api/archive/days"),
        ]:
            r = anon.request(method, path)
            assert r.status_code == 401, f"{method} {path} returned {r.status_code}"


# ---- RBAC: admin vs viewer & user CRUD ---------------------------------
def test_user_crud_and_last_admin_protection(client):
    # Initial admin exists
    users = client.get("/api/users").json()["users"]
    assert len(users) == 1 and users[0]["username"] == "admin"
    assert "password_hash" not in users[0]

    # Cannot delete or demote the last admin
    assert client.delete("/api/users/admin").status_code == 409
    assert client.patch("/api/users/admin", json={"role": "viewer"}).status_code == 409

    # Create viewer + duplicate case-insensitive rejected
    r = client.post("/api/users", json={"username": "Dispatcher", "password": "viewerpass123", "role": "viewer"})
    assert r.status_code == 201 and r.json()["role"] == "viewer"
    assert client.post("/api/users", json={"username": "dispatcher", "password": "viewerpass123", "role": "viewer"}).status_code == 409

    # Promote to second admin, then demote original admin succeeds
    assert client.patch("/api/users/dispatcher", json={"role": "admin"}).status_code == 200
    assert client.patch("/api/users/admin", json={"role": "viewer"}).status_code == 200
    # Original admin was demoted -> immediately loses admin access (403)
    assert client.get("/api/users").status_code == 403

    # Log in as dispatcher (now the last admin) -> cannot delete self (409)
    assert client.post("/api/auth/login", json={"username": "dispatcher", "password": "viewerpass123"}).status_code == 200
    assert client.delete("/api/users/dispatcher").status_code == 409
    assert client.patch("/api/users/admin", json={"role": "admin", "password": "resetpass123"}).status_code == 200
    assert client.delete("/api/users/dispatcher").status_code == 200


def test_viewer_rbac(app_instance):
    with TestClient(app_instance) as admin:
        admin.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        admin.post("/api/trucks", json={"name": "Truck 1"})
        admin.post("/api/users", json={"username": "viewer1", "password": "viewerpass123", "role": "viewer"})

    with TestClient(app_instance) as viewer:
        assert viewer.post("/api/auth/login", json={"username": "viewer1", "password": "viewerpass123"}).status_code == 200
        # Read access allowed
        assert viewer.get("/api/system").status_code == 200
        assert viewer.get("/api/trucks?probe=false").status_code == 200
        assert viewer.get("/api/trucks/truck-1").status_code == 200

        # Mutating / admin endpoints return 403
        for method, path, body in [
            ("POST", "/api/trucks", {"name": "Truck 2"}),
            ("PATCH", "/api/trucks/truck-1", {"name": "Renamed"}),
            ("DELETE", "/api/trucks/truck-1", None),
            ("POST", "/api/trucks/truck-1/start", None),
            ("POST", "/api/trucks/truck-1/stop", None),
            ("POST", "/api/trucks/truck-1/restart", None),
            ("GET", "/api/trucks/truck-1/logs", None),
            ("GET", "/api/users", None),
            ("POST", "/api/users", {"username": "x", "password": "password123", "role": "viewer"}),
            ("POST", "/api/image/pull", None),
            ("POST", "/api/reconcile", None),
        ]:
            r = viewer.request(method, path, json=body)
            assert r.status_code == 403, f"viewer {method} {path} returned {r.status_code}"


# ---- passwordless truck config.json pre-seeding ------------------------
def test_truck_config_json_preseeded_with_exact_keys(client, settings):
    long_name = "A" * 55
    r = client.post("/api/trucks", json={"name": long_name, "slug": "truck-seed"})
    assert r.status_code == 201, r.text

    cfg_path = os.path.join(settings.data_dir, "trucks", "truck-seed", "config", "config.json")
    assert os.path.isfile(cfg_path)
    data = json.loads(open(cfg_path, encoding="utf-8").read())

    # Exact RobXYZ/viofosync schema keys (extra="forbid")
    assert set(data.keys()) == {"INSTANCE_NAME", "SESSION_SECRET", "WEB_PASSWORD_DISABLED", "WEB_PASSWORD_HASH"}
    assert data["WEB_PASSWORD_DISABLED"] is True
    assert len(data["INSTANCE_NAME"]) == 40
    assert len(data["SESSION_SECRET"]) == 64
    assert data["WEB_PASSWORD_HASH"].startswith("$2")
    # Hash is valid bcrypt
    assert bcrypt.checkpw(b"nope", data["WEB_PASSWORD_HASH"].encode("utf-8")) is False

    # Existing config.json is not overwritten on recreate
    data["ADDRESS"] = "192.168.10.99"
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(data, f)
    assert client.post("/api/trucks/truck-seed/recreate").status_code == 200
    after = json.loads(open(cfg_path, encoding="utf-8").read())
    assert after["ADDRESS"] == "192.168.10.99"


# ---- private containers by default (EXPOSE_TRUCK_PORTS=false) ----------
def test_private_container_no_host_port_by_default(client, fake_client):
    r = client.post("/api/trucks", json={"name": "Truck 12"})
    assert r.status_code == 201, r.text
    t = r.json()
    assert t["port"] is None

    kw = next(k for k in reversed(fake_client.created) if k["name"] == "viofosync-truck-12")
    assert "ports" not in kw
    assert "viofosync.fleet.port" not in kw["labels"]

    view = client.get("/api/trucks/truck-12").json()
    assert view["proxy_url"] == "/t/truck-12/"
    assert client.get("/api/system").json()["expose_truck_ports"] is False


# ---- reverse proxy unit + HTTP streaming + HTML rewriting --------------
def test_proxy_header_and_html_rewriters():
    assert strip_portal_cookie(f"{SESSION_COOKIE}=abc; viofosync_session=xyz") == "viofosync_session=xyz"
    assert rewrite_location("/setup", "truck-1") == "/t/truck-1/setup"
    assert rewrite_location("/t/truck-1/setup", "truck-1") == "/t/truck-1/setup"
    assert rewrite_location("https://example.com/", "truck-1") == "https://example.com/"
    assert "Path=/t/truck-1/" in rewrite_set_cookie("viofosync_session=abc; Path=/; HttpOnly", "truck-1")
    assert "Path=/t/truck-1/" in rewrite_set_cookie("viofosync_session=abc; HttpOnly", "truck-1")

    html = '<html><head><link href="/static/styles.css"><script src="/static/app.js"></script></head><body>ok</body></html>'
    out = rewrite_html(html, "truck-1")
    assert 'href="/t/truck-1/static/styles.css"' in out
    assert 'src="/t/truck-1/static/app.js"' in out
    assert '<head><script>' in out
    assert '"/t/truck-1"' in out


def test_proxy_http_streaming_range_and_html(app_instance):
    seen_requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((request.method, str(request.url), dict(request.headers)))
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers={
                    "Content-Type": "text/html; charset=utf-8",
                    "Set-Cookie": "viofosync_session=trucktok; Path=/; HttpOnly",
                },
                text='<!doctype html><html><head><link rel="stylesheet" href="/static/styles.css"><script src="/static/app.js"></script></head><body>hi</body></html>',
            )
        if request.url.path == "/api/archive/clip/1/video":
            rng = request.headers.get("range", "")
            assert rng == "bytes=0-3"
            return httpx.Response(
                206,
                headers={
                    "Content-Type": "video/mp4",
                    "Content-Range": "bytes 0-3/10",
                    "Accept-Ranges": "bytes",
                },
                content=b"MP4!",
            )
        if request.url.path == "/redirect":
            return httpx.Response(307, headers={"Location": "/setup"})
        return httpx.Response(404)

    app_instance.state.proxy_client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    )

    with TestClient(app_instance) as tc:
        tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        tc.post("/api/trucks", json={"name": "Truck 1"})

        # /t/truck-1 redirects to /t/truck-1/
        r0 = tc.get("/t/truck-1", follow_redirects=False)
        assert r0.status_code == 307 and r0.headers["location"] == "/t/truck-1/"

        # HTML rewriting + Set-Cookie Path rewrite + portal cookie stripped from upstream
        r1 = tc.get("/t/truck-1/")
        assert r1.status_code == 200
        assert 'href="/t/truck-1/static/styles.css"' in r1.text
        assert 'src="/t/truck-1/static/app.js"' in r1.text
        assert "<head><script>" in r1.text
        assert "Path=/t/truck-1/" in r1.headers.get("set-cookie", "")
        # Portal cookie must not be leaked upstream
        upstream_cookie = seen_requests[-1][2].get("cookie", "")
        assert SESSION_COOKIE not in upstream_cookie

        # 206 Partial Content video range streaming
        r2 = tc.get("/t/truck-1/api/archive/clip/1/video", headers={"Range": "bytes=0-3"})
        assert r2.status_code == 206
        assert r2.content == b"MP4!"
        assert r2.headers["content-range"] == "bytes 0-3/10"
        assert r2.headers["content-type"] == "video/mp4"

        # Location header rewriting
        r3 = tc.get("/t/truck-1/redirect", follow_redirects=False)
        assert r3.status_code == 307 and r3.headers["location"] == "/t/truck-1/setup"

        # Unknown truck -> 404
        assert tc.get("/t/no-such-truck/").status_code == 404
