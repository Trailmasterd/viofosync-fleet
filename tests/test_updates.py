import time

import httpx
import pytest

from app.docker_manager import DockerManager
from app.fleet import FleetService
from app.registry import ImageUpdateChecker, RegistryError, parse_image_ref, parse_www_authenticate
from fakes import FakeDockerClient, wire

D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64


# ---- reference parsing -------------------------------------------------
@pytest.mark.parametrize("image,registry,repo,ref", [
    ("robxyz/viofosync:latest", "registry-1.docker.io", "robxyz/viofosync", "latest"),
    ("robxyz/viofosync", "registry-1.docker.io", "robxyz/viofosync", "latest"),
    ("docker.io/robxyz/viofosync:edge", "registry-1.docker.io", "robxyz/viofosync", "edge"),
    ("ghcr.io/org/app:v2", "ghcr.io", "org/app", "v2"),
    ("ghcr.io/org/app", "ghcr.io", "org/app", "latest"),
    ("ubuntu", "registry-1.docker.io", "library/ubuntu", "latest"),
    ("localhost:5000/team/app:dev", "localhost:5000", "team/app", "dev"),
])
def test_parse_image_ref(image, registry, repo, ref):
    r = parse_image_ref(image)
    assert (r.registry, r.repository, r.reference) == (registry, repo, ref)


def test_parse_www_authenticate():
    h = 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:robxyz/viofosync:pull"'
    c = parse_www_authenticate(h)
    assert c["scheme"] == "bearer"
    assert c["realm"] == "https://auth.docker.io/token"
    assert c["service"] == "registry.docker.io"
    assert c["scope"] == "repository:robxyz/viofosync:pull"


# ---- registry HTTP behaviour (mock transport) --------------------------
def make_registry(digest, bearer=True, head_digest=True, head_status=200, calls=None):
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append((request.method, str(request.url)))
        if request.url.host == "auth.docker.io":
            assert request.url.params["scope"] == "repository:robxyz/viofosync:pull"
            return httpx.Response(200, json={"token": "tok123"})
        assert "application/vnd.oci.image.index.v1+json" in request.headers["accept"]
        if bearer and request.headers.get("authorization") != "Bearer tok123":
            return httpx.Response(401, headers={
                "WWW-Authenticate": 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:robxyz/viofosync:pull"'
            })
        if request.method == "HEAD":
            if head_status == 405:
                return httpx.Response(405)
            return httpx.Response(200, headers={"Docker-Content-Digest": digest} if head_digest else {})
        return httpx.Response(200, headers={"Docker-Content-Digest": digest}, json={"schemaVersion": 2})

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_fetch_remote_digest_bearer_head():
    from app.registry import fetch_remote_digest

    calls = []
    with make_registry(D1, calls=calls) as c:
        assert fetch_remote_digest("robxyz/viofosync:latest", client=c) == D1
    assert ("GET", "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Arobxyz%2Fviofosync%3Apull") in calls


@pytest.mark.parametrize("kwargs", [{"head_digest": False}, {"head_status": 405}])
def test_fetch_remote_digest_falls_back_to_get(kwargs):
    from app.registry import fetch_remote_digest

    calls = []
    with make_registry(D2, calls=calls, **kwargs) as c:
        assert fetch_remote_digest("robxyz/viofosync", client=c) == D2
    assert any(m == "GET" and "/v2/robxyz/viofosync/manifests/latest" in u for m, u in calls)


# ---- update status -----------------------------------------------------
class FakeFetcher:
    def __init__(self, digest=D1, error=None):
        self.digest = digest
        self.error = error
        self.calls = 0

    def __call__(self, image):
        self.calls += 1
        if self.error:
            raise self.error
        return self.digest


def make_service(settings, fake_client, fetcher, ttl=10800):
    checker = ImageUpdateChecker(settings.viofo_image, ttl=ttl, fetcher=fetcher, enabled=True)
    return FleetService(settings, DockerManager(fake_client), update_checker=checker)


def set_local_digest(fake_client, digest):
    fake_client.images_api.get("robxyz/viofosync:latest").attrs["RepoDigests"] = (
        [f"robxyz/viofosync@{digest}"] if digest else []
    )


def test_remote_matches_local(settings, fake_client):
    set_local_digest(fake_client, D1)
    svc = make_service(settings, fake_client, FakeFetcher(D1))
    svc.updates.check_now()
    st = svc.image_update_status(refresh_if_stale=False)
    assert st["remote_update_available"] is False
    assert st["update_available"] is False
    assert st["remote_digest"] == D1 and st["local_digests"] == [D1]
    assert st["error"] is None and st["checked_at"]


def test_remote_newer_than_local(settings, fake_client):
    set_local_digest(fake_client, D1)
    svc = make_service(settings, fake_client, FakeFetcher(D2))
    svc.updates.check_now()
    st = svc.image_update_status(refresh_if_stale=False)
    assert st["remote_update_available"] is True
    assert st["update_available"] is True


def test_local_image_not_pulled(settings, fake_client):
    fake_client._imap.clear()
    svc = make_service(settings, fake_client, FakeFetcher(D2))
    svc.updates.check_now()
    st = svc.image_update_status(refresh_if_stale=False)
    assert st["local_image_present"] is False
    assert st["remote_update_available"] is True


def test_registry_offline_is_graceful(settings, fake_client):
    from fastapi.testclient import TestClient

    from app.main import create_app

    set_local_digest(fake_client, D1)
    svc = make_service(settings, fake_client, FakeFetcher(error=RegistryError("Registry unreachable: ConnectError")))
    app = create_app(settings, DockerManager(fake_client))
    app.state.fleet = svc
    with TestClient(app) as tc:
        tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        svc.updates.check_now()
        r = tc.get("/api/system")
        assert r.status_code == 200
        st = r.json()["image_update"]
        assert st["remote_update_available"] is False
        assert st["update_available"] is False
        assert "unreachable" in st["error"]
        r = tc.post("/api/image/check")
        assert r.status_code == 200 and r.json()["remote_update_available"] is False


def test_registry_http_error_real_fetch(settings):
    from app.registry import fetch_remote_digest

    def handler(request):
        return httpx.Response(429)

    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        with pytest.raises(RegistryError):
            fetch_remote_digest("robxyz/viofosync:latest", client=c)

    def boom(request):
        raise httpx.ConnectError("offline")

    with httpx.Client(transport=httpx.MockTransport(boom)) as c:
        with pytest.raises(RegistryError):
            fetch_remote_digest("robxyz/viofosync:latest", client=c)


def test_outdated_truck_detected(settings, fake_client):
    set_local_digest(fake_client, D1)
    svc = make_service(settings, fake_client, FakeFetcher(D1))
    svc.create_truck("Truck 1")
    svc.updates.check_now()
    assert svc.image_update_status(refresh_if_stale=False)["update_available"] is False
    # local image moves on (e.g. pulled outside the portal); truck still on old image
    fake_client._imap["robxyz/viofosync:latest"].id = "sha256:" + "e" * 64
    st = svc.image_update_status(refresh_if_stale=False)
    assert st["remote_update_available"] is False
    assert st["outdated_trucks"] == ["truck-1"]
    assert st["update_available"] is True
    # recreating the truck clears it
    svc.recreate_truck("truck-1")
    assert svc.image_update_status(refresh_if_stale=False)["update_available"] is False


def test_cache_ttl_and_invalidation_after_pull(settings, fake_client):
    set_local_digest(fake_client, D1)
    fetcher = FakeFetcher(D2)
    svc = make_service(settings, fake_client, fetcher, ttl=0.3)
    svc.updates.check_now()
    assert fetcher.calls == 1
    svc.image_update_status()
    svc.image_update_status()
    assert fetcher.calls == 1  # cached within TTL
    time.sleep(0.35)
    svc.image_update_status()  # stale -> background refresh
    for _ in range(50):
        if fetcher.calls >= 2:
            break
        time.sleep(0.02)
    assert fetcher.calls == 2
    assert svc.image_update_status(refresh_if_stale=False)["remote_update_available"] is True

    # Pull brings the local image up to the remote digest.
    orig_pull = svc.docker.pull_image

    def pull(ref):
        img = orig_pull(ref)
        set_local_digest(fake_client, D2)
        return img

    svc.docker.pull_image = pull
    res = svc.pull_latest()
    for _ in range(50):
        st = svc.image_update_status(refresh_if_stale=False)
        if not st["checking"]:
            break
        time.sleep(0.02)
    assert st["remote_update_available"] is False
    assert "image_update" in res


def test_system_includes_image_update(client):
    st = client.get("/api/system").json()["image_update"]
    for key in ("remote_update_available", "outdated_trucks", "update_available",
                "remote_digest", "local_digests", "checked_at", "error"):
        assert key in st
    assert st["update_available"] is False
