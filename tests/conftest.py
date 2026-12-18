import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fakes import FakeDockerClient, wire  # noqa: E402

from app.config import Settings  # noqa: E402
from app.docker_manager import DockerManager  # noqa: E402
from app.fleet import FleetService  # noqa: E402


@pytest.fixture
def fake_client():
    c = FakeDockerClient()
    c.add_portal()
    return wire(c)


@pytest.fixture
def settings(tmp_path):
    data = tmp_path / "data"
    rec = tmp_path / "recordings"
    data.mkdir()
    rec.mkdir()
    return Settings(
        data_dir=str(data),
        recordings_dir=str(rec),
        portal_container_name="viofosync-fleet",
        hostname="portal123456",
        image_check_enabled=False,
    )


@pytest.fixture
def service(settings, fake_client):
    return FleetService(settings, DockerManager(fake_client))


@pytest.fixture
def app_instance(settings, fake_client):
    from app.main import create_app

    return create_app(settings, DockerManager(fake_client))


@pytest.fixture
def anon_client(app_instance):
    from fastapi.testclient import TestClient

    with TestClient(app_instance) as tc:
        yield tc


@pytest.fixture
def client(app_instance):
    """Authenticated admin TestClient."""
    from fastapi.testclient import TestClient

    with TestClient(app_instance) as tc:
        r = tc.post("/api/auth/setup", json={"username": "admin", "password": "adminpassword123"})
        assert r.status_code == 201, r.text
        yield tc
