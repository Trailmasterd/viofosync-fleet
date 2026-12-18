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
    )


@pytest.fixture
def service(settings, fake_client):
    return FleetService(settings, DockerManager(fake_client))


@pytest.fixture
def client(settings, fake_client):
    from fastapi.testclient import TestClient

    from app.main import create_app

    app = create_app(settings, DockerManager(fake_client))
    with TestClient(app) as tc:
        yield tc
