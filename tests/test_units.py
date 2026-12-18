import os

import pytest

from app.docker_manager import host_paths_from_mounts, short_image_id
from app.fleet import FleetError
from app.nvenc import NvencPatcher, patch_exporter_source
from app.slugs import SlugError, slugify, validate_slug
from fakes import BUGGY_EXPORTER, FIXED_EXPORTER, FakeDockerClient, wire
from app.docker_manager import DockerManager


# ---- slugs -------------------------------------------------------------
@pytest.mark.parametrize("name,expected", [
    ("Truck 12", "truck-12"),
    ("  Truck   #7 ", "truck-7"),
    ("Dave's F-250", "daves-f-250"),
    ("Service Body/Truck", "service-body-truck"),
    ("TRUCK_01", "truck-01"),
    ("Café Truck", "cafe-truck"),
    ("!!!", ""),
])
def test_slugify(name, expected):
    assert slugify(name) == expected


@pytest.mark.parametrize("slug", ["truck-12", "a", "t1", "service-body-truck"])
def test_validate_slug_ok(slug):
    assert validate_slug(slug) == slug


@pytest.mark.parametrize("slug", ["", "Truck", "-truck", "truck-", "truck_1", "a b", "x" * 41, "../etc"])
def test_validate_slug_bad(slug):
    with pytest.raises(SlugError):
        validate_slug(slug)


# ---- ports -------------------------------------------------------------
def test_port_auto_assignment_increments(service):
    service.s.expose_truck_ports = True
    a = service.create_truck("Truck 1")
    b = service.create_truck("Truck 2")
    c = service.create_truck("Truck 3", port=8105)
    d = service.create_truck("Truck 4")
    assert (a["port"], b["port"], c["port"]) == (8101, 8102, 8105)
    assert d["port"] == 8103


def test_port_conflict_with_other_truck(service):
    service.s.expose_truck_ports = True
    service.create_truck("Truck 1")
    with pytest.raises(FleetError) as e:
        service.create_truck("Truck 2", port=8101)
    assert e.value.status_code == 409


def test_port_conflict_with_foreign_container(service, fake_client):
    service.s.expose_truck_ports = True
    fake_client.add_foreign_container("other", 8101)
    assert service.next_port() == 8102
    with pytest.raises(FleetError):
        service.create_truck("Truck 9", port=8101)


def test_port_8090_reserved(service):
    service.s.expose_truck_ports = True
    with pytest.raises(FleetError):
        service.create_truck("Truck 1", port=8090)


def test_port_range_start_env(settings, fake_client):
    settings.expose_truck_ports = True
    from app.fleet import FleetService

    settings.port_range_start = 8200
    svc = FleetService(settings, DockerManager(fake_client))
    assert svc.create_truck("Truck 1")["port"] == 8200


# ---- host paths --------------------------------------------------------
def test_host_paths_from_mounts():
    mounts = [
        {"Source": "/opt/stacks/viofosync-fleet/data", "Destination": "/data"},
        {"Source": "/mnt/dashcams", "Destination": "/recordings"},
        {"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"},
    ]
    assert host_paths_from_mounts(mounts) == {
        "data": "/opt/stacks/viofosync-fleet/data", "recordings": "/mnt/dashcams"}
    assert host_paths_from_mounts([]) == {"data": None, "recordings": None}


def test_host_paths_detected_by_name(service):
    hp = service.host_paths()
    assert hp["ok"]
    assert hp["host_data_dir"] == "/opt/stacks/viofosync-fleet/data"
    assert hp["host_recordings_dir"] == "/mnt/dashcams"
    assert hp["sources"] == {"data": "mount", "recordings": "mount"}


def test_host_paths_detected_by_hostname(settings, fake_client):
    from app.fleet import FleetService

    settings.portal_container_name = None
    settings.hostname = "portal123456"
    svc = FleetService(settings, DockerManager(fake_client))
    assert svc.host_paths()["host_data_dir"] == "/opt/stacks/viofosync-fleet/data"


def test_host_paths_env_override(settings, fake_client):
    from app.fleet import FleetService

    settings.host_data_dir = "/srv/fleet-data"
    settings.host_recordings_dir = "/srv/cams"
    svc = FleetService(settings, DockerManager(fake_client))
    hp = svc.host_paths()
    assert hp["host_data_dir"] == "/srv/fleet-data"
    assert hp["host_recordings_dir"] == "/srv/cams"
    assert hp["sources"] == {"data": "env", "recordings": "env"}


def test_host_paths_missing(settings):
    from app.fleet import FleetService

    c = wire(FakeDockerClient())
    c.add_portal(data_src=None, rec_src=None)
    svc = FleetService(settings, DockerManager(c))
    hp = svc.host_paths()
    assert not hp["ok"] and len(hp["errors"]) == 2
    with pytest.raises(FleetError) as e:
        svc.create_truck("Truck 1")
    assert e.value.status_code == 500


# ---- NVENC patcher -----------------------------------------------------
def test_patch_source_buggy_and_fixed():
    out, needed = patch_exporter_source(BUGGY_EXPORTER)
    assert needed and "64x64" not in out and out.count("256x256") == 2
    out2, needed2 = patch_exporter_source(FIXED_EXPORTER)
    assert not needed2 and out2 == FIXED_EXPORTER


def test_patcher_creates_patch_when_buggy(service, settings):
    res = service.patcher.ensure()
    assert res.status == "patched" and res.needed
    assert os.path.basename(res.path) == "exporter-aaaaaaaaaaaa.py"
    text = open(res.path).read()
    assert "color=size=256x256" in text and "64x64" not in text
    # second call is served from cache
    assert service.patcher.ensure().status == "cached"
    # temp extraction containers are cleaned up
    assert not [n for n in service.docker.client._cmap if n.startswith("extract")]


def test_patcher_skips_when_fixed_upstream(settings):
    from app.fleet import FleetService

    c = wire(FakeDockerClient(exporter=FIXED_EXPORTER))
    c.add_portal()
    svc = FleetService(settings, DockerManager(c))
    res = svc.patcher.ensure()
    assert res.status == "not-needed" and not res.needed and res.path is None
    assert not os.path.exists(svc.patcher.patch_path(res.short_id))
    t = svc.create_truck("Truck 1")
    kw = c.created[-1]
    assert not any(v["bind"] == "/web/services/exporter.py" for v in kw["volumes"].values())
    assert t["patch"]["status"] == "not-needed"


def test_patcher_disabled(settings, fake_client):
    p = NvencPatcher(DockerManager(fake_client), settings.patches_dir, settings.viofo_image, enabled=False)
    assert p.ensure().status == "disabled"


def test_short_image_id():
    assert short_image_id("sha256:" + "c" * 64) == "c" * 12
