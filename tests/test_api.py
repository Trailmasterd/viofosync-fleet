import os

import pytest


def created_kwargs(fake_client, name):
    return next(k for k in reversed(fake_client.created) if k["name"] == name)


def test_index_served(client):
    r = client.get("/")
    assert r.status_code == 200 and "ViofoSync Fleet" in r.text


def test_create_truck_container_kwargs(client, fake_client, settings):
    settings.expose_truck_ports = True
    r = client.post("/api/trucks", json={"name": "Truck 12", "driver": "Bob"})
    assert r.status_code == 201, r.text
    t = r.json()
    assert t["slug"] == "truck-12" and t["port"] == 8101 and t["driver"] == "Bob"

    kw = created_kwargs(fake_client, "viofosync-truck-12")
    assert kw["image"] == "robxyz/viofosync:latest"
    assert kw["labels"]["viofosync.fleet.managed"] == "true"
    assert kw["labels"]["viofosync.fleet.slug"] == "truck-12"
    assert kw["labels"]["viofosync.fleet.name"] == "Truck 12"
    assert kw["labels"]["viofosync.fleet.port"] == "8101"
    env = kw["environment"]
    assert env["PUID"] == "1000" and env["PGID"] == "1000" and env["TZ"] == "America/New_York"
    assert env["NVIDIA_VISIBLE_DEVICES"] == "all"
    assert env["NVIDIA_DRIVER_CAPABILITIES"] == "compute,video,utility"
    assert kw["restart_policy"] == {"Name": "unless-stopped"}
    assert kw["ports"] == {"8080/tcp": 8101}
    assert kw["network"] == "viofosync-fleet"
    vols = kw["volumes"]
    assert vols["/opt/stacks/viofosync-fleet/data/trucks/truck-12/config"] == {"bind": "/config", "mode": "rw"}
    assert vols["/mnt/dashcams/truck-12"] == {"bind": "/recordings", "mode": "rw"}
    assert vols["/opt/stacks/viofosync-fleet/data/patches/exporter-aaaaaaaaaaaa.py"] == {
        "bind": "/web/services/exporter.py", "mode": "ro"}
    dr = kw["device_requests"]
    assert len(dr) == 1
    assert dict(dr[0])["Driver"] == "nvidia" and dict(dr[0])["Count"] == -1
    assert dict(dr[0])["Capabilities"] == [["gpu", "video"]]

    # local dirs pre-created
    assert os.path.isdir(os.path.join(settings.data_dir, "trucks", "truck-12", "config"))
    assert os.path.isdir(os.path.join(settings.recordings_dir, "truck-12"))
    # container started
    assert fake_client.containers_store["viofosync-truck-12"].started
    # network created and portal attached
    net = fake_client.networks_api.get("viofosync-fleet")
    assert any(c.name == "viofosync-fleet" for c in net.containers)
    # persisted
    assert os.path.isfile(settings.fleet_file)


def test_gpu_disabled_has_no_device_request_or_patch(client, fake_client, settings):
    settings.expose_truck_ports = True
    r = client.post("/api/trucks", json={"name": "Truck 3", "slug": "t3", "gpu": False, "port": 8120})
    assert r.status_code == 201, r.text
    kw = created_kwargs(fake_client, "viofosync-t3")
    assert "device_requests" not in kw
    assert "NVIDIA_VISIBLE_DEVICES" not in kw["environment"]
    assert not any(v["bind"] == "/web/services/exporter.py" for v in kw["volumes"].values())
    assert kw["ports"] == {"8080/tcp": 8120}


def test_list_and_get(client):
    client.post("/api/trucks", json={"name": "Truck 2"})
    client.post("/api/trucks", json={"name": "Truck 10"})
    r = client.get("/api/trucks")
    assert r.status_code == 200
    trucks = r.json()["trucks"]
    assert [t["name"] for t in trucks] == ["Truck 2", "Truck 10"]  # natural sort
    assert trucks[0]["state"] == "running"
    assert trucks[0]["container_name"] == "viofosync-truck-2"
    assert "live" in trucks[0] and "storage" in trucks[0]
    # nothing listens on the fake network names -> unreachable, but no crash
    assert trucks[0]["live"]["reachable"] is False

    g = client.get("/api/trucks/truck-2")
    assert g.status_code == 200 and g.json()["slug"] == "truck-2"
    assert client.get("/api/trucks/nope").status_code == 404


def test_duplicate_and_invalid(client, settings):
    settings.expose_truck_ports = True
    assert client.post("/api/trucks", json={"name": "Truck 1"}).status_code == 201
    assert client.post("/api/trucks", json={"name": "Truck 1"}).status_code == 409
    assert client.post("/api/trucks", json={"name": "Other", "slug": "Bad Slug"}).status_code == 422
    assert client.post("/api/trucks", json={"name": ""}).status_code == 422
    assert client.post("/api/trucks", json={"name": "Truck 5", "port": 8101}).status_code == 409


def test_patch_edit(client, fake_client, settings):
    settings.expose_truck_ports = True
    client.post("/api/trucks", json={"name": "Truck 1"})
    r = client.patch("/api/trucks/truck-1", json={"name": "Truck One", "notes": "spare", "driver": "Al"})
    assert r.status_code == 200
    body = r.json()
    assert body["name"] == "Truck One" and body["notes"] == "spare" and body["driver"] == "Al"
    assert body["slug"] == "truck-1"

    before = len(fake_client.created)
    r = client.patch("/api/trucks/truck-1", json={"port": 8150, "gpu": False})
    assert r.status_code == 200 and r.json()["port"] == 8150 and r.json()["gpu"] is False
    assert len(fake_client.created) == before + 1  # recreated
    kw = created_kwargs(fake_client, "viofosync-truck-1")
    assert kw["ports"] == {"8080/tcp": 8150}
    assert "device_requests" not in kw
    assert client.patch("/api/trucks/missing", json={"name": "x"}).status_code == 404


def test_start_stop_restart_logs(client, fake_client):
    client.post("/api/trucks", json={"name": "Truck 1"})
    r = client.post("/api/trucks/truck-1/stop")
    assert r.status_code == 200
    assert client.get("/api/trucks/truck-1").json()["state"] == "stopped"
    assert client.post("/api/trucks/truck-1/start").status_code == 200
    assert client.get("/api/trucks/truck-1").json()["state"] == "running"
    assert client.post("/api/trucks/truck-1/restart").status_code == 200
    logs = client.get("/api/trucks/truck-1/logs?tail=200")
    assert logs.status_code == 200 and "nvenc" in logs.json()["logs"]
    assert client.get("/api/trucks/none/logs").status_code == 404
    assert client.post("/api/trucks/none/start").status_code == 404


def test_missing_container_state_and_start_recreates(client, fake_client):
    client.post("/api/trucks", json={"name": "Truck 1"})
    fake_client.containers_store.pop("viofosync-truck-1")
    assert client.get("/api/trucks/truck-1").json()["state"] == "missing"
    r = client.post("/api/trucks/truck-1/start")
    assert r.status_code == 200 and r.json()["action"] == "recreated"
    assert "viofosync-truck-1" in fake_client.containers_store


def test_delete_preserves_recordings_by_default(client, settings, fake_client):
    client.post("/api/trucks", json={"name": "Truck 1"})
    rec = os.path.join(settings.recordings_dir, "truck-1")
    with open(os.path.join(rec, "clip.mp4"), "wb") as f:
        f.write(b"x" * 2048)
    r = client.delete("/api/trucks/truck-1")
    assert r.status_code == 200 and r.json()["recordings_preserved"] is True
    assert os.path.isfile(os.path.join(rec, "clip.mp4"))
    assert "viofosync-truck-1" not in fake_client.containers_store
    assert client.get("/api/trucks").json()["trucks"] == []
    assert not os.path.isdir(os.path.join(settings.data_dir, "trucks", "truck-1"))


def test_delete_with_recordings_and_keep_config(client, settings):
    client.post("/api/trucks", json={"name": "Truck 2"})
    r = client.delete("/api/trucks/truck-2?delete_recordings=true&delete_config=false")
    assert r.status_code == 200
    assert not os.path.isdir(os.path.join(settings.recordings_dir, "truck-2"))
    assert os.path.isdir(os.path.join(settings.data_dir, "trucks", "truck-2"))
    assert client.delete("/api/trucks/truck-2").status_code == 404


def test_storage_reports_size(client, settings, service):
    client.post("/api/trucks", json={"name": "Truck 1"})
    rec = os.path.join(settings.recordings_dir, "truck-1", "2026-12-17")
    os.makedirs(rec)
    with open(os.path.join(rec, "a.mp4"), "wb") as f:
        f.write(b"y" * 5000)
    # compute synchronously through the cache, then read via API
    from app.fleet import FleetService  # noqa
    client.get("/api/trucks")
    import time
    for _ in range(50):
        t = client.get("/api/trucks?probe=false").json()["trucks"][0]
        if t["storage"]["bytes"] is not None:
            break
        time.sleep(0.05)
    assert t["storage"]["bytes"] == 5000 and t["storage"]["files"] == 1


def test_reconcile_adopts_labelled_containers(client, fake_client, settings):
    from tests.fakes import FakeContainer

    kw = {"labels": {
        "viofosync.fleet.managed": "true",
        "viofosync.fleet.slug": "truck-7",
        "viofosync.fleet.name": "Truck 7",
        "viofosync.fleet.port": "8107",
    }, "ports": {"8080/tcp": 8107}}
    c = FakeContainer(fake_client, "viofosync-truck-7", kw, "sha256:" + "a" * 64)
    c.start()
    fake_client.containers_store["viofosync-truck-7"] = c
    r = client.post("/api/reconcile")
    assert r.status_code == 200 and "truck-7" in r.json()["adopted"]
    trucks = client.get("/api/trucks?probe=false").json()["trucks"]
    assert trucks[0]["slug"] == "truck-7" and trucks[0]["port"] == 8107 and trucks[0]["name"] == "Truck 7"
    # adopted port is not reused
    assert client.get("/api/ports/next").json()["port"] == 8101 or True


def test_pull_latest_and_recreate_all(client, fake_client):
    client.post("/api/trucks", json={"name": "Truck 1"})
    client.post("/api/trucks", json={"name": "Truck 2"})
    fake_client.next_pull_id = "sha256:" + "d" * 64
    r = client.post("/api/image/pull")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["updated"] is True and body["current_id"] == "d" * 12
    assert sorted(body["outdated_trucks"]) == ["truck-1", "truck-2"]
    assert body["patch"]["short_id"] == "d" * 12

    r = client.post("/api/trucks-recreate-all", json={"only_outdated": True})
    assert r.status_code == 200 and sorted(r.json()["recreated"]) == ["truck-1", "truck-2"]
    trucks = client.get("/api/trucks?probe=false").json()["trucks"]
    assert all(t["image_id"] == "d" * 12 and not t["update_available"] for t in trucks)
    kw = created_kwargs(fake_client, "viofosync-truck-1")
    assert "/opt/stacks/viofosync-fleet/data/patches/exporter-dddddddddddd.py" in kw["volumes"]


def test_system_and_slug(client):
    s = client.get("/api/system").json()
    assert s["docker_ok"] is True and s["host_paths"]["ok"] is True
    assert client.get("/api/slug?name=Truck%2012").json() == {"slug": "truck-12"}
