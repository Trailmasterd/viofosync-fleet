"""In-memory fake of the Docker Engine objects used by DockerManager."""
from __future__ import annotations

import io
import itertools
import tarfile

import docker.errors

BUGGY_EXPORTER = '''def _test():
    cmd = ["-i", "color=size=64x64:duration=0.1:rate=1"]
    qsv = ["-i", "color=size=64x64:duration=0.1:rate=1"]
'''
FIXED_EXPORTER = BUGGY_EXPORTER.replace("64x64", "256x256")

_ids = itertools.count(1)


class FakeImage:
    def __init__(self, ref, iid):
        self.tags = [ref]
        self.id = iid
        self.attrs = {"RepoDigests": []}


class FakeImages:
    def __init__(self, reg):
        self.reg = reg

    def get(self, ref):
        for img in self.reg._imap.values():
            if ref == img.id or ref in img.tags:
                return img
        raise docker.errors.ImageNotFound(ref)

    def pull(self, ref):
        self.reg.pulls.append(ref)
        if ref in self.reg._imap:
            if self.reg.next_pull_id:
                self.reg._imap[ref].id = self.reg.next_pull_id
                self.reg.next_pull_id = None
            return self.reg._imap[ref]
        img = FakeImage(ref, self.reg.next_pull_id or "sha256:" + "b" * 64)
        self.reg.next_pull_id = None
        self.reg._imap[ref] = img
        return img


class FakeContainer:
    def __init__(self, reg, name, kwargs, image_id):
        self.reg = reg
        self.name = name
        self.id = f"cid{next(_ids):06d}"
        self.kwargs = kwargs
        self.started = False
        self.status = "created"
        n = next(_ids)
        self.attrs = {
            "State": {"Status": "created", "ExitCode": 0},
            "Config": {"Labels": dict(kwargs.get("labels") or {}), "Image": kwargs.get("image")},
            "Image": image_id,
            "HostConfig": {"PortBindings": {
                k: [{"HostIp": "", "HostPort": str(v)}] for k, v in (kwargs.get("ports") or {}).items()
            }},
            "NetworkSettings": {"Networks": {kwargs.get("network"): {}} if kwargs.get("network") else {}},
            "Mounts": [],
            "RestartCount": 0,
        }
        self.log_text = f"viofosync started for {name}\nexport encoder available: software, nvenc\n"

    def reload(self):
        if self.id not in {c.id for c in self.reg._cmap.values()}:
            raise docker.errors.NotFound(self.id)

    def start(self):
        self.started = True
        self.status = "running"
        self.attrs["State"]["Status"] = "running"

    def stop(self, timeout=None):
        self.status = "exited"
        self.attrs["State"]["Status"] = "exited"

    def restart(self, timeout=None):
        self.start()

    def remove(self, force=False):
        self.reg._cmap.pop(self.name, None)

    def logs(self, tail=200, timestamps=True, stdout=True, stderr=True):
        lines = [f"2026-12-17T00:00:0{i}Z line {i}" for i in range(5)]
        return ("\n".join(lines[-tail:]) + "\n" + self.log_text).encode()

    def get_archive(self, path):
        content = self.reg.image_files.get(path)
        if content is None:
            raise docker.errors.NotFound(path)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            data = content.encode()
            info = tarfile.TarInfo(name=path.rsplit("/", 1)[-1])
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        return [buf.getvalue()], {"name": path}


class FakeContainers:
    def __init__(self, reg):
        self.reg = reg

    def get(self, name):
        if name in self.reg._cmap:
            return self.reg._cmap[name]
        for c in self.reg._cmap.values():
            if c.id == name or c.id.startswith(name):
                return c
        raise docker.errors.NotFound(name)

    def list(self, all=False, filters=None):
        items = list(self.reg._cmap.values())
        if filters and "label" in filters:
            key, _, val = filters["label"].partition("=")
            items = [c for c in items if c.attrs["Config"]["Labels"].get(key) == val]
        return items

    def create(self, image=None, **kwargs):
        if "command" in kwargs and kwargs.get("entrypoint") == "":
            # temporary extraction container
            img = self.reg.images_api.get(image)
            c = FakeContainer(self.reg, f"extract{next(_ids)}", {"image": image}, img.id)
            self.reg._cmap[c.name] = c
            self.reg.extract_containers.append(c.name)
            return c
        name = kwargs.get("name")
        if name in self.reg._cmap:
            raise docker.errors.APIError(f"Conflict. The container name {name} is already in use")
        kwargs = dict(kwargs, image=image)
        img = self.reg.images_api.get(image)
        c = FakeContainer(self.reg, name, kwargs, img.id)
        self.reg._cmap[name] = c
        self.reg.created.append(kwargs)
        return c


class FakeNetwork:
    def __init__(self, name):
        self.name = name
        self.containers = []

    def reload(self):
        pass

    def connect(self, container):
        if container not in self.containers:
            self.containers.append(container)


class FakeNetworks:
    def __init__(self, reg):
        self.reg = reg

    def get(self, name):
        if name in self.reg._nmap:
            return self.reg._nmap[name]
        raise docker.errors.NotFound(name)

    def create(self, name, driver="bridge"):
        net = FakeNetwork(name)
        self.reg._nmap[name] = net
        return net


class FakeDockerClient:
    def __init__(self, exporter=BUGGY_EXPORTER, viofo_id="sha256:" + "a" * 64):
        self._cmap: dict = {}
        self._imap = {"robxyz/viofosync:latest": FakeImage("robxyz/viofosync:latest", viofo_id)}
        self._nmap = {}
        self.created = []
        self.pulls = []
        self.next_pull_id = None
        self.extract_containers = []
        self.image_files = {"/web/services/exporter.py": exporter}
        self.images_api = FakeImages(self)
        self.containers_api = FakeContainers(self)
        self.networks_api = FakeNetworks(self)

    def ping(self):
        return True

    def add_portal(self, cid="portal123456", name="viofosync-fleet",
                   data_src="/opt/stacks/viofosync-fleet/data",
                   rec_src="/mnt/dashcams"):
        mounts = []
        if data_src:
            mounts.append({"Type": "bind", "Source": data_src, "Destination": "/data"})
        if rec_src:
            mounts.append({"Type": "bind", "Source": rec_src, "Destination": "/recordings"})
        c = FakeContainer(self, name, {"labels": {}}, "sha256:portal")
        c.id = cid
        c.attrs["Mounts"] = mounts
        self._cmap[name] = c
        return c

    def add_foreign_container(self, name, host_port):
        c = FakeContainer(self, name, {"ports": {"80/tcp": host_port}, "labels": {}}, "sha256:x")
        self._cmap[name] = c
        return c


# DockerManager expects client.containers / .images / .networks
def wire(client: FakeDockerClient) -> FakeDockerClient:
    client.containers_store = client._cmap
    client.containers = client.containers_api
    client.images = client.images_api
    client.networks = client.networks_api
    return client
