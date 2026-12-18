"""FastAPI application for the ViofoSync Fleet Portal."""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import Settings
from .docker_manager import DockerManager, DockerUnavailable
from .fleet import FleetError, FleetService, probe_all

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("fleet.api")

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


class TruckCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    slug: str | None = Field(default=None, max_length=40)
    driver: str | None = Field(default="", max_length=120)
    notes: str | None = Field(default="", max_length=500)
    gpu: bool = True
    port: int | None = Field(default=None, ge=1, le=65535)


class TruckUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=80)
    driver: str | None = Field(default=None, max_length=120)
    notes: str | None = Field(default=None, max_length=500)
    gpu: bool | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    recreate: bool = False


class RecreateAll(BaseModel):
    only_outdated: bool = False


def create_app(settings: Settings | None = None, docker=None) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        svc: FleetService = app.state.fleet
        try:
            os.makedirs(settings.data_dir, exist_ok=True)
            os.makedirs(settings.patches_dir, exist_ok=True)
        except OSError as exc:
            log.warning("Could not prepare data dir: %s", exc)
        try:
            svc.ensure_network()
            host = svc.host_paths(refresh=True)
            if not host["ok"]:
                for e in host["errors"]:
                    log.warning(e)
            else:
                log.info("Host paths: data=%s recordings=%s", host["host_data_dir"], host["host_recordings_dir"])
            log.info("Reconcile on startup: %s", svc.reconcile())
            if settings.patch_nvenc_probe and svc.docker.get_image(settings.viofo_image) is not None:
                log.info("NVENC patch check: %s", svc.patcher.ensure().as_dict())
        except Exception as exc:
            log.warning("Startup checks incomplete (Docker unavailable?): %s", exc)
        yield

    app = FastAPI(title="ViofoSync Fleet Portal", lifespan=lifespan)
    app.state.settings = settings
    app.state.fleet = FleetService(settings, docker or DockerManager())

    @app.exception_handler(FleetError)
    async def fleet_error_handler(request: Request, exc: FleetError):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})

    @app.exception_handler(DockerUnavailable)
    async def docker_error_handler(request: Request, exc: DockerUnavailable):
        return JSONResponse(status_code=503, content={"detail": str(exc)})

    def svc() -> FleetService:
        return app.state.fleet

    # ---- UI -----------------------------------------------------------
    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(os.path.join(STATIC_DIR, "index.html"),
                            headers={"Cache-Control": "no-cache"})

    if os.path.isdir(STATIC_DIR):
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    # ---- API ----------------------------------------------------------
    @app.get("/api/health")
    def health():
        return {"ok": True}

    @app.get("/api/system")
    def system():
        return svc().system_info()

    @app.get("/api/slug")
    def slug_preview(name: str = ""):
        from .slugs import slugify

        return {"slug": slugify(name)}

    @app.get("/api/ports/next")
    def next_port():
        return {"port": svc().next_port()}

    @app.get("/api/trucks")
    async def list_trucks(probe: bool = True):
        import anyio

        trucks = await anyio.to_thread.run_sync(svc().list_trucks)
        if probe:
            await probe_all(trucks, timeout=settings.probe_timeout)
        return {"trucks": trucks}

    @app.post("/api/trucks", status_code=201)
    def create_truck(body: TruckCreate):
        import anyio  # noqa: F401

        t = svc().create_truck(
            name=body.name, slug=body.slug, notes=body.notes or "", driver=body.driver or "",
            gpu=body.gpu, port=body.port,
        )
        return t

    @app.get("/api/trucks/{slug}")
    async def get_truck(slug: str):
        import anyio

        def load():
            t = svc().store.get(slug)
            if t is None:
                raise FleetError(f"Truck '{slug}' not found.", 404)
            return svc().truck_view(t)

        view = await anyio.to_thread.run_sync(load)
        await probe_all([view], timeout=settings.probe_timeout)
        return view

    @app.patch("/api/trucks/{slug}")
    def update_truck(slug: str, body: TruckUpdate):
        return svc().update_truck(slug, **body.model_dump())

    @app.delete("/api/trucks/{slug}")
    def delete_truck(slug: str, delete_recordings: bool = False, delete_config: bool = True):
        return svc().delete_truck(slug, delete_recordings=delete_recordings, delete_config=delete_config)

    @app.post("/api/trucks/{slug}/start")
    def start_truck(slug: str):
        return svc().action(slug, "start")

    @app.post("/api/trucks/{slug}/stop")
    def stop_truck(slug: str):
        return svc().action(slug, "stop")

    @app.post("/api/trucks/{slug}/restart")
    def restart_truck(slug: str):
        return svc().action(slug, "restart")

    @app.post("/api/trucks/{slug}/recreate")
    def recreate_truck(slug: str):
        return svc().recreate_truck(slug)

    @app.get("/api/trucks/{slug}/logs")
    def truck_logs(slug: str, tail: int = Query(200, ge=1, le=5000)):
        return {"slug": slug, "tail": tail, "logs": svc().logs(slug, tail)}

    @app.post("/api/reconcile")
    def reconcile():
        return svc().reconcile()

    @app.post("/api/image/pull")
    def pull_image():
        return svc().pull_latest()

    @app.post("/api/trucks-recreate-all")
    def recreate_all(body: RecreateAll | None = None):
        return svc().recreate_all(only_outdated=bool(body and body.only_outdated))

    return app


app = create_app()
