"""FastAPI application for the ViofoSync Fleet Portal."""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .auth import AuthManager, client_ip, require_admin, require_user
from .config import Settings
from .docker_manager import DockerManager, DockerUnavailable
from .fleet import FleetError, FleetService, probe_all
from .provisioning import require_provisioning_key
from .proxy import router as proxy_router
from .users import UserError, UserStore

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("fleet.api")

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


class SetupRequest(BaseModel):
    username: str = Field(min_length=2, max_length=40)
    password: str = Field(min_length=8, max_length=200)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=200)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=8, max_length=200)


class UserCreate(BaseModel):
    username: str = Field(min_length=2, max_length=40)
    password: str = Field(min_length=8, max_length=200)
    role: str = Field(default="viewer")


class UserUpdate(BaseModel):
    role: str | None = None
    password: str | None = Field(default=None, min_length=8, max_length=200)


class ProvisioningUserUpsert(BaseModel):
    username: str | None = Field(default=None, min_length=2, max_length=40)
    email: str | None = Field(default=None, max_length=254)
    name: str | None = Field(default=None, max_length=120)
    role: str | None = None
    password: str | None = Field(default=None, min_length=8, max_length=200)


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
            _ = app.state.auth.serializer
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
        try:
            svc.updates.check_in_background()
        except Exception as exc:  # pragma: no cover
            log.warning("Could not start image update check: %s", exc)
        yield
        client = getattr(app.state, "proxy_client", None)
        if client is not None:
            await client.aclose()

    app = FastAPI(title="ViofoSync Fleet Portal", lifespan=lifespan)
    app.state.settings = settings
    app.state.fleet = FleetService(settings, docker or DockerManager())
    app.state.users = UserStore(settings.users_file)
    app.state.auth = AuthManager(
        app.state.users,
        secret_path=settings.session_secret_file,
        max_age=settings.session_max_age,
    )

    @app.exception_handler(FleetError)
    async def fleet_error_handler(request: Request, exc: FleetError):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})

    @app.exception_handler(UserError)
    async def user_error_handler(request: Request, exc: UserError):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})

    @app.exception_handler(DockerUnavailable)
    async def docker_error_handler(request: Request, exc: DockerUnavailable):
        return JSONResponse(status_code=503, content={"detail": str(exc)})

    def svc() -> FleetService:
        return app.state.fleet

    def auth() -> AuthManager:
        return app.state.auth

    def users() -> UserStore:
        return app.state.users

    # ---- UI -----------------------------------------------------------
    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(
            os.path.join(STATIC_DIR, "index.html"),
            headers={"Cache-Control": "no-cache"},
        )

    if os.path.isdir(STATIC_DIR):
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    # ---- Public Health & Auth -----------------------------------------
    @app.get("/api/health")
    def health():
        return {"ok": True}

    @app.get("/api/auth/status")
    def auth_status(request: Request):
        setup_required = users().count() == 0
        user = None if setup_required else auth().user_from_request(request)
        return {
            "setup_required": setup_required,
            "authenticated": user is not None,
            "user": {"username": user["username"], "role": user["role"]} if user else None,
        }

    @app.post("/api/auth/setup", status_code=201)
    def auth_setup(body: SetupRequest, request: Request, response: Response):
        user = users().setup_initial_admin(body.username, body.password)
        secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        auth().set_cookie(response, user["username"], user["role"], secure=secure)
        return {"authenticated": True, "user": {"username": user["username"], "role": user["role"]}}

    @app.post("/api/auth/login")
    def auth_login(body: LoginRequest, request: Request, response: Response):
        if users().count() == 0:
            raise HTTPException(status_code=403, detail="Initial admin setup is required first.")
        ip = client_ip(request)
        retry_after = auth().limiter.check(ip)
        if retry_after is not None:
            raise HTTPException(
                status_code=429,
                detail="Too many failed login attempts. Try again shortly.",
                headers={"Retry-After": str(int(retry_after))},
            )
        user = users().authenticate(body.username, body.password)
        if user is None:
            auth().limiter.record_failure(ip)
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        auth().limiter.reset(ip)
        secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        auth().set_cookie(response, user["username"], user["role"], secure=secure)
        return {"authenticated": True, "user": {"username": user["username"], "role": user["role"]}}

    @app.post("/api/auth/logout")
    def auth_logout(response: Response, _user: dict = Depends(require_user)):
        auth().clear_cookie(response)
        return {"ok": True}

    @app.post("/api/auth/password")
    def auth_change_password(body: PasswordChangeRequest, user: dict = Depends(require_user)):
        users().change_password(user["username"], body.current_password, body.new_password)
        return {"ok": True}

    # ---- Admin User Management ----------------------------------------
    @app.get("/api/users")
    def list_users(_admin: dict = Depends(require_admin)):
        return {"users": users().list()}

    @app.post("/api/users", status_code=201)
    def create_user(body: UserCreate, _admin: dict = Depends(require_admin)):
        return users().create(body.username, body.password, body.role)

    @app.patch("/api/users/{username}")
    def update_user(username: str, body: UserUpdate, _admin: dict = Depends(require_admin)):
        return users().update(username, role=body.role, password=body.password)

    @app.delete("/api/users/{username}")
    def delete_user(username: str, _admin: dict = Depends(require_admin)):
        return users().delete(username)

    # ---- OHW Employees provisioning (service key) ---------------------
    @app.get("/api/provisioning/users")
    def provisioning_list_users(_auth: None = Depends(require_provisioning_key)):
        return {"users": users().list()}

    @app.post("/api/provisioning/users")
    def provisioning_upsert_user(
        body: ProvisioningUserUpsert,
        response: Response,
        _auth: None = Depends(require_provisioning_key),
    ):
        user, created = users().upsert(
            username=body.username,
            email=body.email,
            name=body.name,
            role=body.role,
            password=body.password,
        )
        response.status_code = 201 if created else 200
        return user

    @app.post("/api/provisioning/users/{user_id}/deactivate")
    def provisioning_deactivate_user(
        user_id: str,
        _auth: None = Depends(require_provisioning_key),
    ):
        user = users().deactivate(user_id)
        return {**user, "deactivated": True}

    # ---- Fleet API (Viewer read, Admin write) -------------------------
    @app.get("/api/system")
    def system(_user: dict = Depends(require_user)):
        return svc().system_info()

    @app.get("/api/slug")
    def slug_preview(name: str = "", _user: dict = Depends(require_user)):
        from .slugs import slugify

        return {"slug": slugify(name)}

    @app.get("/api/ports/next")
    def next_port(_user: dict = Depends(require_user)):
        return {"port": svc().next_port()}

    @app.get("/api/trucks")
    async def list_trucks(probe: bool = True, _user: dict = Depends(require_user)):
        import anyio

        trucks = await anyio.to_thread.run_sync(svc().list_trucks)
        if probe:
            await probe_all(trucks, timeout=settings.probe_timeout)
        return {"trucks": trucks}

    @app.post("/api/trucks", status_code=201)
    def create_truck(body: TruckCreate, _admin: dict = Depends(require_admin)):
        return svc().create_truck(
            name=body.name,
            slug=body.slug,
            notes=body.notes or "",
            driver=body.driver or "",
            gpu=body.gpu,
            port=body.port,
        )

    @app.get("/api/trucks/{slug}")
    async def get_truck(slug: str, _user: dict = Depends(require_user)):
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
    def update_truck(slug: str, body: TruckUpdate, _admin: dict = Depends(require_admin)):
        return svc().update_truck(slug, **body.model_dump())

    @app.delete("/api/trucks/{slug}")
    def delete_truck(
        slug: str,
        delete_recordings: bool = False,
        delete_config: bool = True,
        _admin: dict = Depends(require_admin),
    ):
        return svc().delete_truck(slug, delete_recordings=delete_recordings, delete_config=delete_config)

    @app.post("/api/trucks/{slug}/start")
    def start_truck(slug: str, _admin: dict = Depends(require_admin)):
        return svc().action(slug, "start")

    @app.post("/api/trucks/{slug}/stop")
    def stop_truck(slug: str, _admin: dict = Depends(require_admin)):
        return svc().action(slug, "stop")

    @app.post("/api/trucks/{slug}/restart")
    def restart_truck(slug: str, _admin: dict = Depends(require_admin)):
        return svc().action(slug, "restart")

    @app.post("/api/trucks/{slug}/recreate")
    def recreate_truck(slug: str, _admin: dict = Depends(require_admin)):
        return svc().recreate_truck(slug)

    @app.get("/api/trucks/{slug}/logs")
    def truck_logs(slug: str, tail: int = Query(200, ge=1, le=5000), _admin: dict = Depends(require_admin)):
        return {"slug": slug, "tail": tail, "logs": svc().logs(slug, tail)}

    @app.post("/api/reconcile")
    def reconcile(_admin: dict = Depends(require_admin)):
        return svc().reconcile()

    @app.post("/api/image/pull")
    def pull_image(_admin: dict = Depends(require_admin)):
        return svc().pull_latest()

    @app.post("/api/image/check")
    def check_image(_admin: dict = Depends(require_admin)):
        svc().updates.check_now()
        return svc().image_update_status(refresh_if_stale=False)

    @app.post("/api/trucks-recreate-all")
    def recreate_all(body: RecreateAll | None = None, _admin: dict = Depends(require_admin)):
        return svc().recreate_all(only_outdated=bool(body and body.only_outdated))

    # ---- Authenticated Reverse Proxy ----------------------------------
    app.include_router(proxy_router)

    return app


app = create_app()
