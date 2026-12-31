"""FastAPI application for the ViofoSync Fleet Portal."""
from __future__ import annotations

import logging
import os
import secrets
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from urllib.parse import quote

from .auth import (
    OIDC_COOKIE,
    AuthManager,
    client_ip,
    public_base_url,
    request_is_https,
    require_admin,
    require_user,
)
from .config import Settings
from .docker_manager import DockerManager, DockerUnavailable
from .fleet import FleetError, FleetService, probe_all
from .oidc import (
    OidcClient,
    OidcError,
    extract_groups,
    extract_paychex_employee_id,
    map_role,
    pkce_pair,
    username_hint,
)
from .provisioning import require_provisioning_key
from .proxy import router as proxy_router
from .users import UserError, UserStore

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("fleet.api")

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


def secrets_equal(left: str | None, right: str | None) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if len(left) != len(right):
        return False
    return secrets.compare_digest(left, right)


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
    employeeId: str | int | None = None
    paychex_employee_id: str | int | None = None


class ProvisioningEmployeeIdUpdate(BaseModel):
    employeeId: str | int | None = None
    paychex_employee_id: str | int | None = None


def _normalize_employee_id_input(value: str | int | None) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    return text or None


def resolve_paychex_employee_id(
    employee_id: str | int | None, paychex_employee_id: str | int | None
) -> str | None:
    left = _normalize_employee_id_input(employee_id)
    right = _normalize_employee_id_input(paychex_employee_id)
    if left and right and left != right:
        raise HTTPException(
            status_code=422,
            detail="employeeId and paychex_employee_id must match when both are provided.",
        )
    return right or left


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
        oidc = getattr(app.state, "oidc", None)
        if oidc is not None:
            oidc.close()

    app = FastAPI(title="ViofoSync Fleet Portal", lifespan=lifespan)
    app.state.settings = settings
    app.state.fleet = FleetService(settings, docker or DockerManager())
    app.state.users = UserStore(settings.users_file)
    app.state.auth = AuthManager(
        app.state.users,
        secret_path=settings.session_secret_file,
        max_age=settings.session_max_age,
    )
    app.state.oidc = OidcClient(settings) if settings.oidc_enabled else None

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

    def oidc() -> OidcClient:
        client = app.state.oidc
        if client is None:
            raise HTTPException(status_code=404, detail="OIDC is not configured.")
        return client

    def oidc_redirect_uri(request: Request) -> str:
        if settings.oidc_redirect_uri:
            return settings.oidc_redirect_uri
        return public_base_url(request).rstrip("/") + "/api/auth/oidc/callback"

    def oidc_error_redirect(message: str) -> RedirectResponse:
        return RedirectResponse(url="/?oidc_error=" + quote(message, safe=""), status_code=302)

    def auth_status_payload(request: Request) -> dict:
        setup_required = not users().has_local_users()
        user = auth().user_from_request(request)
        oidc_session = bool(user and user.get("auth_method") == "oidc")
        return {
            "setup_required": setup_required,
            "authenticated": user is not None,
            "user": {"username": user["username"], "role": user["role"]} if user else None,
            "oidc_enabled": settings.oidc_enabled,
            "oidc_provider_name": settings.oidc_provider_name,
            "allow_local_login": settings.allow_local_login,
            "oidc_session": oidc_session,
        }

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
        return auth_status_payload(request)

    @app.post("/api/auth/setup", status_code=201)
    def auth_setup(body: SetupRequest, request: Request, response: Response):
        if not settings.allow_local_login:
            raise HTTPException(status_code=403, detail="Local login is disabled.")
        user = users().setup_initial_admin(body.username, body.password)
        auth().set_cookie(response, user["username"], user["role"], secure=request_is_https(request), method="local")
        return {"authenticated": True, "user": {"username": user["username"], "role": user["role"]}}

    @app.post("/api/auth/login")
    def auth_login(body: LoginRequest, request: Request, response: Response):
        if not settings.allow_local_login:
            raise HTTPException(status_code=403, detail="Local login is disabled.")
        if not users().has_local_users():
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
        auth().set_cookie(response, user["username"], user["role"], secure=request_is_https(request), method="local")
        return {"authenticated": True, "user": {"username": user["username"], "role": user["role"]}}

    @app.get("/api/auth/oidc/login")
    def oidc_login(request: Request):
        if not settings.oidc_enabled:
            raise HTTPException(status_code=404, detail="OIDC is not configured.")
        try:
            redirect_uri = oidc_redirect_uri(request)
            state = secrets.token_urlsafe(32)
            nonce = secrets.token_urlsafe(32)
            verifier, challenge = pkce_pair()
            url = oidc().authorization_url(
                redirect_uri=redirect_uri,
                state=state,
                nonce=nonce,
                challenge=challenge,
            )
        except OidcError as exc:
            log.warning("OIDC login start failed: %s", exc.message)
            return oidc_error_redirect("SSO sign-in could not be started. Try again or use local login.")
        response = RedirectResponse(url=url, status_code=302)
        auth().set_oidc_cookie(
            response,
            {
                "state": state,
                "nonce": nonce,
                "verifier": verifier,
                "redirect_uri": redirect_uri,
            },
            secure=request_is_https(request),
        )
        return response

    @app.get("/api/auth/oidc/callback")
    def oidc_callback(request: Request):
        if not settings.oidc_enabled:
            raise HTTPException(status_code=404, detail="OIDC is not configured.")
        error = request.query_params.get("error")
        if error:
            description = request.query_params.get("error_description") or error
            response = oidc_error_redirect(f"SSO sign-in failed: {description}")
            auth().clear_oidc_cookie(response)
            return response
        code = request.query_params.get("code")
        state = request.query_params.get("state")
        stored = auth().load_oidc_state(request.cookies.get(OIDC_COOKIE))
        if not code or not state or not stored:
            response = oidc_error_redirect("SSO sign-in failed: invalid or expired login state. Please try again.")
            auth().clear_oidc_cookie(response)
            return response
        if not secrets_equal(state, stored.get("state")):
            response = oidc_error_redirect("SSO sign-in failed: invalid or expired login state. Please try again.")
            auth().clear_oidc_cookie(response)
            return response
        try:
            token_payload = oidc().exchange_code(
                code=code,
                redirect_uri=stored.get("redirect_uri") or oidc_redirect_uri(request),
                code_verifier=stored.get("verifier") or "",
            )
            claims = oidc().resolve_claims(token_payload, stored.get("nonce") or "")
        except OidcError as exc:
            log.warning("OIDC callback failed: %s", exc.message)
            response = oidc_error_redirect("SSO sign-in failed. Please try again.")
            auth().clear_oidc_cookie(response)
            return response
        role = map_role(
            extract_groups(claims),
            settings.oidc_admin_groups,
            settings.oidc_viewer_groups,
        )
        if role is None:
            allowed = ", ".join(settings.oidc_admin_groups + settings.oidc_viewer_groups)
            response = oidc_error_redirect(
                f"Access denied. Your account is not in an authorized group ({allowed})."
            )
            auth().clear_oidc_cookie(response)
            return response
        try:
            user = users().upsert_oidc_user(
                sub=str(claims.get("sub") or ""),
                username_hint=username_hint(claims),
                email=claims.get("email") if isinstance(claims.get("email"), str) else None,
                role=role,
                paychex_employee_id=extract_paychex_employee_id(claims),
            )
        except UserError as exc:
            response = oidc_error_redirect(exc.message)
            auth().clear_oidc_cookie(response)
            return response
        if role == "viewer" and user.get("role") != "viewer":
            response = oidc_error_redirect("SSO sign-in failed. Please try again.")
            auth().clear_oidc_cookie(response)
            return response
        if user.get("has_local_password"):
            response = oidc_error_redirect("SSO sign-in failed. Please try again.")
            auth().clear_oidc_cookie(response)
            return response
        response = RedirectResponse(url="/", status_code=302)
        auth().clear_oidc_cookie(response)
        auth().set_cookie(
            response,
            user["username"],
            user["role"],
            secure=request_is_https(request),
            method="oidc",
        )
        return response

    @app.post("/api/auth/logout")
    def auth_logout(request: Request, response: Response, user: dict = Depends(require_user)):
        auth().clear_cookie(response)
        payload = {"ok": True}
        if user.get("auth_method") == "oidc" and settings.oidc_enabled and app.state.oidc is not None:
            logout_url = app.state.oidc.end_session_url(public_base_url(request).rstrip("/") + "/")
            if logout_url:
                payload["logout_url"] = logout_url
        return payload

    @app.post("/api/auth/password")
    def auth_change_password(body: PasswordChangeRequest, user: dict = Depends(require_user)):
        if user.get("auth_method") == "oidc" or not user.get("has_local_password"):
            raise HTTPException(status_code=403, detail="Password changes are not available for SSO accounts.")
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
            paychex_employee_id=resolve_paychex_employee_id(body.employeeId, body.paychex_employee_id),
        )
        response.status_code = 201 if created else 200
        return user

    @app.patch("/api/provisioning/users/{user_id}/employee-id")
    def provisioning_set_employee_id(
        user_id: str,
        body: ProvisioningEmployeeIdUpdate,
        _auth: None = Depends(require_provisioning_key),
    ):
        paychex = resolve_paychex_employee_id(body.employeeId, body.paychex_employee_id)
        if not paychex:
            raise HTTPException(status_code=422, detail="Provide employeeId or paychex_employee_id.")
        return users().set_paychex_employee_id(user_id, paychex)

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
