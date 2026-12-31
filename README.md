# ViofoSync Fleet Portal

One authenticated web portal for a fleet of Viofo dashcams. Each truck runs its own stock
[`robxyz/viofosync`](https://github.com/RobXYZ/viofosync) container on a private Docker
network, and the Fleet Portal creates, manages, updates, and reverse-proxies them all behind a
single login at `http://192.168.8.41:8090`.

- **SSO & Multi-User Auth**: optional OpenID Connect SSO (Authentik) plus local username/password
  fallback, first-run **Create Admin Account** screen, bcrypt password hashes in `/data/users.json`,
  signed HTTP-only session cookies (14 days, secret persisted in `/data/.session_secret`), and
  `admin` / `viewer` roles.
- **Zero Per-Truck Passwords or Setup Wizards**: new trucks are pre-seeded with a valid
  `config.json` (`WEB_PASSWORD_DISABLED: true`, `INSTANCE_NAME`, `SESSION_SECRET`,
  `WEB_PASSWORD_HASH`) so clicking **Open** goes straight into `viofosync`.
- **Private Truck Containers + Authenticated Reverse Proxy**: by default (`EXPOSE_TRUCK_PORTS=false`),
  truck containers publish no host ports and are only reachable through the portal's authenticated
  HTTP + WebSocket proxy at `/t/<slug>/` (with `Range` / `206` video streaming).
- **Dark-Mode Fleet Overview & Viewer**: container state, live web-UI status, background storage
  usage, driver/notes, and a built-in full-screen truck viewer with a dropdown switcher.
- **NVIDIA GPU + Automatic NVENC Fix**: passes through the GPU and automatically patches
  viofosync's `64x64` NVENC probe bug (skipped automatically once upstream fixes it).
- **Update Button Only When Needed**: **Update viofosync** / **Update N Trucks** appears only when a
  newer registry digest is detected or trucks are running an older local image.

## Deploy in Dockge (CT 120)

1. Open Dockge at `http://192.168.8.41:5001`, click **+ Compose**, and name the stack `viofosync-fleet`.
2. On CT 120, create the stack data directory and record the Docker socket group id:

   ```bash
   mkdir -p /opt/stacks/viofosync-fleet/data
   chown -R 1000:1000 /opt/stacks/viofosync-fleet/data
   # recordings must also be readable and writable by UID 1000
   chown -R 1000:1000 /mnt/dashcams
   stat -c '%g' /var/run/docker.sock
   ```

   Put that socket GID in the stack `.env` as `DOCKER_GID=<gid>`. Compose defaults to `999` if it is unset.
3. Paste [`docker-compose.yml`](docker-compose.yml):

   ```yaml
   services:
     viofosync-fleet:
       image: ghcr.io/trailmasterd/viofosync-fleet:latest
       container_name: viofosync-fleet
       restart: unless-stopped
       user: "1000:1000"
       group_add:
         - "${DOCKER_GID:-999}"
       ports:
         - "8090:8090"
       volumes:
         - /var/run/docker.sock:/var/run/docker.sock
         - ./data:/data
         - /mnt/dashcams:/recordings:rw
       environment:
         TZ: America/New_York
         PATCH_NVENC_PROBE: "true"
         EXPOSE_TRUCK_PORTS: "false"
         PORTAL_CONTAINER_NAME: viofosync-fleet
   ```

4. Click **Deploy**, then open **`http://192.168.8.41:8090`** and create your initial **admin**
   account on the first-run setup screen.

> If the GHCR package is private after the first publish, either make `viofosync-fleet` public
> in GitHub Packages settings or run `docker login ghcr.io` on CT 120.

### Permissions

The portal image runs as UID/GID `1000` instead of root. Bind-mounted `./data` and `/mnt/dashcams`
must be writable by that user. Docker socket access comes from `group_add` using the **host**
socket GID (`DOCKER_GID`), because the socket is typically `root:docker` with mode `660`.

If you are upgrading an existing stack that previously ran as root:

```bash
chown -R 1000:1000 /opt/stacks/viofosync-fleet/data
# keep recordings owned by the same UID the trucks already use
chown -R 1000:1000 /mnt/dashcams
```

### Host paths

Truck containers are created as *siblings* through `/var/run/docker.sock`, so their bind mounts use
**host** paths (as seen by CT 120). On startup the portal inspects its own container to detect the
host sources of `/data` and `/recordings`. If detection fails, set `HOST_DATA_DIR` and/or
`HOST_RECORDINGS_DIR`.

## Roles & Users

- **`admin`**: full access — add/edit/delete trucks, start/stop/restart, view logs, pull updates,
  and manage users (**Users** button in the top bar). The portal prevents deleting, demoting, or
  deactivating the last remaining active admin, and it also keeps at least one active local
  fallback admin.
- **`viewer`**: read-only fleet overview and full access to view trucks through `/t/<slug>/`;
  cannot create, modify, start/stop, or delete trucks, view container logs, pull images, or manage
  users.
- Any signed-in **local** user can change their own password via **Password** in the top bar.
  The button is hidden for OIDC sessions.
- Deactivated users stay in `/data/users.json` with `"active": false`. They cannot log in
  locally or through SSO, and existing session cookies stop working. Re-adding the same
  username or email through the provisioning API reactivates the account.

## OpenID Connect SSO (Authentik)

OIDC is enabled only when `OIDC_ISSUER`, `OIDC_CLIENT_ID`, and `OIDC_CLIENT_SECRET` are all set.
When they are unset, the portal behaves exactly as local-only auth.

1. In Authentik, create an OAuth2/OpenID provider and application (example slug `dashcams`).
2. Set the redirect URI to `https://dashcams.example.com/api/auth/oidc/callback`
   (or `http://192.168.8.41:8090/api/auth/oidc/callback` for direct LAN access).
3. Request scopes `openid profile email groups` and include the `groups` claim.
4. Put members who should administer the fleet in `Admins`, and office staff in `Office`.
   Users in neither group (for example `Shop Floor`) are denied.
5. Add the OIDC variables to the stack environment. Keep local login enabled unless you
   intentionally set `OIDC_ALLOW_LOCAL_LOGIN=false`.

The portal uses authorization-code flow with PKCE (`S256`), validates the ID token against the
provider JWKS, and reads `groups` from the ID token or `userinfo`. Authentik may set
`email_verified: false` for non-admin users; the portal still links accounts by email.

If the portal sits behind Nginx Proxy Manager, leave `OIDC_REDIRECT_URI` unset to derive
`/api/auth/oidc/callback` from `X-Forwarded-Proto` and `X-Forwarded-Host`, or set the public
HTTPS callback explicitly. Session cookies are marked `Secure` when the request is HTTPS or
`X-Forwarded-Proto: https`.

On a fresh instance, an Authentik **Admins** user can sign in before local setup. Local setup
remains available so you can still create a fallback administrator.

## Migrating an existing single viofosync stack

1. In Dockge, **Stop** the existing `viofosync` stack.
2. Deploy the Fleet Portal, complete initial admin setup, click **+ Add Truck** (e.g. `Truck 1`),
   and stop the new truck from its card.
3. On `pve6`, copy the old config over (preserving `1000:1000` ownership):

   ```bash
   pct exec 120 -- bash -c 'cp -a /opt/stacks/viofosync/config/. /opt/stacks/viofosync-fleet/data/trucks/truck-1/config/ && chown -R 1000:1000 /opt/stacks/viofosync-fleet/data/trucks/truck-1'
   ```

   *(Optional: to disable the migrated truck's old per-truck login prompt, set
   `"WEB_PASSWORD_DISABLED": true` in its `config.json`.)*
4. Move existing date folders from `/mnt/dashcams/` into `/mnt/dashcams/truck-1/` (check
   `ls -la /mnt/dashcams` first).
5. Start the truck from the portal and open it.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `TZ` | `America/New_York` | Timezone passed to truck containers |
| `EXPOSE_TRUCK_PORTS` | `false` | Keep trucks private behind `/t/<slug>/` (`false`) or also bind host ports `8101+` (`true`) |
| `SESSION_MAX_AGE` | `1209600` | Session cookie lifetime in seconds (14 days) |
| `PATCH_NVENC_PROBE` | `true` | Apply the `64x64` → `256x256` NVENC probe patch |
| `IMAGE_CHECK_INTERVAL_SECONDS` | `10800` | How often to check the registry digest for a newer viofosync image |
| `IMAGE_CHECK_ENABLED` | `true` | Set `false` to disable registry update checks |
| `PORT_RANGE_START` / `PORT_RANGE_END` | `8101` / `8999` | Port range when `EXPOSE_TRUCK_PORTS=true` |
| `FLEET_NETWORK` | `viofosync-fleet` | Shared Docker network for portal ↔ trucks |
| `VIOFO_IMAGE` | `robxyz/viofosync:latest` | Truck image |
| `PUID` / `PGID` | `1000` / `1000` | User passed to truck containers and used for new folders |
| `PORTAL_CONTAINER_NAME` | container hostname | Used to find the portal container for host-path detection |
| `HOST_DATA_DIR` / `HOST_RECORDINGS_DIR` | auto-detected | Override host paths for truck bind mounts |
| `OHW_EMPLOYEES_API_KEY` | unset | Service key for `/api/provisioning/users`. Leave unset to keep the provisioning API disabled (503). |
| `OIDC_ISSUER` | unset | OIDC issuer URL, e.g. `https://portal.example.com/application/o/dashcams/` |
| `OIDC_CLIENT_ID` | unset | OIDC client id |
| `OIDC_CLIENT_SECRET` | unset | OIDC client secret (never commit a real value) |
| `OIDC_REDIRECT_URI` | derived | Optional explicit callback URL; otherwise `{proto}://{host}/api/auth/oidc/callback` |
| `OIDC_SCOPES` | `openid profile email groups` | Scopes requested from the provider |
| `OIDC_ADMIN_GROUPS` | `Admins` | Comma-separated groups mapped to `admin` |
| `OIDC_VIEWER_GROUPS` | `Office` | Comma-separated groups mapped to `viewer` |
| `OIDC_PROVIDER_NAME` | `SSO` | Label shown on the **Sign in with …** button |
| `OIDC_ALLOW_LOCAL_LOGIN` | `true` | Keep local username/password login as a fallback |

## API

- **Public**: `GET /api/health`, `GET /api/auth/status`, `POST /api/auth/setup` (locked after first local admin), `POST /api/auth/login`, `GET /api/auth/oidc/login`, `GET /api/auth/oidc/callback`
- **Authenticated (`viewer` & `admin`)**: `POST /api/auth/logout`, `POST /api/auth/password` (local accounts only), `GET /api/system`, `GET /api/trucks`, `GET /api/trucks/{slug}`, `/t/{slug}/*` (HTTP & WebSocket proxy)
- **Admin only**: `GET|POST /api/users`, `PATCH|DELETE /api/users/{username}`, `POST /api/trucks`, `PATCH|DELETE /api/trucks/{slug}`, `POST /api/trucks/{slug}/start|stop|restart|recreate`, `GET /api/trucks/{slug}/logs`, `POST /api/image/pull`, `POST /api/image/check`, `POST /api/trucks-recreate-all`, `POST /api/reconcile`
- **OHW Employees provisioning** (service key, not a browser session): `GET|POST /api/provisioning/users`, `PATCH /api/provisioning/users/{id}/employee-id`, `POST /api/provisioning/users/{id}/deactivate`

### OHW Employees provisioning API

Olive Hill Welding & Fab's central **OHW Employees** hub can list, add/update, and deactivate
portal users with a dedicated service key. Set `OHW_EMPLOYEES_API_KEY` in the stack environment
and send it as `Authorization: Bearer <key>` or `X-API-Key: <key>`. Comparisons use
`hmac.compare_digest`. If the variable is unset or empty, every provisioning route returns **503**.
A missing or wrong key returns **401**. Browser session cookies are not accepted.

Responses never include password hashes or other secrets. Each user object includes
`id` (the username), `username`, `email`, `name`, `role`, `active`, `status`
(`active` or `disabled`), and optional `paychex_employee_id`.

Existing `/data/users.json` records without `paychex_employee_id` continue to load.
When Authentik includes `paychex_employee_id` (or `employeeId`) in the ID token or
userinfo claims, OIDC login stores that value on the SSO account if no other user
already holds it.

| Method | Path | Behavior |
| --- | --- | --- |
| `GET` | `/api/provisioning/users` | List every portal user, including deactivated accounts. |
| `POST` | `/api/provisioning/users` | Idempotent create-or-update. Match by `paychex_employee_id` / `employeeId` first, then `username` or `email`. New users default to role `viewer`. If `password` is omitted on create, a random password is stored and the employee cannot log in until a password is set. Repeating the same POST updates the existing record and reactivates a previously deactivated user. Omitting the employee ID preserves any stored value. Returns **201** on create and **200** on update. Conflicting identifiers return **409**. |
| `PATCH` | `/api/provisioning/users/{id}/employee-id` | Set only `paychex_employee_id`. Body may use `employeeId` or `paychex_employee_id`. `{id}` may be a username or email. Does not change role, password, or active status. Unknown users return **404**. If another user already holds that ID, returns **409**. |
| `POST` | `/api/provisioning/users/{id}/deactivate` | Idempotent disable. `{id}` may be a username or email. The user record is kept; login is blocked. Repeating the call on an already disabled user returns **200**. Unknown users return **404**. The last remaining active admin cannot be deactivated (**409**). |

Example:

```bash
curl -sS -H "Authorization: Bearer $OHW_EMPLOYEES_API_KEY" \
  http://192.168.8.41:8090/api/provisioning/users

curl -sS -X POST -H "X-API-Key: $OHW_EMPLOYEES_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"email":"jane.doe@olivehillwelding.com","name":"Jane Doe","employeeId":"1042","password":"viewerpass123"}' \
  http://192.168.8.41:8090/api/provisioning/users

curl -sS -X PATCH -H "Authorization: Bearer $OHW_EMPLOYEES_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"employeeId":"1042"}' \
  http://192.168.8.41:8090/api/provisioning/users/jane.doe/employee-id

curl -sS -X POST -H "Authorization: Bearer $OHW_EMPLOYEES_API_KEY" \
  http://192.168.8.41:8090/api/provisioning/users/jane.doe@olivehillwelding.com/deactivate
```

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
uvicorn app.main:app --port 8090
```
