# ViofoSync Fleet Portal

One web portal for a fleet of Viofo dashcams. Each truck runs its own stock
[`robxyz/viofosync`](https://github.com/RobXYZ/viofosync) container, and the Fleet Portal
creates, starts, stops, updates and displays them all from a single URL
(`http://192.168.8.41:8090`).

- Dark-mode fleet overview: container state, live web-UI status, storage used, LAN port, driver/notes
- Built-in truck viewer: open any truck's viofosync UI inside the portal and switch trucks from a dropdown
- **+ Add Truck** creates the container, picks the next free port (starting at `8101`), creates
  `/recordings/<slug>` on the Synology share and `/data/trucks/<slug>/config` locally
- NVIDIA GPU passthrough plus an automatic fix for viofosync's `64x64` NVENC probe bug
  (skipped automatically if upstream fixes it)
- **Pull Latest viofosync** pulls the image, refreshes the NVENC patch and recreates trucks on request
- Logs viewer per truck; deleting a truck keeps its recordings unless you explicitly opt in

## Deploy in Dockge (CT 120)

1. Open Dockge at `http://192.168.8.41:5001`, click **+ Compose**, and name the stack `viofosync-fleet`.
2. Paste the contents of [`docker-compose.yml`](docker-compose.yml):

   ```yaml
   services:
     viofosync-fleet:
       image: ghcr.io/trailmasterd/viofosync-fleet:latest
       container_name: viofosync-fleet
       restart: unless-stopped
       ports:
         - "8090:8090"
       volumes:
         - /var/run/docker.sock:/var/run/docker.sock
         - ./data:/data
         - /mnt/dashcams:/recordings:rw
       environment:
         TZ: America/New_York
         PATCH_NVENC_PROBE: "true"
         PORTAL_CONTAINER_NAME: viofosync-fleet
   ```

3. Click **Deploy**, then open **`http://192.168.8.41:8090`**.

> The GHCR package is private by default after the first publish. Either make the
> `viofosync-fleet` package **public** (GitHub → your profile → Packages → viofosync-fleet →
> Package settings → Change visibility), or run `docker login ghcr.io` on CT 120 first.

The portal needs access to `/var/run/docker.sock` because it creates and manages the truck
containers. Keep it on the LAN only; it has no login of its own (each viofosync keeps its own password).

### Host paths

Truck containers are created as *siblings* through the Docker socket, so their bind mounts must use
**host** paths (as seen by CT 120), not paths inside the portal. On startup the portal inspects its
own container and reads the host source of its `/data` and `/recordings` mounts. If detection
fails, the overview shows a warning; set `HOST_DATA_DIR` and/or `HOST_RECORDINGS_DIR` to fix it.

## Using the portal

| Action | What happens |
| --- | --- |
| **+ Add Truck** | Enter a name (e.g. `Truck 12`); the slug (`truck-12`) is generated and editable. Optionally set driver/notes, GPU on/off, and a port. |
| **Open** | Shows that truck's viofosync UI full-screen under a slim fleet bar (Overview, truck switcher, Open in New Tab, Logs). The iframe loads `http://<portal host>:<truck port>`. |
| **Start / Stop / Restart** | Controls the truck container. **Start** on a missing container recreates it. |
| **Logs** | Last N lines of the truck container log, auto-refreshing. |
| **Edit** | Change name, driver, notes, GPU or port. Changing GPU/port recreates the container (config and recordings are kept). |
| **Delete** | Removes the container and the fleet entry. Recordings in `/recordings/<slug>` are **kept** unless you tick the delete-recordings box. |
| **Pull Latest viofosync** | Pulls `robxyz/viofosync:latest`, regenerates the NVENC patch for the new image if needed, lists trucks still on the old image, and offers to recreate them. |

Each new truck starts in viofosync's setup wizard; the card shows **needs setup** until you finish it.

## Migrating the existing single viofosync stack

1. In Dockge, **Stop** the existing `viofosync` stack (don't delete its files yet).
2. Deploy the Fleet Portal (above), open it and click **+ Add Truck** for that camera, e.g. `Truck 1`.
   Stop the new truck from its card.
3. On `pve6`, copy the old config into the new truck's config folder (keep ownership `1000:1000`):

   ```bash
   pct exec 120 -- bash -c 'cp -a /opt/stacks/viofosync/config/. /opt/stacks/viofosync-fleet/data/trucks/truck-1/config/ && chown -R 1000:1000 /opt/stacks/viofosync-fleet/data/trucks/truck-1'
   ```

4. Move existing footage. The old stack stored clips directly in the share root
   (`/mnt/dashcams/<date>/...`); the fleet stores each truck under `/mnt/dashcams/<slug>/`.
   Move only the old date folders / files into the truck folder, e.g.:

   ```bash
   pct exec 120 -- bash -c 'cd /mnt/dashcams && mkdir -p truck-1 && for d in 20*; do [ -e "$d" ] && mv "$d" truck-1/; done; ls -la'
   ```

   Check `ls -la /mnt/dashcams` first so you only move the old footage and not the new truck folders.
   viofosync indexes recordings from its database in `/config`; if clips don't show up after the
   move, use viofosync's import/rescan for that truck.
5. Start the truck from the portal and open it. Once everything looks right, remove the old
   `viofosync` stack in Dockge. The old manual `exporter.py` patch is no longer needed — the
   portal applies it automatically.

The NVENC patch the portal generates lives in `./data/patches/exporter-<image-id>.py`.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `TZ` | `America/New_York` | Timezone passed to truck containers |
| `PATCH_NVENC_PROBE` | `true` | Apply the `64x64` → `256x256` NVENC probe patch |
| `PORT_RANGE_START` / `PORT_RANGE_END` | `8101` / `8999` | Range for auto-assigned truck ports |
| `FLEET_NETWORK` | `viofosync-fleet` | Shared Docker network for portal ↔ trucks |
| `VIOFO_IMAGE` | `robxyz/viofosync:latest` | Truck image |
| `PUID` / `PGID` | `1000` / `1000` | User passed to truck containers and used for new folders |
| `PORTAL_CONTAINER_NAME` | container hostname | Used to find the portal container for host-path detection |
| `HOST_DATA_DIR` / `HOST_RECORDINGS_DIR` | auto-detected | Override host paths for truck bind mounts |
| `DATA_DIR` / `RECORDINGS_DIR` | `/data` / `/recordings` | Paths inside the portal container |

## API

`GET /api/trucks`, `POST /api/trucks`, `GET|PATCH|DELETE /api/trucks/{slug}`,
`POST /api/trucks/{slug}/start|stop|restart|recreate`, `GET /api/trucks/{slug}/logs?tail=200`,
`POST /api/image/pull`, `POST /api/trucks-recreate-all`, `POST /api/reconcile`,
`GET /api/system`. Interactive docs: `/docs`.

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
uvicorn app.main:app --port 8090
docker build -t viofosync-fleet:dev .
```

Pushes to `main` build and publish `ghcr.io/trailmasterd/viofosync-fleet:latest` and a
`sha-…` tag via GitHub Actions; pull requests build without pushing.

## License

The portal manages unmodified `robxyz/viofosync` containers (MIT licensed) and does not bundle them.
