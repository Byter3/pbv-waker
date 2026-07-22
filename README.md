# PBV Waker

PBV Waker is an internal Flask application for Postbox Visual artists. It provides
one authenticated place to wake, reset, and open RDP connections to assigned
workstations, and to control the office air conditioners through Home Assistant.

## Main features

- Active Directory sign-in and workstation assignment
- Wake-on-LAN, RDP launch, and Home Assistant-backed hard reset
- Thinkbox Deadline and workstation-presence status
- Office climate controls for six explicitly allowlisted SmartIR entities
- Branded links to the Postbox Visual Wiki, ftrack, and Grafana

The built-in `admin` user is intentionally retained for this release, but its
password is no longer stored in source code. Set
`PBV_WAKER_DEFAULT_ADMIN_PASSWORD` in the deployment environment. This remains
a temporary compatibility measure: keep the application on the trusted
internal network and plan to replace it with a managed account before exposing
the service outside that network.

Set `PBV_WAKER_SECRET_KEY` to a long random value so authenticated browser
sessions are signed with a private key. Docker Compose requires both variables
before starting. A direct local run without `PBV_WAKER_SECRET_KEY` uses a safe
ephemeral key and therefore invalidates sessions whenever the process restarts.

## Requirements

- Python 3.9 or newer (the supplied Dockerfile uses Python 3.9)
- Network access to Active Directory, Home Assistant, Deadline, and managed
  workstations as applicable
- A Home Assistant long-lived access token with permission to read and control
  the configured climate and switch entities

Install and run locally:

```powershell
python -m pip install -r requirements.txt
$env:PBV_WAKER_SECRET_KEY = '<long-random-session-key>'
$env:PBV_WAKER_DEFAULT_ADMIN_PASSWORD = '<private-admin-password>'
python app.py
```

The application listens on `0.0.0.0:5000`.

## Configuration

Runtime JSON files are deliberately excluded from Docker build contexts and Git.
Create them from the committed examples before starting the service:

```powershell
Copy-Item ad_config.json.example ad_config.json
Copy-Item deadline_config.json.example deadline_config.json
Copy-Item ha_config.json.example ha_config.json
Copy-Item plugs.json.example plugs.json
Copy-Item users.json.example users.json
Copy-Item workstations.json.example workstations.json
```

Fill in the local values and never commit the resulting runtime files. Docker
Compose bind-mounts them into `/app` from `PBV_WAKER_DATA_DIR`, so the files must
exist on the Docker host before the stack is deployed. Create `last_sync.json`
with an initial value of `{}` in the same directory.

Set the data directory and two required secrets in the shell or deployment
environment before starting Compose; do not add the secrets to
`docker-compose.yml`:

```powershell
$env:PBV_WAKER_DATA_DIR = (Get-Location).Path
$env:PBV_WAKER_SECRET_KEY = '<long-random-session-key>'
$env:PBV_WAKER_DEFAULT_ADMIN_PASSWORD = '<private-admin-password>'
docker compose up --build -d
```

For a Git-backed Portainer stack, set `PBV_WAKER_DATA_DIR` to an absolute path
on the Docker host (for example `/srv/pbv-waker/data`). Add all three variables
(`PBV_WAKER_DATA_DIR`, `PBV_WAKER_SECRET_KEY`, and
`PBV_WAKER_DEFAULT_ADMIN_PASSWORD`) in the stack environment before deploying.
Portainer then obtains application code from Git while the private configuration
and mutable state remain on the host across rebuilds.

When migrating an existing installation, copy the current production JSON files
into that data directory rather than starting from the examples; this preserves
users, workstation assignments, and credentials. Back them up first, initialize
`last_sync.json` to `{}` only when it is absent, and restrict the directory and
JSON files to the Docker host account that administers them (typically
directory mode `700` and file mode `600`). Before deploying, verify that all
seven source paths are regular files; Docker's short bind-mount syntax can
otherwise create a directory for a missing source path.

### Portainer Web Editor

For the complete production migration, update, verification, troubleshooting,
and rollback procedure, use the
[PBV Waker Portainer Deployment Runbook](PORTAINER-DEPLOYMENT.md).

For Portainer Community Edition deployments managed through the Web Editor,
use `compose.portainer.yaml`. Copy the application source to
`/home/terike/wakeonlan-webapp-app`. The stack uses the official
`python:3.12-slim` image and bind-mounts only the required source files and
directories read-only. A one-shot
`pbv-waker-deps` service installs the fully pinned `requirements.portainer.txt`
into a named virtual-environment volume before the application starts. The
initializer has no HA/AD configuration or mutable data mounts. This matches
Portainer stacks that mount small local services directly and avoids a separate
image-build step. The first deployment requires access to Docker Hub and PyPI
and can take longer while dependencies install. An exited (0)
`pbv-waker-deps` container after deployment is expected.

The application container mounts only `app.py`, `ad_integration.py`,
`home_assistant.py`, `templates/`, and `static/` from the copied source. Private
runtime JSON used by the active Portainer stack remains exclusively in
`/home/terike/wakeonlan-webapp-data` and is mounted separately. A retained
legacy rollback directory may still hold protected pre-cutover copies; keep its
permissions restrictive and retire it only after explicit operator approval.

The login background `static/img/Postbox_ident.jpg` is a privately provisioned,
Git-ignored brand asset. A clean clone does not contain it; follow the runbook's
asset-integrity check before copying source to the server.

For source-only updates, copy the new source atomically, bump the
`com.postboxvisual.pbv-waker.release` label in the repository Compose file, then
paste that committed file into Portainer and update the stack so the app
container is recreated. When `requirements.portainer.txt` changes, also use a
new versioned `pbv-waker-python-*` volume name and dependency label. This builds
the new environment alongside the rollback copy instead of clearing an
environment that the running release might still use.

Paste `compose.portainer.yaml` into **Stacks -> Add stack -> Web editor** and add
`PBV_WAKER_SECRET_KEY` plus `PBV_WAKER_DEFAULT_ADMIN_PASSWORD` under the stack's
environment variables. The built-in username remains `admin`.

## Climate control

Climate commands travel from the browser to Flask and then from Flask to Home
Assistant. The Home Assistant URL and token are never sent to the browser.

Configure `ha_config.json` with the Home Assistant connection plus the six
allowlisted entities. The full structure is shown in `ha_config.json.example`.
These stable keys are used by the website and API:

| Key | Room | Home Assistant entity |
| --- | --- | --- |
| `unit1` | Room 1 | `climate.replace_with_unit_1` |
| `unit2` | Room 2 | `climate.replace_with_unit_2` |
| `unit3` | Room 3 | `climate.replace_with_unit_3` |
| `unit4` | Room 4 | `climate.replace_with_unit_4` |
| `unit5` | Room 5 | `climate.replace_with_unit_5` |
| `unit6` | Room 6 | `climate.replace_with_unit_6` |

Configuration overrides can change the entity ID, display name, and room for
these six keys. Unknown keys are ignored; adding a key to the JSON file does not
grant the website access to another Home Assistant entity.

### Enforced control policy

The policy is enforced in Flask and cannot be overridden by browser input:

- Power on always requests HVAC mode `cool`; power off requests `off`.
- There is no API for selecting another HVAC mode.
- Target temperature must be a whole number from 17 through 30 °C.
- Fan mode must be `auto`, `level1`, `level2`, `level3`, `level4`, or `level5`.
- Temperature and fan changes are accepted only while the unit is on and
  available.
- Only the fixed climate keys listed above can be controlled.

All climate pages and API routes require an authenticated PBV Waker session.
State-changing requests also require the session CSRF token returned by the
climate state endpoint. Send it in the `X-CSRF-Token` header (preferred) or as a
`csrf_token` JSON field.

### Climate API

| Method and route | Request JSON | Behavior |
| --- | --- | --- |
| `GET /climate` | — | Renders the climate-control page. |
| `GET /api/climate` | — | Returns normalized state for all six units and a CSRF token. |
| `POST /api/climate/<key>/power` | `{"power":"on"}` or `{"power":"off"}` | Turns an allowlisted unit on in cooling mode or off. |
| `POST /api/climate/<key>/temperature` | `{"temperature":22}` | Sets the integer target temperature. |
| `POST /api/climate/<key>/fan` | `{"fan_mode":"auto"}` | Sets an allowed fan mode. |

A successful state request has this top-level shape:

```json
{
  "status": "success",
  "csrf_token": "session-bound-token",
  "climates": []
}
```

A successful command returns `{"status":"success","climate":{...}}` with the
refreshed normalized unit. Errors return
`{"status":"error","message":"..."}` with an appropriate HTTP status. The
normalized climate object contains only UI-safe fields: `key`, `name`, `room`,
`available`, `is_on`, `temperature`, `fan_mode`, `min_temperature`,
`max_temperature`, and `temperature_step`.

### SmartIR limitations

Broadlink Mini devices send one-way infrared commands. Unless a separate power
sensor is configured in Home Assistant, SmartIR state represents the last
command Home Assistant sent, not independent confirmation of the physical AC.
The page therefore shows target temperature and Home Assistant's reported state;
it does not claim to show measured room temperature or guaranteed physical
power state.

If Home Assistant is unavailable, the workstation features remain usable and
the climate cards report an unavailable/error state.

## Tests

Run the isolated unittest suite from the repository root:

```powershell
python -m unittest discover -s tests -v
```
