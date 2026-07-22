# PBV Waker Portainer Deployment Runbook

This is the operator and agent handoff guide for deploying PBV Waker with
Portainer Community Edition. It records the production layout established on
2026-07-22 and covers initial migration, routine releases, verification,
troubleshooting, and rollback.

> **Current state:** the Portainer stack is already deployed and was verified
> healthy on 2026-07-22. For normal future work, start at **Routine source-only
> release** or **Release with dependency changes**. Do not repeat the migration
> or legacy cutover merely to publish an update.

Use this runbook only for the established **Docker Standalone** Portainer
endpoint. Obtain its hostname or IP from the private infrastructure inventory
and substitute it for `<docker-host>` in the examples; do not add that value to
this repository. The absolute bind-mount paths below must exist on that host. A
Swarm deployment or an endpoint with different host paths needs a different
Compose design.

## Established deployment layout

| Item | Value |
| --- | --- |
| Portainer stack | `pbv-waker` |
| Docker host | `<docker-host>` from the private infrastructure inventory |
| Application URL | `http://<docker-host>:5000` (trusted internal network only) |
| Application source | `/home/terike/wakeonlan-webapp-app` |
| Private configuration and state | `/home/terike/wakeonlan-webapp-data` |
| Legacy Compose deployment, retained for rollback | `/home/terike/wakeonlan-webapp-root/pythonapp` |
| Portainer Compose definition | `compose.portainer.yaml` in this repository |

The stack deliberately contains two containers:

- `pbv-waker` is the long-running Flask application and should be healthy.
- The stack's `pbv-waker-deps` service is a one-shot dependency initializer.
  Its rendered container name varies by Compose/Portainer version. **Exited
  (0) is its normal successful state.** Do not remove it merely because it is
  stopped.

The application uses `network_mode: host` so Wake-on-LAN broadcasts can reach
the office LAN. Consequently there is no Docker port mapping: Flask listens
directly on host TCP port `5000`.

The current endpoint is plain HTTP. Login credentials and session cookies are
therefore not protected against a network observer. Keep it restricted to the
trusted internal network and do not publish it to an untrusted VLAN or the
Internet. Broader exposure requires an HTTPS reverse proxy plus an application
review for secure-cookie and proxy-header configuration; that hardening is not
implemented by this Compose file.

The stack also runs Flask's built-in server rather than a hardened WSGI server.
This is an explicitly constrained internal deployment, not an Internet-grade
production architecture. Before widening its audience or trust boundary, use a
pinned production WSGI server, HTTPS termination, and an application security
review.

## Non-negotiable safety rules

1. This document is not standing authorization to mutate production. An agent
   may perform read-only checks by default, but must obtain current operator
   approval and reconfirm the exact endpoint before copying files, stopping a
   service, updating a stack, changing data, or rolling back.
2. Never paste credentials, Home Assistant tokens, Active Directory secrets,
   or either `PBV_WAKER_*` value into Git, Compose YAML, source files, issue
   trackers, logs, or agent chat.
3. Treat `/home/terike/wakeonlan-webapp-data` as the authoritative production
   data set after migration. Never replace it with `.example` files or a
   developer workstation's JSON files.
4. Keep application source and production data separate. Source updates go to
   `wakeonlan-webapp-app`; private JSON stays in `wakeonlan-webapp-data`.
5. Never run the legacy deployment and the Portainer deployment together.
   Both claim the container name `pbv-waker` and host port `5000`.
6. Do not delete the legacy directory, a previous source release, or an old
   `pbv-waker-python-*` volume until the operator has verified the new release
   and explicitly approved retirement.
7. Verify every bind-mount source before deployment. Docker's short mount
   syntax can create a directory when a source file is missing; the resulting
   container then fails with misleading mount or Python errors.
8. Do not exercise Wake, Hard Reset, RDP, or AC-changing controls as a test
   without the operator's permission. They affect real workstations and office
   equipment.

## What belongs on the server

Only these application files are required in
`/home/terike/wakeonlan-webapp-app`:

```text
app.py
ad_integration.py
home_assistant.py
requirements.portainer.txt
templates/
static/
```

`static/img/Postbox_ident.jpg` is also required for the intended login-page
background, but is intentionally not tracked by the current Git repository.
Provision it from the approved private asset source or copy it from the current
known-good server release into every staged source tree. Never silently deploy
a clean checkout without checking this file.

These private files must exist in `/home/terike/wakeonlan-webapp-data`:

```text
workstations.json       # mutable
users.json              # mutable
last_sync.json          # mutable
ha_config.json          # mounted read-only in the container
ad_config.json          # mounted read-only in the container
deadline_config.json    # mounted read-only in the container
plugs.json              # mounted read-only in the container
```

The recommended ownership is `terike:terike`, directory mode `700`, and JSON
file mode `600`. None of these JSON files needs to be copied back into the Git
checkout.

## Stack-only environment variables

Create these as **Portainer stack environment variables**, not Compose values:

- `PBV_WAKER_SECRET_KEY`: a stable random key used to sign Flask session and
  CSRF cookies. Changing it logs everyone out but does not delete application
  data.
- `PBV_WAKER_DEFAULT_ADMIN_PASSWORD`: the password for the intentionally
  retained built-in `admin` account.

These are the only two stack variables used by `compose.portainer.yaml`; its
host data path is intentionally explicit, so do not add `PBV_WAKER_DATA_DIR` to
this Web Editor stack.

Secret generation is an **operator-only private-terminal step**. An agent whose
terminal output is captured must pause and ask the operator to do it. The
operator may generate the values locally with the following commands, then save
them directly to the password manager and Portainer without copying their
output into a transcript:

```bash
openssl rand -hex 32
openssl rand -base64 24
```

Generate them once for the initial deployment. Reuse the existing values for
routine stack updates; in particular, do not rotate the session key merely
because a container is being recreated.

Portainer/Docker administrators can inspect container environment variables,
so access to the endpoint remains privileged. These values are not Docker
Secrets.

## Compose source of truth

[`compose.portainer.yaml`](compose.portainer.yaml) in this repository is the
versioned source of truth even though Portainer Community Edition receives it
through the Web Editor. Make release-label, dependency-label, and volume-name
changes in the repository file first, review and commit them, then paste the
entire updated file into Portainer. Never leave a stack change only in the Web
Editor: disaster recovery and rollback must be reproducible from Git.

Record the previous Git commit before each deployment. Portainer is not using
Git as its deployment source, but Git still versions the exact Compose text and
tracked application source that the operator pastes or copies manually. The
privately provisioned login background is the documented checksum-verified
exception.

## Initial migration or disaster recovery

Skip this section for a routine source update. It is for moving from the legacy
Compose installation or reconstructing the Portainer stack on the same host.

### 1. Confirm prerequisites

- Portainer manages the intended local Docker Standalone engine; confirm the
  private-inventory value that will replace `<docker-host>`.
- The operator has Portainer stack-edit rights, and the SSH account `terike`
  has the required remote `sudo` access.
- Windows OpenSSH supplies `ssh` and `scp` on the source workstation.
- The Docker host supplies Docker Compose v2 for the legacy service, plus
  `python3`, `curl`, `openssl`, and `ss` where their documented steps are used.
- Host TCP port `5000` is intended for PBV Waker.
- The Docker host can reach Docker Hub and PyPI during first dependency setup.
- The host has enough free space for the base image, a new versioned Python
  environment, staged source, private backups, and retained rollback copies.
- A current private backup of the production JSON files exists.
- The legacy service remains available but will be stopped during cutover.

Unless a block is explicitly labelled PowerShell, run its Bash commands in an
SSH shell on the confirmed Docker host.

Optionally pre-pull the base image before the downtime window:

```powershell
ssh -t terike@<docker-host> "sudo docker pull python:3.12-slim"
```

### 2. Prepare production data

If the established data directory is intact and only the Portainer stack needs
reconstruction, do not repopulate it. If the host data was lost, restore all
seven files from the approved private backup. Never use repository examples as
a production restore.

For a one-time migration from the legacy service, create an empty destination
and copy the current production files. The `test ! -e` guard deliberately stops
an accidental rerun from overwriting already-migrated data:

```bash
set -eu
sudo install -d -o terike -g terike -m 700 /home/terike/wakeonlan-webapp-data

legacy_root=/home/terike/wakeonlan-webapp-root/pythonapp
data_root=/home/terike/wakeonlan-webapp-data
for name in workstations users ha_config ad_config deadline_config plugs; do
  test -f "$legacy_root/$name.json"
  test ! -e "$data_root/$name.json"
  sudo install -o terike -g terike -m 600 \
    "$legacy_root/$name.json" "$data_root/$name.json"
done

if [ -f "$legacy_root/last_sync.json" ]; then
  test ! -e "$data_root/last_sync.json"
  sudo install -o terike -g terike -m 600 \
    "$legacy_root/last_sync.json" "$data_root/last_sync.json"
fi
if [ ! -e /home/terike/wakeonlan-webapp-data/last_sync.json ]; then
  printf '%s\n' '{}' | sudo tee /home/terike/wakeonlan-webapp-data/last_sync.json >/dev/null
fi
sudo chown terike:terike /home/terike/wakeonlan-webapp-data/*.json
sudo chmod 600 /home/terike/wakeonlan-webapp-data/*.json
```

In a private operator session, update only the new `ha_config.json` copy so it
preserves the live Home Assistant URL and token while adding the six approved
`climate_entities` entries. Do not replace live credentials with example
values, and do not modify the legacy file retained for rollback.

Validate syntax and the climate allowlist without displaying secret values.
Most application JSON readers accept a Windows UTF-8 byte-order mark, but
`ad_integration.py` does not. The validator therefore accepts a BOM elsewhere
and explicitly rejects it for `ad_config.json`:

```bash
python3 - <<'PY'
import json
from pathlib import Path
from urllib.parse import urlparse

folder = Path("/home/terike/wakeonlan-webapp-data")
names = [
    "workstations.json", "users.json", "ha_config.json",
    "ad_config.json", "deadline_config.json", "plugs.json",
    "last_sync.json",
]

expected_types = {
    "workstations.json": list,
    "users.json": dict,
    "ha_config.json": dict,
    "ad_config.json": dict,
    "deadline_config.json": dict,
    "plugs.json": dict,
    "last_sync.json": dict,
}
documents = {}
for name in names:
    path = folder / name
    if not path.is_file():
        raise SystemExit(f"NOT A REGULAR FILE: {path}")
    raw = path.read_bytes()
    if name == "ad_config.json" and raw.startswith(b"\xef\xbb\xbf"):
        raise SystemExit("INVALID: ad_config.json must not contain a UTF-8 BOM")
    documents[name] = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(documents[name], expected_types[name]):
        raise SystemExit(f"INVALID TOP-LEVEL TYPE: {name}")
    print("VALID:", name)

ha = documents["ha_config.json"]
units = ha.get("climate_entities", {})
required = {f"unit{number}" for number in range(1, 7)}

url = ha.get("url")
token = ha.get("token")
parsed_url = urlparse(url.strip()) if isinstance(url, str) else None
connection_ready = (
    parsed_url is not None
    and parsed_url.scheme in ("http", "https")
    and bool(parsed_url.netloc)
    and parsed_url.username is None
    and parsed_url.password is None
    and "<" not in url
    and ">" not in url
    and ".x" not in url.lower()
    and isinstance(token, str)
    and bool(token.strip())
    and "your_" not in token.lower()
)

def valid_unit(value):
    if isinstance(value, str):
        entity_id = value.strip()
        optional_fields = []
    elif isinstance(value, dict):
        entity_id = value.get("entity_id")
        optional_fields = [value[field] for field in ("name", "room") if field in value]
    else:
        return False
    return (
        isinstance(entity_id, str)
        and entity_id.strip().startswith("climate.")
        and len(entity_id.strip()) > len("climate.")
        and "replace_with" not in entity_id.lower()
        and all(isinstance(item, str) and bool(item.strip()) for item in optional_fields)
    )

climate_ready = (
    isinstance(units, dict)
    and set(units) == required
    and all(valid_unit(units[key]) for key in required)
)
print("HA CONNECTION FIELDS:", "READY" if connection_ready else "MISSING OR INVALID")
print("CLIMATE CONFIG:", "READY" if climate_ready else "MISSING OR INVALID")
if not connection_ready or not climate_ready:
    raise SystemExit(1)
PY
```

Stop if any item reports missing or invalid. Do not print the URL, token, entity
IDs, or credentials while diagnosing it.

### 3. Copy the application source

Never merge a release into the canonical source tree. From Windows PowerShell
in this repository, first confirm that application tests passed, the source and
`compose.portainer.yaml` were reviewed and committed together, and
`git status --short` has no unexpected output. Do not deploy an uncommitted
working tree. Then verify the privately provisioned login background and upload
a complete source tree to a unique staging directory:

```powershell
$ReleaseId = Get-Date -Format 'yyyyMMdd-HHmmss'
$StageDir = "/home/terike/wakeonlan-webapp-app-$ReleaseId"
$ExpectedBackgroundHash = '38256FCCF5CDB968FF7AFFDA74A60E1982EC8D15183EB639FE156F3F01B068BD'

if (-not (Test-Path -LiteralPath 'static/img/Postbox_ident.jpg' -PathType Leaf)) {
    throw 'Missing privately provisioned static/img/Postbox_ident.jpg'
}
if ((Get-FileHash -Algorithm SHA256 -LiteralPath 'static/img/Postbox_ident.jpg').Hash -ne $ExpectedBackgroundHash) {
    throw 'Postbox_ident.jpg does not match the approved deployment asset'
}

ssh terike@<docker-host> "mkdir '$StageDir'"
if ($LASTEXITCODE -ne 0) {
    throw 'Remote staging-directory creation failed; do not reuse or merge it'
}

scp -r `
  app.py `
  ad_integration.py `
  home_assistant.py `
  requirements.portainer.txt `
  templates `
  static `
  "terike@<docker-host>:$StageDir/"
if ($LASTEXITCODE -ne 0) {
    throw 'Source upload failed; do not promote the incomplete stage'
}

Write-Host "STAGED SOURCE: $StageDir"
```

The repository's runtime JSON files, examples, tests, helper executables, Git
metadata, and Dockerfile are not part of this copy. Keep the printed staging
path for preflight and rollback records; it is not sensitive.

### 4. Run the host-path preflight

Replace `<release-id>` with the value printed above, then run this from Windows
PowerShell. It checks the staged release—not the current live tree—plus every
bind source and required private branding asset:

```powershell
ssh terike@<docker-host> @'
set -eu
source_root=/home/terike/wakeonlan-webapp-app-<release-id>
test -d "$source_root"
for file in app.py ad_integration.py home_assistant.py requirements.portainer.txt; do
    test -f "$source_root/$file"
done
for file in _navbar.html admin.html climate.html index.html login.html; do
    test -f "$source_root/templates/$file"
done
test -f "$source_root/static/css/style.css"
test -f "$source_root/static/js/climate.js"
for file in Postbox_ident.jpg ftrack_transparent.png grafana_transparent.png pbv_transparent.png postbox_logo.png wiki_transparent.png; do
    test -f "$source_root/static/img/$file"
done
printf '%s  %s\n' \
  '38256fccf5cdb968ff7affda74a60e1982ec8d15183eb639fe156f3f01b068bd' \
  "$source_root/static/img/Postbox_ident.jpg" | sha256sum -c -
for file in workstations users ha_config ad_config deadline_config plugs last_sync; do
    test ! -e "$source_root/$file.json"
done
for file in workstations users ha_config ad_config deadline_config plugs last_sync; do
    test -f "/home/terike/wakeonlan-webapp-data/${file}.json"
    test "$(stat -c '%a' "/home/terike/wakeonlan-webapp-data/${file}.json")" = 600
    test "$(stat -c '%U:%G' "/home/terike/wakeonlan-webapp-data/${file}.json")" = terike:terike
done
test "$(stat -c '%a' /home/terike/wakeonlan-webapp-data)" = 700
test "$(stat -c '%U:%G' /home/terike/wakeonlan-webapp-data)" = terike:terike
echo "STAGED SOURCE AND DATA PATHS READY"
'@
if ($LASTEXITCODE -ne 0) {
    throw 'Remote staged-source/data preflight failed'
}
```

Do not continue unless the final line is
`STAGED SOURCE AND DATA PATHS READY`. Also run the complete JSON validator from
Step 2 against the current data directory.

With operator approval, promote the validated stage. The aborting shell and
restore branch prevent a failed second rename from leaving the canonical path
missing:

```bash
set -eu
current=/home/terike/wakeonlan-webapp-app
staged=/home/terike/wakeonlan-webapp-app-<release-id>
previous=/home/terike/wakeonlan-webapp-app-previous-<release-id>

test -d "$staged"
test ! -e "$previous"
if [ -e "$current" ]; then
  test -d "$current"
  mv "$current" "$previous"
  if ! mv "$staged" "$current"; then
    mv "$previous" "$current"
    echo "PROMOTION FAILED; PREVIOUS SOURCE RESTORED" >&2
    exit 1
  fi
else
  mv "$staged" "$current"
fi
test -d "$current"
echo "SOURCE PROMOTED"
```

### 5. Create the Portainer stack

1. Open **Stacks -> Add stack -> Web editor**.
2. Set the name to `pbv-waker`.
3. Paste the complete contents of
   [`compose.portainer.yaml`](compose.portainer.yaml) into the editor.
4. Add `PBV_WAKER_SECRET_KEY` and `PBV_WAKER_DEFAULT_ADMIN_PASSWORD` under
   stack environment variables.
5. Do not add a `build:` section and do not deploy yet if the legacy container
   is still running.

This Web Editor deployment does not build a custom image. The Compose file
pulls `python:3.12-slim`, then the one-shot dependency service installs the
fully pinned Python packages into a versioned named volume.

### 6. Cut over from the legacy service

Stop the legacy service first. Validate its mutable files before they can
overwrite the staged data, then make a protected backup and one final copy.
This closes the window in which the old service could write changes after the
earlier copy:

```bash
set -eu
cd /home/terike/wakeonlan-webapp-root/pythonapp
sudo docker compose down

if sudo docker inspect pbv-waker >/dev/null 2>&1; then
  echo "Legacy shutdown left a pbv-waker container behind" >&2
  exit 1
fi
listeners=$(sudo ss -H -ltn 'sport = :5000')
if [ -n "$listeners" ]; then
  echo "Host TCP port 5000 is still in use" >&2
  exit 1
fi

python3 - <<'PY'
import json
from pathlib import Path

root = Path("/home/terike/wakeonlan-webapp-root/pythonapp")
expected = {"workstations.json": list, "users.json": dict}
if (root / "last_sync.json").is_file():
    expected["last_sync.json"] = dict
for name, expected_type in expected.items():
    value = json.loads((root / name).read_bytes().decode("utf-8-sig"))
    if not isinstance(value, expected_type):
        raise SystemExit(f"INVALID MUTABLE DATA: {name}")
    print("VALID MUTABLE DATA:", name)
PY

backup_root=/home/terike/pbv-waker-backups/pre-cutover-$(date +%Y%m%d-%H%M%S)
sudo install -d -o terike -g terike -m 700 /home/terike/pbv-waker-backups
sudo install -d -o terike -g terike -m 700 "$backup_root"
for name in workstations users last_sync; do
  if [ -f "/home/terike/wakeonlan-webapp-data/$name.json" ]; then
    sudo install -o terike -g terike -m 600 \
      "/home/terike/wakeonlan-webapp-data/$name.json" \
      "$backup_root/$name.json"
  fi
done
echo "PRIVATE BACKUP: $backup_root"

sudo install -o terike -g terike -m 600 \
  workstations.json \
  /home/terike/wakeonlan-webapp-data/workstations.json

sudo install -o terike -g terike -m 600 \
  users.json \
  /home/terike/wakeonlan-webapp-data/users.json

if [ -f last_sync.json ]; then
  sudo install -o terike -g terike -m 600 \
    last_sync.json \
    /home/terike/wakeonlan-webapp-data/last_sync.json
fi

sudo docker ps -a --filter name=pbv-waker
```

Do **not** overwrite the upgraded `ha_config.json` with the old configuration
during this final sync. The final Docker query must show no conflicting legacy
`pbv-waker` container. Rerun the complete Step 2 JSON validator after the final
copy and before deploying. If copying or validation fails, restore the three
mutable files from the printed private backup directory and keep the legacy
service stopped while diagnosing.

Return to Portainer and click **Deploy the stack**.

## Verification after every deployment

First verify infrastructure:

```bash
sudo docker ps -a --filter name=pbv-waker
sudo docker ps -a --filter label=com.postboxvisual.pbv-waker.dependencies
sudo docker inspect pbv-waker --format '{{.State.Status}} health={{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}'
curl -fsS -o /dev/null http://127.0.0.1:5000/login && echo "LOGIN ENDPOINT OK"
```

Expected result:

- `pbv-waker` is running and becomes `healthy`.
- The dependency container is `exited (0)`.
- `/login` responds successfully.

Then perform read-only application checks at
`http://<docker-host>:5000`:

- Sign in with an approved account; the built-in username is `admin`.
- Confirm existing users and workstation assignments were preserved.
- Confirm the Workstation List and Climate Control pages load.
- Confirm all six climate cards render without exposing the Home Assistant
  token to the browser.
- Confirm Wiki, ftrack, and Grafana navigation links and icons appear.

Ask the operator before testing an action that sends Wake-on-LAN, reset, RDP,
or infrared commands. A healthy Flask endpoint proves liveness only; it does
not prove that Active Directory, Home Assistant, Deadline, or every workstation
is reachable.

If a failure requires logs, an authorized operator should inspect them locally
in Portainer or with `docker logs`. Raw application logs can contain internal
URLs, Home Assistant response bodies, entity IDs, and usernames. Never paste an
unredacted log, `docker inspect` environment dump, or complete configuration
into an agent transcript; share only the minimum manually sanitized excerpt.

## Routine source-only release

Prepare the complete release locally before any production mutation:

1. Bump `com.postboxvisual.pbv-waker.release` to a new unique value in the
   repository's `compose.portainer.yaml`.
2. Leave the dependency volume and dependency label unchanged.
3. Run repository tests, review the diff, and commit all tracked source plus
   the Compose definition together. The ignored background remains governed by
   its separate checksum gate.
4. Require a clean `git status --short`, record the commit ID, and obtain
   operator approval for that commit and endpoint.

Now use the exact staged upload and parameterized preflight from Steps 3 and 4,
but do not promote yet. Do not overwrite the live source tree file by file.
Prove that the dependency lock is byte-for-byte unchanged:

```powershell
$LocalHash = (Get-FileHash -Algorithm SHA256 -LiteralPath 'requirements.portainer.txt').Hash
$RemoteLine = ssh terike@<docker-host> "sha256sum /home/terike/wakeonlan-webapp-app/requirements.portainer.txt"
if ($LASTEXITCODE -ne 0) {
    throw 'Could not hash the production dependency lock'
}
$RemoteHash = (($RemoteLine | Select-Object -Last 1) -split '\s+')[0].ToUpperInvariant()
if ($LocalHash -ne $RemoteHash) {
    throw 'Dependency lock changed; use the dependency-change release procedure'
}
Write-Host 'DEPENDENCY LOCK UNCHANGED'
```

If the hashes differ, stop and follow **Release with dependency changes**. If
they match, use the guarded promotion script in Step 4; it retains the current
directory as the rollback copy. The running container keeps its existing bind
mounts until it is recreated. Paste the complete committed Compose file into
Portainer's stack editor, click **Update the stack**, wait for `pbv-waker` to
become healthy, and complete the verification checklist.

The release-label change is mandatory: it gives Compose a configuration change
that causes Portainer to recreate the application container against the newly
promoted bind sources.

## Release with dependency changes

Prepare and commit the complete release before uploading anything. The updated
`requirements.portainer.txt` must remain fully pinned. Make all of these changes
together in the repository's `compose.portainer.yaml`:

1. Bump `com.postboxvisual.pbv-waker.dependencies`.
2. Replace **both service references** to the current
   `pbv-waker-python-*` key with a new unique versioned name such as
   `pbv-waker-python-YYYYMMDD-HHMMSS-<shortsha>`. Explicitly verify that the new
   key differs from every current service and top-level volume reference; a
   date alone is not unique enough for two releases on the same day.
3. Replace the matching key under the top-level `volumes:` section.
4. Bump `com.postboxvisual.pbv-waker.release`.
5. Run repository tests, review the diff, and commit the source, lock file, and
   Compose definition together.
6. Require a clean `git status --short`, record the commit ID, and obtain
   operator approval for that commit and endpoint.
7. Stage and validate the complete source release with Steps 3 and 4, but do not
   promote it yet.
8. Run the disposable Linux dependency verification below. Only after it passes
   may the guarded Step 4 promotion script run.
9. Paste the complete committed Compose file into Portainer and update the
   stack. An authorized operator should inspect dependency logs locally until
   the initializer exits successfully; do not paste raw logs into chat.

Replace `<release-id>` with the staged release ID. This container receives only
the lock file; `--only-binary=:all:` proves compatible Linux x86-64 Python 3.12
wheels are available, and `pip check` verifies the installed dependency graph:

```bash
set -eu
sudo docker run --rm --platform linux/amd64 \
  --mount type=bind,src=/home/terike/wakeonlan-webapp-app-<release-id>/requirements.portainer.txt,dst=/requirements.portainer.txt,readonly \
  python:3.12-slim \
  /bin/sh -c '
    set -eu
    python -m venv /tmp/verify
    /tmp/verify/bin/python -m pip install \
      --disable-pip-version-check \
      --no-cache-dir \
      --only-binary=:all: \
      -r /requirements.portainer.txt
    /tmp/verify/bin/python -m pip check
  '
echo "LINUX DEPENDENCY SET VERIFIED"
```

Never clear or reuse the currently active virtual-environment volume for a new
lock file. The new name lets Portainer construct dependencies alongside the
rollback environment. Keep the old volume until the release is accepted.
Portainer normally prefixes the actual Docker volume name with the stack name,
so a Compose key such as `pbv-waker-python-20260722` may appear in Docker as
`pbv-waker_pbv-waker-python-20260722`.

The first start with a new volume may spend several minutes downloading and
installing packages. `pbv-waker` waits for `/venv/.ready` for up to 300 seconds.

Supply-chain hardening remains future work: package versions are pinned but not
locked with hashes, and `python:3.12-slim` is a mutable tag rather than an image
digest. Do not introduce hashes or a digest casually; update them through a
reviewed dependency release with Linux x86-64 verification and a tested rollback
volume.

## Production configuration changes

Before changing any JSON file, make a host-private backup with restrictive
permissions. Edit only the intended file, restore mode `600`, validate it with
the Step 2 rules, and never copy it into Git. `ad_config.json` must remain BOM
free.

After a configuration file is safely replaced, recreate—not merely restart—the
application container. These are individual file bind mounts, so a temp-file
rename can leave the existing container bound to the old inode. Bump the
repository Compose release label, commit that non-secret Compose change, paste
the full file into Portainer, and update the stack. `ad_config.json` is loaded
at process startup; several other integrations reload configuration per
request, but recreation is the consistent rule for all seven bind-mounted
files.

Do not manually edit `users.json`, `workstations.json`, or `last_sync.json` while
the application is writing them. Stop the application first when an offline
repair is genuinely required.

## Rollback

### Roll back a Portainer release

First prepare a reviewed rollback commit on the active branch that restores
**all tracked application source, the dependency lock, and
`compose.portainer.yaml`** to the previous deployed release. Do not restore only
the Compose file and do not rewrite branch history with `reset --hard`. Run the
tests, require a clean working tree, and record the new rollback commit ID. If
dependencies changed, that commit must restore the previous dependency label,
both service references, and the top-level key for the prior
`pbv-waker-python-*` volume.

Obtain approval for the exact endpoint, failed release ID, rollback commit,
retained previous-source directory, and dependency volume. Stop the Portainer
stack so no JSON is being written, run the Step 2 validator, then use the
following guarded script. Replace all three placeholders with distinct,
confirmed values:

```bash
set -eu
current=/home/terike/wakeonlan-webapp-app
retained=/home/terike/wakeonlan-webapp-app-previous-<failed-release-id>
diagnostic=/home/terike/wakeonlan-webapp-app-failed-<rollback-id>
backup_root=/home/terike/pbv-waker-backups/pre-portainer-rollback-<rollback-id>

test -d "$current"
test -d "$retained"
test ! -e "$diagnostic"
test ! -e "$backup_root"
sudo install -d -o terike -g terike -m 700 /home/terike/pbv-waker-backups
sudo install -d -o terike -g terike -m 700 "$backup_root"
for name in workstations users ha_config ad_config deadline_config plugs last_sync; do
  test -f "/home/terike/wakeonlan-webapp-data/$name.json"
  sudo install -o terike -g terike -m 600 \
    "/home/terike/wakeonlan-webapp-data/$name.json" \
    "$backup_root/$name.json"
done
echo "PRIVATE ROLLBACK BACKUP: $backup_root"

mv "$current" "$diagnostic"
if ! mv "$retained" "$current"; then
  mv "$diagnostic" "$current"
  echo "ROLLBACK PROMOTION FAILED; FAILED RELEASE RESTORED" >&2
  exit 1
fi
test -d "$current"
echo "PREVIOUS SOURCE PROMOTED"
```

Paste the complete Compose file from the rollback commit into Portainer, update
the stack, wait for health, and repeat the verification checklist. The Git
rollback commit, promoted server source, and Portainer Compose text must all
represent the same release.

Do not delete the failed release or new dependency volume during the incident.

### Emergency rollback to the legacy Compose service

Obtain explicit emergency-rollback approval. Stop the Portainer stack first,
but remember that a stopped container still reserves its explicit name. Do not
delete the Portainer stack, bind data, or named volumes.

While both applications are stopped, validate the current mutable data without
printing it:

```bash
python3 - <<'PY'
import json
from pathlib import Path

root = Path("/home/terike/wakeonlan-webapp-data")
expected = {
    "workstations.json": list,
    "users.json": dict,
    "last_sync.json": dict,
}
for name, expected_type in expected.items():
    path = root / name
    value = json.loads(path.read_bytes().decode("utf-8-sig"))
    if not isinstance(value, expected_type):
        raise SystemExit(f"INVALID ROLLBACK DATA: {name}")
    print("VALID ROLLBACK DATA:", name)
PY
```

Back up the legacy copies before replacing them. These backups preserve the
last known-good legacy state if a later copy or startup fails:

```bash
set -eu
legacy_root=/home/terike/wakeonlan-webapp-root/pythonapp
data_root=/home/terike/wakeonlan-webapp-data
backup_root=/home/terike/pbv-waker-backups/pre-legacy-rollback-$(date +%Y%m%d-%H%M%S)
sudo install -d -o terike -g terike -m 700 /home/terike/pbv-waker-backups
sudo install -d -o terike -g terike -m 700 "$backup_root"
for name in workstations users last_sync; do
  if [ -f "$legacy_root/$name.json" ]; then
    sudo install -o terike -g terike -m 600 \
      "$legacy_root/$name.json" "$backup_root/$name.json"
  fi
done
echo "PRIVATE LEGACY BACKUP: $backup_root"

sudo install -o terike -g terike -m 600 \
  "$data_root/workstations.json" "$legacy_root/workstations.json"

sudo install -o terike -g terike -m 600 \
  "$data_root/users.json" "$legacy_root/users.json"

sudo install -o terike -g terike -m 600 \
  "$data_root/last_sync.json" "$legacy_root/last_sync.json"
```

If any copy fails, do not start legacy; restore the affected files from the
printed backup directory. Once the copies validate, remove only the stopped
Portainer application container so it releases `container_name: pbv-waker`,
verify the name is free, then start legacy:

```bash
set -eu
if state=$(sudo docker inspect pbv-waker --format '{{.State.Status}}' 2>/dev/null); then
  test "$state" != running
  sudo docker rm pbv-waker
fi
if sudo docker inspect pbv-waker >/dev/null 2>&1; then
  echo "pbv-waker container name is still reserved" >&2
  exit 1
fi

cd /home/terike/wakeonlan-webapp-root/pythonapp
sudo docker compose up -d
```

For an immediate rollback before any state changed, the old directory already
contains the pre-cutover copies, so the data-copy block may be skipped with
operator confirmation. The stopped Portainer application container must still
be removed before legacy starts. Leave the Portainer source, data directory,
stack definition, dependency initializer container, and named volumes intact
for investigation and later redeployment.

To return from emergency legacy mode, stop and remove the legacy container
first, then use **Update the stack** with the committed Portainer Compose file;
do not use only **Start**, because the Portainer application container was
intentionally removed and must be recreated.

## Troubleshooting

| Symptom | Meaning and response |
| --- | --- |
| Dependency container is `exited (0)` | Normal. Its one-shot install completed successfully. |
| Dependency container exits non-zero | An authorized operator should review its logs locally. Check Docker Hub/PyPI access, the pinned lock file, disk space, and wheel availability. Do not paste raw logs or treat the environment as ready. |
| `pbv-waker` says it timed out waiting for Python | The new dependency volume never received `/venv/.ready`; have an authorized operator inspect dependency logs locally and confirm both services use the identical volume name. |
| Portainer reports a missing required variable | Add both `PBV_WAKER_SECRET_KEY` and `PBV_WAKER_DEFAULT_ADMIN_PASSWORD` in the stack environment section. Do not weaken the `${VAR:?message}` guards. |
| Container-name conflict or port 5000 already in use | The legacy deployment, a stopped container that still reserves `pbv-waker`, or another process owns the resource. Identify it before stopping or removing anything; never run both PBV Waker deployments. |
| `Is a directory`, import failure, or bind-mount type error | A missing host file may have been created as a directory. Stop the stack, confirm the exact bad path, correct its type, rerun the full preflight, then redeploy. |
| App runs but reports climate configuration missing | Run the Step 2 validator: the URL/token must be valid and every `unit1` through `unit6` mapping needs a non-placeholder `climate.*` entity ID. Do not display their values. |
| JSON parser reports an unexpected BOM | Remove the BOM from `ad_config.json`; its direct loader does not support one. Other application JSON files can be validated with `utf-8-sig`. |
| Login page lacks its branded background | The Git-ignored `static/img/Postbox_ident.jpg` was not privately provisioned or failed its checksum. Restore the approved asset and recreate the app container. |
| Login works but Wake-on-LAN does not | Confirm `network_mode: host` was retained and investigate LAN broadcast routing. Do not replace it with a normal bridge merely to expose port 5000. |
| Health check passes but an integration fails | Health is intentionally only Flask liveness. Diagnose AD, Home Assistant, Deadline, or workstation connectivity separately without exposing credentials. |

## Agent completion report

At handoff, report only non-secret facts:

- Stack name, release label, and dependency-volume version deployed.
- `pbv-waker` container and health state.
- Dependency initializer exit code.
- `/login` liveness result and which read-only UI checks passed.
- Whether any real-device action was tested and who authorized it.
- Exact rollback source directory and previous dependency volume retained.
- Any skipped check or unresolved warning.

Never include environment-variable values, JSON contents, tokens, passwords, or
full environment dumps in the report.

## Operational references

- [Portainer: add a Docker Standalone stack with the Web Editor](https://docs.portainer.io/sts/user/docker/stacks/add)
- [Docker: stopped containers remain until removed](https://docs.docker.com/engine/manage-resources/pruning/#prune-containers)
- [Docker: remove one exact stopped container](https://docs.docker.com/reference/cli/docker/container/rm/)
- [Docker: named-volume lifecycle](https://docs.docker.com/engine/storage/volumes/#remove-volumes)
- [Docker Compose: dependency startup order](https://docs.docker.com/compose/how-tos/startup-order/)
- [Flask: use a production WSGI server instead of the built-in server](https://flask.palletsprojects.com/en/stable/deploying/)
