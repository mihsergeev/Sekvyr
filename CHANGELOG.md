# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [1.2.8] - 2026-12-27

A fourth review of the whole project after 1.2.7. No critical or high severity
problems were found.

### Fixed

Data and access:

- A database connection lost during the commit of a root key change no longer
  erases the only copy of the new key. The panel waits until the database has
  finished that transaction and only then decides which key is the current one.
- A policy for a folder name that cannot exist is refused instead of being
  accepted without any effect. Folder names have no invisible characters, and
  names of projects and environments cannot end with a line break.
- Failed sign-ins recorded while the clock ran ahead no longer lock the address
  after the clock is corrected.
- One damaged row no longer breaks the whole emergency archive.

Interface:

- A custom SVG logo without a width is shown again.
- Locking a project encrypted in the browser asks about an unsaved edit, and a
  new key asks for the project password before its window opens.
- An open value is closed after a rollback, moving keys to a folder skips those
  already there, and the vault page notices key shares entered elsewhere.
- An incomplete project export says so in the window and in the file.
- A wrong name in the window that deletes a server or a cluster is reported in
  that window.

Agent 1.0.11:

- After an update from 1.0.9 or earlier `sekvyr rm` and `--uninstall` again
  remove the file of an application outside `/run/sekvyr` if its content is what
  the agent wrote.
- The agent warns about values that the reader of the file cannot take: longer
  than 128 KiB, and for systemd names with a dot, a hyphen, a non-Latin letter
  or a leading digit.
- `sekvyr add -o` accepts a relative path, and the installer refuses one in
  `--out` instead of finishing without a file.
- A command after a change is run even if the agent was killed right after it
  had written the file.

Host scripts and images:

- A retry of an interrupted update offers the backup that has the latest data,
  and says where later data is otherwise. This works for builds from source too.
- The panel and caddy start with SELinux support switched on in Docker, and the
  first backup can read the password it has just created.
- Images built from a checkout made under umask 077 can read their files.
- Health checks do not go through a proxy set for the Docker client.
- `restore.sh` and the documentation name the way around a damaged database.

Operator 0.1.7:

- Several large admission requests at once can no longer use up the memory of
  the fencer.

### Changed

- FastAPI, python-dotenv and the Go `x` modules are updated.
- The images carry the licenses of the libraries built into them, and the SBOM
  of the frontend lists its npm packages.
- `latest` of the agent image follows the newest version, also when a release is
  retried.
- The threat model says that the folder of a key is not bound to its value by
  the encryption, and the security model no longer claims that CSP stops a
  tampered script.

### Upgrade notes

- There are no database migrations.
- Agents update to 1.0.11 by themselves. If a server runs two instances of agent
  1.0.5-1.0.7, restart the second service by hand after the update.
- The Helm values and CRDs of the operator have not changed.
- A running caddy is not changed by the update: see
  [docs/install.md](docs/install.md), "Upgrading caddy". On a host with SELinux
  support in Docker add `:z` and `security_opt` to its `compose.yml` as shown
  there.

## [1.2.7] - 2026-12-26

A third review of the whole project after 1.2.6. No critical or high severity
problems were found.

### Fixed

Data:

- The values of an environment are read from one moment. A key overridden or
  returned to its parent during the read could be missing from a successful
  answer, and an agent would have written the file without it. A copy of an
  environment taken during an import could mix old and new values.
- Deleting a key that was returned to its parent in the meantime no longer hides
  the value of the parent.
- A new expiry date is reminded of again.
- Telegram messages are cut to the allowed length instead of being refused, and
  a failed notice about audit log shipping is repeated.
- Large snapshots of projects encrypted in the browser are checked without
  holding up other requests, and the bundled nginx lets them through.
- A migration from Vault has a limit on the total size of values.

Interface:

- A window with a one-time secret waits until the open window is closed and
  survives the "Back" button.
- Drafts of keys that a colleague has deleted open one after another.
- Rename, move, note and reject windows keep the typed text when the panel
  refuses. A refusal in a long window scrolls into view.
- An answer cut off on the way is an error, not empty data.

Agent 1.0.10:

- `sekvyr rm` leaves a file outside `/run/sekvyr` alone if the agent has never
  written it, and prints its path.
- A connection that has died without a word is noticed and opened again.
- A slow answer no longer counts as a panel that is down.
- A value with a NUL byte no longer breaks the whole file.
- Removing the agent no longer deletes a file named in the command after a
  change. It does remove the proxy settings of a second instance and a binary
  installed into its own directory.

Host scripts:

- `quickstart` sets up backups and the watchdog before it waits for the
  certificate, and waits for two minutes at most.
- `update.sh` remembers the version it started from before the code changes. A
  run repeated after a crash offers the right rollback, and rotation keeps the
  backup that this rollback needs.
- The watchdog keeps counting when the disk is full or read-only, and notices a
  heartbeat from the future.
- A backup that failed because the disk is full says so.

Operator 0.1.6:

- One large anonymous admission request can no longer use up the memory of the
  fencer: the number of elements is limited before the request is parsed.

### Changed

- The backend image is based on Alpine 3.25 and uses its SQLite 3.54.1 package
  instead of a separate build.
- The caddy image has the OpenTelemetry modules 1.48.0.
- The threat model says what a leaked unsealed database dump does contain.

### Upgrade notes

- There are no database migrations.
- Agents update to 1.0.10 by themselves. If a server runs two instances of agent
  1.0.5-1.0.7, restart the second service by hand after the update.
- The Helm values and CRDs of the operator have not changed.
- A running caddy is not changed by the update: see
  [docs/install.md](docs/install.md), "Upgrading caddy".

## [1.2.6] - 2026-12-25

A second review of the whole project after 1.2.5. No critical or high severity
problems were found.

### Security

- A migration from Vault or Infisical checks the account, the role, the rights
  and the approval threshold again after the source has answered. Before, keys
  were written even if the access was taken away meanwhile. A slow source no
  longer holds database connections and is cut off after 4 minutes.
- In projects encrypted in the browser, the agent and the browser refuse the
  password check string in place of a value: a compromised panel could have put
  this known string into any key.
- Names of environments you cannot see are no longer shown in version comments,
  events and the answer of the spread request.
- When a machine reads one folder, the audit log also says how many keys it can
  read.
- Any local user could stop the agent at its next update by locking its binary.
  Fixed in agent 1.0.9.
- The caddy image has the OpenTelemetry log SDK 1.47.0 (GHSA-q7gw-24fr-5p69).
- The threat model says plainly that write access to the database is enough to
  sign in as a person, and that second-factor keys are stored in plain text.

### Fixed

Interface:

- Copying from a window works in browsers without clipboard access. Before, the
  panel said "Copied" and the clipboard kept its old content.
- A double click on "Approve" no longer approves the next change in the queue,
  and approving asks for confirmation.
- A failure in the background no longer closes a window with typed text. Refusals
  are shown where you are working, and windows stay open until the server has
  answered.
- A nested window gets the focus, keyboard shortcuts are silent under an open
  window, and "Back" closes the question of the page you leave.
- A draft of a key that a colleague has deleted continues in the edit window.
- Changing the parent of an environment refreshes its keys. The idle sign-out
  follows the setting from other tabs.
- Long names and tables fit on a phone.

Data:

- Deleting an inherited key that has no value of its own answers 404. Before, it
  could hide the value of the parent.
- Renaming a key in all environments cannot deadlock with a new environment.
  Copying an environment no longer blocks the audit log.
- The lists of servers, missing, idle and identical keys take the same number of
  queries whatever their size.

Agent 1.0.9:

- A 404 from a proxy in front of the panel no longer erases the local copies of
  values.
- Values that hang cost a round two timeouts instead of one per application.
- `sekvyr run` keeps its copy when the state directory of the service is
  read-only. Network errors are printed without control characters.
- Several agents on one server: stopping or removing one no longer takes the
  files of the others. `--uninstall` also removes files written outside the
  standard directories.

Host scripts:

- Rollback works while the previous backend restarts in a loop on the newer
  schema.
- An `update.sh` interrupted at any moment can simply be run again: it finishes a
  container that was created but not started, and a full disk during the switch
  brings the previous code back.
- Backup files carry the server name and a random part, so copies of two panels
  in one directory do not overwrite each other. Leftovers of interrupted runs are
  removed.
- `quickstart` says when the certificate is not there yet instead of "The panel
  is ready", warns when cron is not installed, and refuses a directory cron could
  not run.
- `.env` with Windows line ends or repeated keys is read as Docker Compose reads
  it.
- `breakglass.py` works on Windows.

### Changed

- `latest` image tags stay on the highest published version.
- The frontend is built with Vite 8.4.6.

### Upgrade notes

- There are no database migrations.
- Agents update to 1.0.9 by themselves.
- Backup names changed to
  `sekvyr-<date>-<time>-<server>-<random>.sql.sealed`. Scripts that parse the
  old name need a change; old files are read and rotated as before.
- A running caddy is not changed by the update: see
  [docs/install.md](docs/install.md), "Upgrading caddy".

## [1.2.5] - 2026-12-24

A review of the whole project: access checks, the interface, data handling,
the agent, the host scripts and the Kubernetes operator, together with a
refresh of dependencies and base images.

### Security

- Releases now include their own caddy image, `sekvyr-caddy`:
  caddy-docker-proxy 2.13.1 with Caddy 2.11.9 and Go 1.27.5. `quickstart`
  installs it on new servers.
- On new installations caddy and the panel share a network of their own, so
  other containers behind the same caddy cannot bypass the allow-list.
- Changing the parent of an environment needs the delete right when inherited
  keys would disappear with it.
- A pending change cannot be approved after its author was disabled or lost
  the role it was made with. The name of a parent environment you may not see
  is no longer shown.
- The backup script and the watchdog send alerts to an internal address only
  if it is set in `.env`.
- `quickstart` no longer passes generated secrets on a command line.
- Agent 1.0.8 no longer accepts RSA keys shorter than 1024 bits and SHA-1
  signatures in TLS 1.2, and removes control characters from text the panel
  sends.
- The Kubernetes agent image is published with build attestations for the
  index and for each platform.

### Fixed

Access and API:

- A malformed host in an address and unpaired Unicode surrogates return 400
  instead of 500. Empty machine and cluster names are refused, and so is a
  two-factor condition in a rule for machines, which could never be met.

Interface:

- Escape no longer discards typed text or closes a window while it saves. A
  failed save is shown in its row and the text stays.
- Restoring a version takes the version shown in the history. Pasted PEM keys
  and text with Windows line ends are kept as they are. A `.env` file that is
  not UTF-8 is refused instead of being imported with damaged characters.
- Shown JSON values are hidden after 45 seconds like other values, and the
  idle sign-out also works after the tab was closed.
- The audit log is readable on a phone, focus stays inside windows, and an
  error in one page no longer leaves an empty screen.

Data:

- Restoring a snapshot brings back the previous names of keys.
- Import, copying and other bulk operations work in batches: an import of
  3000 keys takes about 3 seconds instead of more than a minute.
- When a name is repeated in a `.env` file, the last value wins, as in the
  shell and Docker Compose.
- The digest is marked as sent only after it was delivered. A rejected new
  key no longer keeps its name taken. The health check answers within
  3 seconds when the database does not.

Agent 1.0.8:

- An agent service moves to a version that another process installed, for
  example a second instance or a manual `update`.
- `--uninstall --unit` removes only its own instance. Two processes no longer
  overwrite each other's configuration.
- A panel that hangs no longer delays files, and values taken from the local
  copy are not reported as delivered.
- `run` and `render` use the key of the service, a carriage return in a value
  is reported, and `--interval` is checked.

Host scripts:

- `quickstart` no longer overwrites a caddy it did not install and stops if
  ports 80/443 belong to another service.
- `quickstart` pulls the images before it changes the code or `.env`, installs
  the latest release whose images are published, refuses images pinned by
  digest and checks the running version.
- An interrupted restore starts the backend again and removes the unsealed
  dump.
- When a new version does not start, `update.sh` prints the exact way back, on
  a repeated run too.
- A failed offsite copy no longer blocks an update; `backup.sh` returns 74 for
  it.
- Quoted database names in `.env` no longer break backup and restore.

### Changed

- Machines can ask `/machine/secrets` for all keys of one folder with the
  `folder` parameter. Operator 0.1.3 uses it; without the parameter the answer
  is the same as before.
- nginx 1.31.11, FastAPI 0.168.4, Starlette 1.11.2 and a refreshed
  PostgreSQL 18.7 base image. The frontend is built with Node 26.15.1,
  Vite 8.4.5 and TypeScript 7.1.
- A published agent version can no longer be replaced by another commit.

### Upgrade notes

- Migration 0030 adds an index to the audit log. It took 7.5 seconds on
  2 million rows; the panel starts after it.
- Agents update to 1.0.8 by themselves. A service that is already stuck on an
  old version (a second instance on the node, or a manual `update` without
  `--restart`) needs one restart.
- A running caddy is not changed by the update. Move it to `sekvyr-caddy` by
  hand: [docs/install.md](docs/install.md), "Upgrading caddy".
- Existing installations stay in the shared `caddy` network. If other sites
  run behind the same caddy, see "The panel in a network of its own" there.
- An internal alert receiver must be set in `.env` (`SEKVYR_ALERT_WEBHOOK` or
  `SEKVYR_ALERT_TELEGRAM_API`) for host alerts to reach it.
- Scripts that call `ops/backup.sh` should treat exit code 74 as "backup
  taken, offsite copy failed".

## [1.2.4] - 2026-12-21

### Changed

- Agent 1.0.7: the same code as 1.0.6, rebuilt in the refreshed Go 1.27.5
  Alpine image and signed. Nodes update to it by themselves.
- The operator tooling and gosu in the PostgreSQL image build in the same
  refreshed Go 1.27.5 image.
- The Kubernetes agent image moves to Alpine 3.25. The example manifests use
  `ghcr.io/mihsergeev/sekvyr-agent:1.0.7`.

### Upgrade notes

- No database migration and no changes to the host scripts in `ops`. After
  the upgrade the panel serves agent 1.0.7; agents on nodes update on their
  next check.

## [1.2.3] - 2026-12-20

### Security

- The bundled SQLite library is rebuilt as 3.54.1-r1 with Alpine's backport
  for CVE-2026-119586 (command injection through the `.recover` output of the
  `sqlite3` shell). The image ships only the library, not the shell, so the
  panel was not exposed; the package release now matches Alpine and the image
  scan passes again.
- The PostgreSQL image upgrades `krb5-libs` to the fixed Alpine package for
  CVE-2026-137717 (denial of service in the KDC). The panel's PostgreSQL
  does not run a KDC.

### Changed

- Backend dependencies updated: FastAPI 0.168.1, Uvicorn 0.58.0,
  SQLAlchemy 2.1.10, cryptography 51.0.1, HTTPX 0.29.0, bcrypt 5.1.0 and
  their pinned dependencies.
- The backend image uses the refreshed Python 3.12.16 Alpine 3.24 base.
- Frontend test and lint tools and the pinned GitHub Actions updated.

### Upgrade notes

- No database migration, no `ops` changes. Agent stays 1.0.6.

## [1.2.2] - 2026-12-16

### Security

- Updated the frontend build tool Vite from 8.3.5 to 8.4.4 for
  GHSA-p4f5-76q4-ffq7 (remote code execution through a development server
  exposed to the network). Vite only builds the frontend: the released image
  serves the built files from nginx and never runs the development server, so
  installed panels were not exposed. Developers who ran `npm run dev` with
  `--host` should update their checkout.

### Upgrade notes

- No database migration, no `ops` changes. Agent stays 1.0.6.

## [1.2.1] - 2026-12-16

### Added

- "Whole config" can show the values as a PHP array (`<?php return [...];`)
  next to the tree, for applications that keep their configuration in PHP
  files. JSON values become nested arrays token by token, so large numbers and
  strings stay exactly as stored; plain values stay strings, as in the
  environment. The panel does not run or guess the application's own config
  code: compare values, not layout. The chosen view is remembered.

### Changed

- Copying a JSON value that is open with indentation copies it with the
  indentation, as shown. A closed value is still copied as stored, in one
  line.

### Fixed

- `ops/backup.sh` and `ops/restore.sh` seal and unseal in the running backend
  instead of starting a second one with `compose run`. On a site that pins
  the backend to a fixed address the second copy could not join the network,
  so every nightly backup failed and a restore stopped before loading.

### Upgrade notes

- No database migration. The backup fix reaches the host scripts when the
  installation's `ops` directory is updated, as for other `ops` changes.

## [1.2.0] - 2026-12-16

### Security

- Build the agent, the operator tooling and gosu with Go 1.27.5 to fix
  CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049 and
  CVE-2026-97053 in the Go standard library.
- Update `golang.org/x/net` in the operator to 0.64.0 for the same IDNA
  issue.
- Agent 1.0.6: the same code as 1.0.5 rebuilt with Go 1.27.5 and signed.
  Nodes update to it by themselves.

### Added

- Show a JSON object or array stored in one line with indentation when the
  value is opened in the key list, and edit it that way. On save it goes back
  to one line, since multi-line values break `.env` files. Only whitespace
  between tokens changes: large numbers, number notation and string escapes
  stay exactly as they were. Invalid JSON is not saved. "As text" shows the
  stored line.
- Add "Whole config" to the environment page: a read-only view of all its
  values as one tree. Names with `__` are nested (`APP__DB__HOST` becomes
  `APP.DB.HOST`), JSON values are expanded in place, and the first part of a
  name can be picked as a section, for example `APP` or `PARAMS`. Values are
  hidden after the same idle time as in "All values".

### Changed

- On phones a multi-line value takes the full row width with its buttons
  under it.

### Upgrade notes

- No database migration. Nodes update to agent 1.0.6 by themselves.
- Operator, Helm chart and offline provision tool 0.1.1 match this release:
  the same code as 0.1.0 built with Go 1.27.5, `golang.org/x/net` 0.64.0 and
  the other updated `golang.org/x` modules. They are published separately
  under the `sekvyr-operator-v0.1.1` tag.
- The Kubernetes agent image 1.0.6 holds the same binary as signed agent 1.0.6
  and gets Alpine package fixes. It is published under the
  `sekvyr-agent-v1.0.6` tag; the image was 1.0.3 before.

## [1.1.5] - 2026-12-08

### Fixed

- Check pooled database connections before use. After PostgreSQL restarted,
  for example to update its image, every stale connection in the pool answered
  one request with an error until the backend was restarted too.
- Make a two-factor test independent of the 30-second window boundary.

### Upgrade notes

- The PostgreSQL image of this release has the busybox and OpenSSL fixes from
  1.1.4 and is still PostgreSQL 18.7. A digest-pinned installation can move its
  database to it without restarting the backend afterwards. Back up first, as
  for any upgrade.

## [1.1.4] - 2026-12-07

### Security

- Keep the vault root key with the owner. Only an owner creates the vault,
  rotates the root key, and saves or forgets the key file on the server. An
  admin can still seal the panel.
- Only an owner changes the alert channels and the audit log copy. An admin
  can view them and send a test alert.
- Require an admin to have two-factor authentication on to build the emergency
  archive.
- Alert the owner when an admin creates an account, grants an allow policy or
  adds someone to a group: such access outlives the admin's demotion.
- Signing out revokes the token on the server. This also ends the account's
  sessions on other devices, as a password change does.
- Send API responses with `Cache-Control: no-store`, so values, `.env` exports
  and version history do not stay in the browser's disk cache.
- Sign out after inactivity even when the computer wakes from sleep: the first
  action after the limit no longer extends an expired session.
- Hide old values in the version history after the same delay as in the key
  list, and fix the list timer that hid a reopened value too early or never.
- Cap the audit log lines written for denials of unknown machines, so a flood
  of bad credentials from many networks cannot grow the log without bound.
- Hash the agent binary once per file instead of on every unauthenticated
  download.
- Refuse an install command built from a malformed `Host` header. Set
  `SEKVYR_PANEL_URL` if the panel sits behind a proxy that rewrites it.
- Refuse a second cluster record with the same signing keys.
- Write machine reads of E2E2 snapshots to the audit log.
- Give the project key wrapper of a browser-encrypted project only to users who
  may read its values.
- Do not write an unknown login name into the audit log or alerts as typed: a
  password typed into the login field would end up there.
- Check scrypt parameters and chunk sizes of sealed files before using them, in
  the panel, `restore.sh` and `ops/breakglass.py`. Seal emergency archives with
  scrypt N=2^17.
- `ops/breakglass.py open` resets the mode of an existing output file to 0600.
- Pin the caddy-docker-proxy image installed by quickstart by digest.
- Add `form-action 'none'` and a `Permissions-Policy` header to the web UI.
- Update opentelemetry-api to 1.45.3 (CVE-2026-126360). The dependency audit
  in CI now fails the build instead of only reporting.

### Fixed

- Keep the audit log copy catching up when it falls behind, instead of one
  batch of 200 entries per interval.
- The emergency archive is sealed outside the event loop.
- A refused `/me` (for example, a sign-in from an address the account does not
  allow) shows the panel's reason and a sign-out button instead of "No
  connection".
- The watchdog alerts through the last known channel when the heartbeat file is
  gone.
- `ops/backup.sh` creates its files with mode 0600 from the start.
- `ops/update.sh` tells how to roll back, with the backup it took, when the new
  version does not answer.
- quickstart escapes `|`, `&` and `\` in option values written to `.env`.
- Upgrade every Alpine package in the frontend and agent images.
- Upgrade busybox and OpenSSL in the PostgreSQL image for CVE-2026-140044,
  CVE-2026-107494 and CVE-2026-124709.
- With PostgreSQL, a machine client ID containing a NUL character got a 400
  without an audit entry instead of an ordinary refusal.

### Upgrade notes

- Since 1.1.3, alert settings from the server environment take precedence over
  the ones saved in the panel. If both set the same channel, alerts go to the
  value from `.env`.

## [1.1.3] - 2026-11-30

### Security

- Serialize Administrator writes with role revocation. Require a new password
  when promoting an existing account to Admin, retain enabled two-factor
  authentication, and revoke prior sessions.
- Limit emergency owner password recovery to the owner account and apply
  concurrent recovery requests only once.
- Protect alert settings managed on the server. Validate webhook destinations
  at delivery, keep integration credentials out of errors, and track audit
  delivery separately for each receiver.

### Fixed

- Show which servers and Kubernetes clusters will lose secret access after a
  role change or account disablement, including E2E2 readers.
- Keep navigation and account actions consistent with the user's current
  privileges.

### Upgrade notes

- Move any Telegram Bot API mirror saved in the panel to
  `SEKVYR_ALERT_TELEGRAM_API` in the server environment.
- Retained audit records may be delivered once more as each receiver gets its
  own cursor.

## [1.1.2] - 2026-11-30

### Added

- Add the Admin role with access to all projects, secrets and panel settings without per-project grants.
  Owners can assign and revoke the role. Admins can manage accounts with lower roles.

## [1.1.1] - 2026-11-30

### Fixed

- Keep tightly cropped transparent logos off the white plate in automatic mode.
  Logos with an opaque background still receive a plate, and the explicit
  plate settings remain available.

## [1.1.0] - 2026-11-25

The first stable release of the 1.1.0 line. It contains every change listed
for 1.1.0-rc.1 to 1.1.0-rc.7 below. Operator, Helm chart and offline provision
tool 0.1.0 ship with it.

### Changed

- Publish stable releases through the same reviewed promotion as release
  candidates: a signed manifest of the scanned panel, PostgreSQL and operator
  images, a reviewed draft, and promotion of the exact digests with
  attestations. The version and `latest` tags point to those digests. The
  Release workflow no longer rebuilds panel images from the tag.
- Operator, chart and offline provision tool 0.1.0 match this release. The
  bundled signed node agent stays 1.0.5; the Kubernetes agent image stays 1.0.3.

## [1.1.0-rc.7] - 2026-11-24

### Security

- Take the Kubernetes workload identity from the ServiceAccount in `sub`, and
  revoke a cluster's workload tokens when its keys, issuer or audience change.
- Check a maintainer's reach over expired machines and when disabling a
  machine. Attaching or renewing a grant requires reading the whole
  environment for the granted term.
- Serialize password, two-factor and login rate-limit changes. Check the
  session, role and vault state again before returning an emergency archive.
- Check the actor and target again after hashing a password reset, and keep
  one lock order when disabling an author with pending changes.
- Keep folder restrictions in environment events, snapshot counts, parent
  environments and overrides.
- Let a seal win over in-flight unseal, setup and value reads, including
  machine reads and E2E2 deliveries.
- Bind project key wraps for machines to the machine key they were made for.
- Keep the E2E2 index and authority projection monotonic, and serialize view
  registration with environment creation and plaintext writes.
- Show deny rules separately on the server page and keep them when revoking
  all grants.
- Ignore late responses after the page, project key or session changed.
- Operator: serve journal slots from one verified snapshot, use one HTTPS
  origin rule, pin the journal gateway CA for the fencer, publish witness
  records atomically, check authorization again at every write and refuse
  objects that are being deleted.
- Agent 1.0.5: keep one node key, refuse cross-origin redirects with
  credentials, bind the offline copy to its panel, credential and
  environment, and make updates and re-enrollment recoverable.
- Host scripts treat files in the panel data directory as untrusted input.
  The backup password is no longer printed, restore checks that the dump is
  complete, and the watchdog no longer takes curl options from the heartbeat.
- Upgrade the frontend libxml2 package for CVE-2026-86144.

### Fixed

- The fencer decodes admission requests as Kubernetes JSON, so Secrets with
  many keys and negative tolerations are no longer refused.
- The installers keep unrelated files when cloning, and updates start only
  the images that passed the preflight check.
- The watchdog retries an alert until a channel accepts it.

### Changed

- Vault setup and root key rotation take two steps: prepare the key or
  shares, save them, then confirm. Retrying a confirmation after a lost reply
  applies the same key.
- The agent cache format changes. After upgrading, let the agent sync once
  while the panel is reachable to create the copy it uses during an outage.
- Operator, chart and offline provision tool 0.1.0-rc.4 match this RC. The
  fencer reads the pinned gateway CA ConfigMap and needs `get` access to it.

## [1.1.0-rc.6] - 2026-11-19

### Security

- Update the panel frontend to Nginx 1.31.9 and its build image to Node.js 24.22.3.
- Provide PostgreSQL 18.7 with gosu 1.20 rebuilt on Go 1.27.4 for the RC stack.

### Changed

- Include the PostgreSQL image and its SBOMs in the signed panel RC manifest.
  Verify and pin that image alongside the backend and frontend when deploying the RC.

## [1.1.0-rc.5] - 2026-11-15

### Fixed

- Check the effective Docker Compose networks before installation and updates.
  Reject duplicate static addresses and static addresses that a dynamic peer
  could claim after a reboot. Support IPv4, IPv6 and existing external IPAM pools.
- Document safe allocation ranges for custom witness deployments and the same
  network check for manually installed, digest-pinned RCs.

### Security

- Upgrade the frontend libxslt package for CVE-2026-125350, CVE-2026-87636
  and CVE-2026-9947.
- Rebuild the bundled signed node agent 1.0.4 and operator tooling 0.1.0-rc.3
  with pinned Go 1.27.4 to fix GO-2026-6859.

### Changed

- The installation and update network check requires Python 3. Quickstart
  installs it automatically on systems with apt-get when it is missing.

## [1.1.0-rc.4] - 2026-11-10

### Fixed

- Recover an interrupted vault root rotation using the key verified against the database.
- Clear previous session data, drafts and encryption keys across tabs on a token change.
- Refresh restored logos by their content and keep company branding available when a logo is damaged.
- Report E2E2 capabilities for the configured authority view even when older views fill the first results.
- Reject swapped release images and stop tag-based updates when Compose still pins older images.
- Verify the complete contents of the new backup in CI.

### Changed

- Publish panel RCs as reviewed image digests with a signed manifest covering the image archives and SBOMs.

## [1.1.0-rc.3] - 2026-11-09

### Fixed

- Keep the vault sealed if its initialization transaction fails.
- Handle concurrent first saves of the company name without an insert conflict.
- Retry failed branding loads, ignore stale responses after a save, and refresh
  branding in other open tabs. Hide the company setting on older backends.
- Promote panel RC images only from the successful build for the tagged commit.
  Validate and stage both images before setting RC tags, refuse tag replacement,
  and publish build attestations. Keep RC tags out of the stable publish job.

## [1.1.0-rc.2] - 2026-11-07

### Added

- The panel owner can set a company name under Menu → About Sekvyr. The name
  appears first in the browser tab, including on the sign-in screen. Clear the
  field to restore the default title.

### Changed

- Default to the dark theme, including on the sign-in screen. Explicitly
  selected light and dark themes remain saved in the browser.

## [1.1.0-rc.1] - 2026-11-03

### Added

- E2E2 machine API for signed encrypted snapshots, node key wraps and explicit
  read-key and publisher-key rotations. Kubernetes identities remain scoped to
  their registered project, environment, namespace and token audience.
- Sekvyr operator and Helm chart 0.1.0-rc.1 with explicit Plain or E2E2 mode,
  durable checkpoints and opt-in Deployment restarts on changed values.
- Independently pinned canonical journal, checkpoint recovery, key rotations and
  trial HA fencing. Production fault-domain and external retention guarantees
  require a separate deployment review.
- Offline `sekvyr-provision` tooling for keys, genesis, snapshots, transitions,
  HA bootstrap material and administrator-signed recovery plans.
- Russian and English installation and operations guides, including retained
  resources, backup, recovery and upgrade boundaries.

### Security

- Move the backend runtime to maintained Alpine 3.24, apply stable package
  updates and install SQLite 3.54.1 as a signed, checksum-verified APK. Build
  signing keys exist only on tmpfs; runtime installation is offline.
- Apply stable Expat, musl and zlib fixes to the frontend runtime, including
  CVE-2026-117610 and CVE-2026-118370 in Expat.
- Replace gosu with su-exec while preserving startup ownership repair, privilege
  dropping and direct signal delivery. Keep signed agent 1.0.3 unchanged.
- Restrict source self-checks to nonignored Git inputs and reject protected key
  names, path escapes, links and changed file identities before reading.

## [1.0.3] - 2026-10-31

### Security

- Upgrade Brotli and curl packages in the frontend image for CVE-2026-111497
  and CVE-2026-92392. Image scans now block CI on fixable HIGH or CRITICAL issues.
- Exclude local notes, environment files and key files from Docker build contexts.
- Refresh the pinned Python, Go and Alpine base images. All agent build paths
  use the same pinned Go image.

### Changed

- Update FastAPI to 0.162.0, Starlette to 1.10.0, Alembic to 1.20.1,
  pydantic-settings to 2.16.2, pycparser to 3.12 and oxlint to 1.90.0.
- Rebuild and sign agent 1.0.3 with the refreshed build image.

## [1.0.2] - 2026-10-24

Dependency updates and two hardening changes. Upgrade with
`sudo ops/update.sh`.

### Security

- The panel image installs Python packages with `--require-hashes`: every
  version in `backend/constraints.txt` carries the hashes of its files on PyPI,
  and a file that is not listed there is not installed, even under the same
  version number. Dependabot updates versions and hashes together;
  `python ops/pin_hashes.py` does it by hand.
- The agent release description is signed a second time, together with the
  signing date. Agent 1.0.2 checks this signature and prints the date in
  `sekvyr update --check`. Older agents check the first signature and update
  as before.
- undici 8.12.3 in the frontend build tools (four advisories; it is not part of
  the served interface).

### Changed

- FastAPI 0.158, Starlette 1.9, pydantic 2.14.1, SQLAlchemy 2.1.6 and smaller
  updates in the backend; React 19.3, Vite 8.3 and the rest of the frontend
  tools.
- Running the installer again with `--lang` writes the language to the agent
  config as well, so `sudo sekvyr add` speaks it too. `sudo sekvyr lang ru` or
  `en` changes it by hand.

## [1.0.1] - 2026-10-24

A security and fixes release. Upgrade with `sudo ops/update.sh`; read the
upgrade notes at the end first.

### Security

- The machine API no longer swaps a project for its namesake. A machine that
  asked for `group/project` used to get a project with the same name from
  another group once its own was deleted or its grant ended, and the agent
  rewrote the application's `.env` with those values. Now the address is taken
  literally, and only a project that really moved away from that group is
  found by the old address.
- The approval threshold can no longer be bypassed by changing an
  environment's parent, or by a maintainer who resets a developer's password
  and approves their own change. Only a role at or above the threshold
  approves, the author's level is fixed when the change is proposed, and
  pending changes of a disabled or re-roled account are withdrawn.
- A machine's grants hold only while the person who gave them can still give
  them. Servers and clusters of a disabled or demoted person stop receiving
  values; the panel says so before the change, and the owner can take them
  over.
- The migration preview no longer tells which keys exist in a folder the user
  cannot write to.
- Text from machine requests that are not yet authenticated (host name, client
  id, report fields) is stripped of control, bidi and zero-width characters
  before it reaches the audit log.
- certifi 2026.10.23 drops the compromised emSign roots, and the agent is built
  with Go 1.27.3 for the same certificate issue and earlier standard library
  fixes.
- Running the install command again on a connected server updates the agent
  through the installed agent, which checks the release signature, instead of
  trusting the panel for the binary.
- Images and compose: the panel code belongs to root, root filesystems are
  read-only, capabilities are dropped, and the database sits on a network with
  no way out. Release actions are pinned by commit, and a release checks the
  agent signature before anything is published.

### Fixed

- Migration from Infisical moves keys that come from imports; an odd answer
  from the source gives a clear error instead of a server error; the preview
  marks keys the migration will skip and says why.
- The edit dialog does not save an empty value after the current one failed to
  load, and an edit made over someone else's change is caught and shown as a
  diff.
- Browser tabs share sign-out and idle time: signing out or in as someone else
  in one tab reaches the others.
- Revoking a grant, lifting a deny and removing a group member ask first;
  closing a dialog with unsaved edits asks first; a lost connection says so; a
  deleted key can be brought back from the notice.
- An approved change in production is announced; the weekly digest counts
  approvals, migrations, restored snapshots, inheritance and copies.
- A refusal by a grant that requires two-factor authentication says so, and
  the owner can reset another account's second factor.
- quickstart refuses to install a second panel over a running one in another
  directory; `update.sh` pulls the release images before the backup and the
  checkout; maintenance scripts say when they need sudo; the safety dump of
  `restore.sh` is sealed; the watchdog reports again when the problem changes.
- The agent treats a release as newer than its own prereleases.
- Interface texts in Russian and English.

### Upgrade notes

- An agent connected without a group (`sudo sekvyr add api/prod`) now gets a
  refusal once a project with the same name appears in another group. Add the
  group: `sudo sekvyr add group/api/prod`.
- A project moved to another group before 1.0.1 is not found by its old group:
  the panel remembers moves only from this release on. Connect such
  applications again with the new group.
- An account disabled before 1.0.1 can be enabled again only by the owner.
- Servers and clusters whose creator was disabled or demoted below maintainer
  stop receiving values after the upgrade. Take them over on the server page.
- The database is on its own network now. A service of your own that joined
  the `internal` network to reach the database has to join `db` instead.

## [1.0.0] - 2026-10-13

First public release.

### Secrets

- Projects, environments, folders and keys. `.env` import and export,
  inherited values, search across the whole panel (Ctrl+K), navigation built
  for hundreds of projects.
- Every edit is a new version: history, diff between versions and over a
  period, rollback in one click. A deletion is a version too.
- Approvals by role: an edit from a role below the project threshold waits for
  someone more senior and does not reach the servers until then.
- Value hygiene: a note on why a key exists, a replacement date with reminders,
  required keys per project, the age of old values, findings such as
  `changeme` in production.
- Comparing environments without showing values, finding every place that
  holds the same value, keys nobody has read for a year.
- Migration from Infisical and HashiCorp Vault KV v2 with a preview. Existing
  values are not overwritten by default, and the source credentials are not
  stored.
- Browser-side encryption for selected projects: values are encrypted with a
  key the server never has.

### Access

- Access to secrets is granted by policies: who, where (project, environment,
  folder) and what, with `list` and `read` kept apart. A grant can expire and
  can require two-factor authentication.
- Roles set the hierarchy and the approval threshold. Passwords are at least
  12 characters and stored as bcrypt hashes, sign-in has TOTP and an attempt
  limiter kept in the database.

### Servers and clusters

- The agent for Linux: the panel shows a one-line install command with a
  one-time token, the agent keeps the `.env` files of the applications on the
  node up to date and runs a command after a change.
- The agent updates itself, forwards only, and only when the signature of the
  release checks out against the key built into it.
- Kubernetes: a pod presents its ServiceAccount token and the panel checks it
  against the cluster keys, so the agent sidecar needs no static secret in the
  cluster. An External Secrets Operator example for clusters that already run
  it.
- The machine API only reads secrets: a test in CI fails the build if a route
  that changes them appears there.

### Security

- Values are encrypted with AES-256-GCM by their environment key, which is
  wrapped by the root key. Ciphertext is bound to its place.
- The panel starts sealed. The root key is kept as shares (3 of 5 by default),
  as one key entered after every restart, or as a file on the server.
- The audit log is hash-chained and rechecked daily. A copy of its entries can
  go to an external webhook.
- The admin UI and the machine API are separate surfaces: the admin UI answers
  only the addresses on its allow-list.

### Operations

- One-command install: Docker, Caddy with a Let's Encrypt certificate, the
  panel from the released images or built from source, nightly encrypted
  backups and an out-of-container watchdog.
- Backups with a freshness check, restore with a safety dump first, upgrades
  that take a backup before the migrations.
- Emergency access: every value in one sealed file under an archive password
  of its own, opened by a separate utility without the panel.
- Alerts to Telegram and webhooks: a sealed or opened vault, blocked sign-in,
  changes in production, servers that stopped pulling secrets, a weekly
  digest. Alerts never carry values.
- The interface, the agent and the maintenance scripts speak English and
  Russian.
- Panel images for amd64 on GHCR; on other architectures the install builds
  the panel from source by itself. The agent image for Kubernetes is built for
  amd64 and arm64.

[1.2.8]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.2.8
[1.2.7]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.2.7
[1.2.6]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.2.6
[1.2.5]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.2.5
[1.2.4]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.2.4
[1.2.3]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.2.3
[1.2.2]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.2.2
[1.2.1]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.2.1
[1.2.0]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.2.0
[1.1.5]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.1.5
[1.1.4]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.1.4
[1.1.3]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.1.3
[1.1.2]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.1.2
[1.1.1]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.1.1
[1.1.0]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.1.0
[1.0.3]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.0.3
[1.0.2]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.0.2
[1.0.1]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.0.1
[1.0.0]: https://github.com/mihsergeev/Sekvyr/releases/tag/v1.0.0
