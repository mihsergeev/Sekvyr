#!/bin/sh
# Sekvyr: install the panel on a clean server with one command.
#
#   curl -fsSL https://raw.githubusercontent.com/mihsergeev/Sekvyr/main/ops/quickstart.sh | sudo sh
#
# What it does: installs Docker (if missing), clones the repository, pulls the
# released images (or builds the panel from source with --build and on
# non-amd64), brings up caddy for TLS, generates the secrets, starts the panel,
# sets up nightly encrypted backups and an out-of-container watchdog, then prints
# the address and the owner password.
#
# The default domain is <public-IP>.sslip.io - a public DNS service that answers
# with the address written in the name itself, so Let's Encrypt issues an
# ordinary certificate for it. For a permanent installation use your own domain:
#   ... | sudo sh -s -- --domain sekvyr.example.com --allow-ips "203.0.113.10"
#
# Options:
#   --domain <name>      domain instead of <IP>.sslip.io
#   --allow-ips "A B"    addresses allowed into the ADMIN UI (the machine API
#                        stays open to everyone - that is the whole design)
#   --timezone <tz>      panel time zone (default UTC)
#   --dir <path>         install directory (default /opt/sekvyr)
#   --build              build the images from source instead of taking the
#                        released amd64 ones (a few minutes, about 2 GB of RAM)
#   --no-cron            do not install backup and watchdog schedules
#
# Русская версия: ops/quickstart-ru.sh
set -eu

# The whole body is one function called on the last line. Under "curl | sh"
# the script arrives on stdin, and without this the shell would run it as it
# reads: a child command that reads stdin (docker compose exec in the backup)
# ate the rest of the script, which then broke off with a syntax error. A cut
# download would likewise run halfway. A function is read in full before
# anything runs.
main() {

DOMAIN=""
ALLOW_IPS=""
TZONE="UTC"
TZ_ARG=""
DIR=/opt/sekvyr
DIR_SET=0
CRON=1
BUILD=0
REPO=https://github.com/mihsergeev/Sekvyr.git

# The help text lives here and is not read back from the file: under
# "curl | sh" there is no file, and $0 is just "sh".
usage() {
    cat <<'USAGE'
Sekvyr: install the panel on a clean server with one command.

  curl -fsSL https://raw.githubusercontent.com/mihsergeev/Sekvyr/main/ops/quickstart.sh | sudo sh -s -- [options]

Options:
  --domain <name>      domain instead of <IP>.sslip.io
  --allow-ips "A B"    addresses allowed into the ADMIN UI (the machine API
                       stays open to everyone - that is the whole design)
  --timezone <tz>      panel time zone (default UTC)
  --dir <path>         install directory (default /opt/sekvyr)
  --build              build the images from source instead of taking the
                       released amd64 ones (a few minutes, about 2 GB of RAM)
  --no-cron            do not install backup and watchdog schedules
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --domain) DOMAIN="$2"; shift 2 ;;
        --allow-ips) ALLOW_IPS="$2"; shift 2 ;;
        --timezone) TZONE="$2"; TZ_ARG="$2"; shift 2 ;;
        --dir) DIR="$2"; DIR_SET=1; shift 2 ;;
        --build) BUILD=1; shift ;;
        --no-cron) CRON=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" = "0" ] || { echo "Run as root (sudo)." >&2; exit 1; }

say() { printf '\n\033[1m→ %s\033[0m\n' "$*"; }
die() { printf '\n\033[31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

# A line break in an option would give .env a line of its own (one more
# variable after the domain, say). Refused before anything is installed.
NL='
'
CR=$(printf '\r')
for _opt in "$DOMAIN" "$ALLOW_IPS" "$TZONE"; do
    case "$_opt" in
        *"$NL"*|*"$CR"*) die "--domain, --allow-ips and --timezone take a single line" ;;
    esac
done

case "$DIR" in
    /*) ;;
    *) DIR="$(pwd 2>/dev/null || echo /root)/$DIR" ;;
esac
DIR="$(printf '%s' "$DIR" | sed 's:/*$::')"
[ -n "$DIR" ] || DIR=/
# The path goes into the cron schedule as it is: with
# a space the shell of cron runs half of it, and backups never start.
case "$DIR" in
    *[[:space:]%\"\'\`\$\\\;\&\|\<\>\(\)]*)
        die "--dir must not contain spaces, quotes, % and other characters special to the shell: $DIR" ;;
esac
cd / || die "could not change to /"

# -- 1. Ports ----------------------------------------------------------------
# Caddy needs 80/443 for the certificate. Checked before installing anything:
# a machine that cannot host the panel should not be left with Docker on it.
#
# A port taken by a container is fine only when that container is our caddy
# (or the caddy-docker-proxy it is built from): any other one, someone's own
# web server or VPN, keeps the port, and a second caddy could not start.
CADDY_DIR="${SEKVYR_CADDY_DIR:-/srv/caddy}"
CADDY_IMAGES='caddy-docker-proxy|sekvyr-caddy'
for port in 80 443; do
    if ss -lnt 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$port\$"; then
        { command -v docker >/dev/null 2>&1 &&
          docker ps --format '{{.Image}} {{.Ports}}' 2>/dev/null |
              grep -E "^[^ ]*($CADDY_IMAGES)" | grep -q ":$port->"; } ||
            die "port $port is taken, and not by caddy-docker-proxy: free it and try again. To put the panel behind a proxy of your own, see 'Behind your own HTTPS proxy' in docs/install.md"
    fi
done

# /srv/caddy may hold somebody's own caddy. Its files are never overwritten,
# and the script says so now, before it changes anything.
caddy_running() {
    command -v docker >/dev/null 2>&1 &&
        docker ps --format '{{.Image}}' 2>/dev/null | grep -qE "$CADDY_IMAGES"
}
CADDY_FILE=""
if ! caddy_running; then
    for f in compose.yaml compose.yml docker-compose.yaml docker-compose.yml; do
        [ -e "$CADDY_DIR/$f" ] || continue
        sed 's/#.*$//' "$CADDY_DIR/$f" | grep -qE "image:.*($CADDY_IMAGES)" ||
            die "$CADDY_DIR/$f describes something else, not caddy-docker-proxy: nothing was changed. Move that directory away, or put the panel behind your own proxy (docs/install.md)"
        CADDY_FILE="$f"
    done
fi

# -- 2. Docker ---------------------------------------------------------------
if command -v docker >/dev/null 2>&1; then
    say "Docker is already installed: $(docker --version)"
else
    say "Installing Docker"
    curl -fsSL https://get.docker.com | sh >/dev/null || die "could not install Docker"
fi
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required"
if ! command -v python3 >/dev/null 2>&1; then
    command -v apt-get >/dev/null 2>&1 || die "Install python3 to check Docker networks before installation"
    apt-get update -qq && apt-get install -y -qq python3 || die "could not install python3"
fi

# -- 2b. A panel installed elsewhere ------------------------------------------
# The default directory is /opt/sekvyr, but a panel may live anywhere (--dir
# on the first run). Run again without --dir, this script would see an empty
# /opt/sekvyr and install a second panel. docker compose names a project after
# its directory, so a second "sekvyr" would take over the running containers
# with an empty database, and the backup schedule would move to the new one.
# The data stays on disk, but the panel that answers is empty. So the existing
# installation is looked for before anything is touched: by the compose labels
# of its backend container and by the backup schedule.
compose_name() {
    basename "$1" | tr 'A-Z' 'a-z' | tr -cd 'a-z0-9_-' | sed 's/^[^a-z0-9]*//'
}
installs_elsewhere() {
    {
        docker ps -a --filter label=com.docker.compose.service=backend \
            --format '{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.project.working_dir"}}' \
            2>/dev/null || true
        if [ -f /etc/cron.d/sekvyr-backup ]; then
            sed -n 's|^.* root \(/[^ ]*\)/ops/backup\.sh.*$|-\|\1|p' /etc/cron.d/sekvyr-backup
        fi
    } | while IFS='|' read -r _proj _wd; do
        _wd="$(printf '%s' "$_wd" | sed 's:/*$::')"
        [ -n "$_wd" ] && [ "$_wd" != "$DIR" ] && [ -f "$_wd/.env" ] \
            && [ -f "$_wd/ops/panel-watchdog.sh" ] && printf '%s|%s\n' "$_proj" "$_wd"
    done | sort -u
}
if [ ! -f "$DIR/.env" ]; then
    ELSEWHERE="$(installs_elsewhere)"
    if [ -n "$ELSEWHERE" ]; then
        OTHER_DIR="$(printf '%s\n' "$ELSEWHERE" | head -n 1 | cut -d'|' -f2)"
        if [ "$DIR_SET" = "0" ]; then
            die "a Sekvyr panel is already installed in $OTHER_DIR. To update it, run this command with --dir $OTHER_DIR. A second panel next to it needs --dir with a directory of its own"
        fi
        NEW_NAME="$(compose_name "$DIR")"
        if printf '%s\n' "$ELSEWHERE" | cut -d'|' -f1 | grep -qxF "$NEW_NAME"; then
            die "the panel in $OTHER_DIR runs as the docker compose project $NEW_NAME, and $DIR gives the same name: starting here would replace its containers. Pick a directory with another name"
        fi
        say "Another panel is installed in $OTHER_DIR: installing a second one in $DIR"
    fi
fi

# The same trap for caddy: compose would take containers of another project
# that happens to have the same name for its own, and replace them.
if ! caddy_running; then
    OTHER_CADDY="$(docker ps -a --filter "label=com.docker.compose.project=$(compose_name "$CADDY_DIR")" \
        --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null |
        grep -vxF "$CADDY_DIR" | head -n 1 || true)"
    [ -z "$OTHER_CADDY" ] ||
        die "containers of $OTHER_CADDY use the docker compose project name $(compose_name "$CADDY_DIR"), the one our caddy would take: starting it would replace them. Nothing was changed"
fi

# -- 3. Domain ---------------------------------------------------------------
# What was asked for on the command line: on a repeat run .env wins, and the
# difference has to be said out loud rather than printed as the new address.
DOMAIN_ARG="$DOMAIN"
ALLOW_ARG="$ALLOW_IPS"
FRESH=1
ADMIN_PW=""
if [ -z "$DOMAIN" ]; then
    IP=$(curl -fsS --max-time 10 https://api.ipify.org 2>/dev/null || true)
    [ -n "$IP" ] || IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{print $7; exit}')
    [ -n "$IP" ] || die "could not determine the public IP — pass --domain"
    DOMAIN="$IP.sslip.io"
    say "No domain given, using $DOMAIN"
else
    say "Domain: $DOMAIN"
fi

# ver_lt A B: version A comes before B (v1.2.3, v1.2.3-rc1). A pre-release
# comes before the release of the same base; sort -V alone would put 1.1.0
# before 1.1.0-rc1.
ver_lt() {
    _a="${1#v}"; _b="${2#v}"
    [ "$_a" = "$_b" ] && return 1
    _ab="${_a%%-*}"; _bb="${_b%%-*}"
    if [ "$_ab" = "$_bb" ]; then
        [ "$_a" = "$_ab" ] && return 1
        [ "$_b" = "$_bb" ] && return 0
        [ "$(printf '%s\n%s\n' "$_a" "$_b" | sort -V | head -n 1)" = "$_a" ]
        return
    fi
    [ "$(printf '%s\n%s\n' "$_ab" "$_bb" | sort -V | head -n 1)" = "$_ab" ]
}

# -- 4. Backup before a rerun ------------------------------------------------
# A rerun is an update: the code moves to the latest release (or main), and
# the backend migrates the database when it starts. Like ops/update.sh, it
# begins with a backup, and without one nothing is changed.
# The database is brought up even when the panel is stopped (stop, down):
# the data is there, and an update without a backup is exactly what must not
# happen. An empty database (a first run that broke off before the
# migrations) has nothing to back up, and backup.sh refuses its dump as too
# small, so it is skipped.
BACKUP_PRE=0
if [ -f "$DIR/.env" ]; then
    (cd "$DIR" && docker compose up -d --no-recreate db >/dev/null </dev/null) ||
        die "could not start the database for a backup before the update"
    i=0
    until (cd "$DIR" && docker compose exec -T db sh -c 'pg_isready -q -U "$POSTGRES_USER"' </dev/null >/dev/null 2>&1); do
        i=$((i + 1))
        [ $i -ge 45 ] && die "the database does not answer, so there is no backup before the update and nothing was changed: see docker compose logs db in $DIR"
        sleep 2
    done
    # A failed SQL query is not an empty database. Also count tables from
    # partial migrations, which may exist before alembic_version is written.
    DATABASE_STATE=$(cd "$DIR" && docker compose exec -T db sh -c \
        'psql -X -qAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"' sh \
        "SELECT CASE WHEN EXISTS (SELECT FROM pg_catalog.pg_tables WHERE schemaname !~ '^pg_' AND schemaname <> 'information_schema') THEN 'initialized' ELSE 'empty' END" </dev/null) ||
        die "could not check the database before the update"
    case "$DATABASE_STATE" in
    initialized)
        [ -x "$DIR/ops/backup.sh" ] || die "backup script is missing or not executable: $DIR/ops/backup.sh"
        say "Backup before the update"
        [ -s "$DIR/secret/backup.pass" ] || BACKUP_PRE=1
        tries=0
        while :; do
            rc=0
            # </dev/null: under "curl | sh" the script itself arrives on stdin.
            (cd "$DIR" && SEKVYR_APP="$DIR" ops/backup.sh </dev/null) || rc=$?
            [ "$rc" = "0" ] && break
            # 74: the backup is here, only its offsite copy did not go out.
            if [ "$rc" = "74" ]; then
                say "WARNING: the backup was taken, but its copy did not reach the other machine (see above). Continuing"
                break
            fi
            # 75: the nightly backup is running, wait for it and take our own.
            if [ "$rc" = "75" ] && [ $tries -lt 60 ]; then
                tries=$((tries + 1))
                sleep 10
                continue
            fi
            die "the backup failed, nothing was changed: run $DIR/ops/backup.sh to see why"
        done
        ;;
    empty)
        say "The database is empty (the panel has not started yet): nothing to back up"
        ;;
    *) die "unexpected database check result before the update" ;;
    esac
fi

# -- 5. Repository -----------------------------------------------------------
if [ -d "$DIR/.git" ]; then
    say "Updating $DIR"
    git -C "$DIR" fetch -q --tags origin || die "git fetch failed"
elif [ -d "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null)" ]; then
    die "directory $DIR is not empty and is not a Sekvyr repository"
else
    say "Cloning into $DIR"
    command -v git >/dev/null 2>&1 || (apt-get update -qq && apt-get install -y -qq git) >/dev/null 2>&1 ||
        die "git is not installed and apt-get could not install it: install git and run this again"
    # Clone next to the target and move it into place: a clone interrupted
    # halfway leaves a non-empty directory without .git, and a retry can then
    # neither clone nor pull.
    PARENT=$(dirname "$DIR")
    mkdir -p -- "$PARENT" || die "could not create $PARENT"
    (
        STAGE=$(mktemp -d "$PARENT/.sekvyr-clone.XXXXXXXXXX") || die "could not create a staging directory in $PARENT"
        trap 'rm -rf -- "$STAGE"' EXIT
        trap 'exit 1' HUP INT TERM
        git clone -q "$REPO" "$STAGE/checkout" || die "could not clone $REPO"
        # -T permits replacing an empty directory and refuses a nonempty one.
        mv -T -- "$STAGE/checkout" "$DIR" || die "could not install into $DIR"
    )
fi
cd "$DIR"

# Keep the check when installation checks out an older stable release.
NETWORK_CHECK=$(git show refs/remotes/origin/main:ops/check_compose_networks.py) || die "could not load the Docker network check"

# A rerun keeps the way the panel was installed. Switching a source build
# to the released images would move the code from main back to the last tag,
# under a database that main may already have migrated.
# Without a COMPOSE_FILE line it is a manual install: compose.yml alone builds
# from source, unless SEKVYR_IMAGE_TAG says it runs on released images.
if [ "$BUILD" = "0" ] && [ -f .env ] && ! grep -q '^COMPOSE_FILE=.*compose\.ghcr\.yml' .env \
    && { grep -q '^COMPOSE_FILE=' .env || ! grep -q '^SEKVYR_IMAGE_TAG=' .env; }; then
    say "This panel was built from source: keeping that (run with --build anyway to say it explicitly)"
    BUILD=1
fi

# The released panel images are built for amd64. On any other architecture
# the panel is built from source: the same code, a few minutes longer.
if [ "$BUILD" = "0" ]; then
    case "$(uname -m)" in
        x86_64|amd64) ;;
        *) say "No released images for $(uname -m), building from source"; BUILD=1 ;;
    esac
fi

STABLE_TAGS="$(git tag -l 'v*' --sort=-v:refname | grep -E '^v[0-9]+[.][0-9]+[.][0-9]+$' || true)"
LATEST="$(printf '%s\n' "$STABLE_TAGS" | head -n 1)"
if [ "$BUILD" = "0" ] && [ -z "$LATEST" ]; then
    say "No releases in the repository yet, building from source"
    BUILD=1
fi

if [ "$BUILD" = "1" ]; then
    COMPOSE_LIST="compose.yml:compose.caddy.yml"
else
    COMPOSE_LIST="compose.yml:compose.ghcr.yml:compose.caddy.yml"
fi
# .env saved by a Windows editor: the CR stuck to every value, and an overlay
# of your own was taken for a missing file.
if [ -f .env ] && grep -q "$CR\$" .env; then sed -i "s/$CR\$//" .env; fi
if [ -f .env ] && grep -q '^COMPOSE_FILE=' .env; then
    # Overlays of your own (install.md suggests adding them here) stay at the
    # end of the list: the script replaces only its own files. Quotes and a
    # comment at the end of the line are not file names; a file that is gone
    # would break every docker compose call, so it is left out.
    OLD_LIST=$(grep '^COMPOSE_FILE=' .env | tail -n 1 | cut -d= -f2- | sed -e 's/[[:space:]][[:space:]]*#.*$//' | tr -d "\"'")
    for f in $(echo "$OLD_LIST" | tr ':' ' '); do
        case "${f#./}" in
            compose.yml|compose.ghcr.yml|compose.caddy.yml) ;;
            *)
                if [ -f "$f" ]; then
                    COMPOSE_LIST="$COMPOSE_LIST:$f"
                else
                    say "COMPOSE_FILE: $f is not there, left out of the list"
                fi ;;
        esac
    done
fi
FILES=$(printf -- '-f %s ' $(echo "$COMPOSE_LIST" | tr ':' ' '))

# pull_image REF: 0 - the image is on this machine, 1 - the registry has no such
# image (the release is tagged but not published yet), 2 - anything else, the
# network above all. A version tag never moves, so an image already on disk is
# the one needed.
pull_image() {
    docker image inspect "$1" >/dev/null 2>&1 </dev/null && return 0
    PULL_ERROR=$(docker pull -q "$1" 2>&1 >/dev/null </dev/null) && return 0
    case "$PULL_ERROR" in
        *"not found"*|*"manifest unknown"*|*denied*|*unauthorized*) return 1 ;;
        *) return 2 ;;
    esac
}

# Images of the panel in a release. For a new installation, as the compose files
# of that release name them. For an existing one, as compose resolves them
# together with its .env and its own overlays: an overlay may replace an image.
release_images() {
    _base="$(git show "$1:compose.yml" 2>/dev/null)" &&
        _released="$(git show "$1:compose.ghcr.yml" 2>/dev/null)" || return 1
    printf '%s\n' "$_base" "$_released" | sed -n -e "s/[$]{SEKVYR_IMAGE_TAG:-latest}/${1#v}/" -e 's/^ *image: *//p'
}
installed_images() {
    { SEKVYR_IMAGE_TAG="${1#v}" docker compose $FILES config backend frontend </dev/null &&
        printf '\n# compose-config-complete\n'; } | awk '
        /^services:$/ { services = 1; next }
        /^[^ ]/ { services = 0 }
        services && /^  [^ ]/ { service = $1 }
        services && service == "backend:" && /^    image: / { backend = $2 }
        services && service == "frontend:" && /^    image: / { frontend = $2 }
        /^# compose-config-complete$/ { complete = 1 }
        END {
            if (!complete || backend == "" || frontend == "") exit 1
            print backend
            print frontend
        }
    '
}
pull_release() {
    if [ -f .env ]; then
        IMAGES="$(installed_images "$1")" ||
            die "could not read the panel images from the Compose configuration, nothing was changed: see docker compose config in $DIR"
        printf '%s\n' "$IMAGES" | awk -v suffix=":${1#v}" '
            /@/ || substr($0, length($0) - length(suffix) + 1) != suffix { exit 1 }
        ' || die "an overlay in COMPOSE_FILE pins the panel images ($(echo $IMAGES)), so $1 would update the code but not the panel. Nothing was changed. An installation pinned by digest is updated as docs/panel-rc.md describes"
    else
        IMAGES="$(release_images "$1")" && [ -n "$IMAGES" ] || return 1
    fi
    for _image in $IMAGES; do
        pull_image "$_image" || return
    done
}

# The released images and the code next to them must be of one version: the
# compose files, migrations and scripts come from the repository, the panel
# itself from the image. So the repository is switched to the release whose
# images are here: they are pulled first, and until then neither the code nor
# .env changes. A release gets its images some time after its tag; a new panel
# is then installed from the release before it, and an existing one stays where
# it is. A build from source takes the main branch as it is.
TAG=""
if [ "$BUILD" = "0" ]; then
    CUR="$(git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null || true)"
    CANDIDATES="$STABLE_TAGS"
    FLOOR=""
    # An installation with data never goes back: the database is already on its
    # schema. An empty one (the first run broke off) may start on any release.
    if [ -f .env ] && [ "${DATABASE_STATE:-}" != "empty" ]; then
        if [ -z "$CUR" ]; then
            CUR="v$(grep -m1 '^SEKVYR_IMAGE_TAG=' .env | cut -d= -f2-)"
            git rev-parse -q --verify "refs/tags/$CUR^{commit}" >/dev/null 2>&1 || CUR="$LATEST"
        fi
        FLOOR="$CUR"
        # A rerun of an installation on a pre-release (v1.1.0-rc1) stays
        # there: the latest release is older, and moving the code back under a
        # migrated database breaks the panel.
        if [ "$(git rev-parse "$CUR^{commit}")" != "$(git rev-parse "$LATEST^{commit}")" ] && ver_lt "$LATEST" "$CUR"; then
            say "The installation is on $CUR, newer than the latest release $LATEST: keeping it"
            CANDIDATES="$CUR"
        fi
    fi
    n=0
    for _tag in $CANDIDATES; do
        n=$((n + 1))
        [ $n -le 5 ] || break
        if [ -n "$FLOOR" ] && ver_lt "$_tag" "$FLOOR"; then break; fi
        say "Release $_tag: pulling its images"
        rc=0
        pull_release "$_tag" || rc=$?
        if [ "$rc" = "0" ]; then
            TAG="$_tag"
            break
        fi
        [ "$rc" = "1" ] ||
            die "could not download the images of $_tag, nothing was changed. Check that the server reaches ghcr.io and docker.io, or build the panel here with --build. Docker said: $PULL_ERROR"
        say "The images of $_tag are not published yet"
    done
    [ -n "$TAG" ] || die "no release with published images to install, nothing was changed. Try again later, or build the panel here with --build"
    [ "$TAG" = "$LATEST" ] || say "Using $TAG"
fi

# A source build needs about 2 GB: with less, the OOM killer stops it halfway
# and the error says nothing about memory.
if [ "$BUILD" = "1" ]; then
    MEM_MB=$(awk '/^(MemTotal|SwapTotal):/ {s += $2} END {print int(s / 1024)}' /proc/meminfo 2>/dev/null || echo 0)
    if [ "${MEM_MB:-0}" -gt 0 ] && [ "$MEM_MB" -lt 1900 ]; then
        say "WARNING: building from source needs about 2 GB of memory, and this server has ${MEM_MB} MB with swap: the build may be killed. Add swap or use a larger server"
    fi
fi

# -- 6. Caddy ----------------------------------------------------------------
# The caddy network is created with IPv6. Without it Docker passes IPv6
# connections through its own userland proxy, and caddy sees the bridge gateway
# instead of the client: the admin allow-list refuses every IPv6 client, and the
# audit log and the login limiter see one address for all of them. With IPv6 on
# the network Docker forwards them with ip6tables, and the real address reaches
# caddy. Docker 27 and newer picks the IPv6 subnet by itself.
V6_GATEWAY=0
if ! docker network inspect caddy >/dev/null 2>&1; then
    docker network create --ipv6 caddy >/dev/null 2>&1 || {
        docker network create caddy >/dev/null || die "could not create the caddy network"
        V6_GATEWAY=1
    }
elif [ "$(docker network inspect caddy --format '{{.EnableIPv6}}')" != "true" ]; then
    V6_GATEWAY=1
fi
# caddy and the panel meet in a network of their own. The caddy network is shared
# by every site behind this caddy, and a container in it could reach the panel
# past caddy: past the allow-list, and with a client address of its own choice
# in X-Forwarded-For. Only a caddy started here gets the network. A caddy that
# is already running is not touched, and the panel joins it as before.
EDGE=sekvyr-edge
if caddy_running; then
    say "caddy-docker-proxy is already running"
else
    docker network inspect "$EDGE" >/dev/null 2>&1 || docker network create --internal "$EDGE" >/dev/null ||
        die "could not create the $EDGE network"
    if [ -n "$CADDY_FILE" ]; then
        say "Starting caddy as $CADDY_DIR/$CADDY_FILE describes it"
    else
        # caddy of the same release as the panel. caddy holds the Docker socket,
        # so its image is pinned by digest next to the tag: a tag moved later
        # must not change it unnoticed. Releases before 1.2.5 have no such
        # image, then it is the upstream one, pinned the same way.
        CADDY_REPO=ghcr.io/mihsergeev/sekvyr-caddy
        CADDY_IMAGE=lucaslorentz/caddy-docker-proxy:2.13-alpine@sha256:3e6cf4a6382da0cd14108a69929d7f8cc59e9a59cae4c9795071fa392ffa8036
        CADDY_TAG="${TAG:-$LATEST}"
        if [ -n "$CADDY_TAG" ] && pull_image "$CADDY_REPO:${CADDY_TAG#v}"; then
            CADDY_DIGEST="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' \
                "$CADDY_REPO:${CADDY_TAG#v}" </dev/null | sed -n "s|^$CADDY_REPO@||p" | head -n 1)"
            CADDY_IMAGE="$CADDY_REPO:${CADDY_TAG#v}${CADDY_DIGEST:+@$CADDY_DIGEST}"
        else
            say "There is no $CADDY_REPO image for ${CADDY_TAG:-this version}: taking the upstream caddy-docker-proxy 2.13, pinned by digest. It is an older build; docs/install.md tells how to move to the released one later"
        fi
        say "Starting caddy (TLS and certificates): $CADDY_IMAGE"
        mkdir -p "$CADDY_DIR"
        cat > "$CADDY_DIR/compose.yml" <<YML
services:
  caddy:
    image: $CADDY_IMAGE
    restart: unless-stopped
    logging:
      driver: json-file
      options: {max-size: "10m", max-file: "3"}
    ports: ["80:80", "443:443"]
    environment:
      CADDY_INGRESS_NETWORKS: caddy,$EDGE
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./data:/data:z
    # SELinux keeps containers away from the Docker socket
    security_opt: ["label=disable"]
    networks: [caddy, $EDGE]
networks:
  caddy:
    external: true
  $EDGE:
    external: true
YML
    fi
    (cd "$CADDY_DIR" && docker compose up -d >/dev/null </dev/null) || die "caddy failed to start"
fi
case ",$(docker ps --format '{{.Image}} {{.Networks}}' | grep -E "^[^ ]*($CADDY_IMAGES)" | cut -d' ' -f2- | tr '\n ' ',,')" in
    *",$EDGE,"*) CADDY_NETWORK="$EDGE" ;;
    *) CADDY_NETWORK=caddy ;;
esac

# -- 7. The code of the release ----------------------------------------------
# The images are here, so now the code moves. A release may change a compose
# file: if the installation would then start other images than the ones pulled
# above, or its network would become unsafe, the code goes back.
if [ "$BUILD" = "1" ]; then
    git checkout -q main 2>/dev/null || true
    git pull -q --ff-only || die "git pull failed"
else
    BEFORE="$(git symbolic-ref -q --short HEAD || git rev-parse HEAD)"
    git checkout -q "$TAG" || die "could not switch to $TAG"
    if [ -f .env ]; then
        if [ "$(installed_images "$TAG")" != "$IMAGES" ] || ! SEKVYR_LANG=en python3 -c "$NETWORK_CHECK" $FILES; then
            git checkout -q "$BEFORE" || true
            die "the compose files of $TAG do not fit this installation (see above): the previous code is back, .env and the containers were not changed"
        fi
    fi
fi

# -- 8. Configuration --------------------------------------------------------
# The value of a setting as compose reads it: the last line counts, without the
# comment and the quotes.
env_value() {
    grep "^$1=" .env | tail -n 1 | cut -d= -f2- |
        sed -e 's/[[:space:]]#.*$//' -e 's/[[:space:]]*$//' | tr -d "\"'"
}
if [ -f .env ]; then
    say ".env already exists — leaving it as is"
    FRESH=0
    ENV_DOMAIN=$(env_value SEKVYR_DOMAIN)
    ENV_ALLOW=$(env_value SEKVYR_ALLOW_IPS)
    if [ -n "$DOMAIN_ARG" ] && [ "$DOMAIN_ARG" != "$ENV_DOMAIN" ]; then
        say "--domain is ignored: .env keeps $ENV_DOMAIN. To move the panel, change SEKVYR_DOMAIN and SEKVYR_PANEL_URL in $DIR/.env and run docker compose up -d"
    fi
    if [ -n "$ALLOW_ARG" ] && [ "$ALLOW_ARG" != "$ENV_ALLOW" ]; then
        say "--allow-ips is ignored: .env keeps its own list. Change SEKVYR_ALLOW_IPS in $DIR/.env and run docker compose up -d frontend"
    fi
    ENV_TZ=$(env_value SEKVYR_TIMEZONE)
    if [ -n "$TZ_ARG" ] && [ "$TZ_ARG" != "$ENV_TZ" ]; then
        say "--timezone is ignored: .env keeps $ENV_TZ. Change SEKVYR_TIMEZONE in $DIR/.env and run docker compose up -d"
    fi
    DOMAIN="$ENV_DOMAIN"
    ALLOW_IPS="$ENV_ALLOW"
else
    say "Writing .env with random secrets"
    # The file is written next to its place and moved in whole: a run cut off
    # halfway (no openssl, Ctrl-C) used to leave an .env with empty secrets
    # that the next run took as finished.
    cp .env.example .env.new
    # The mode goes first, before any secret, and set_env keeps it: a window
    # with passwords under the umask mode is one someone on a shared host catches.
    chmod 600 .env.new
    # Until a run reaches the final screen, the owner password counts as unseen:
    # a first run that stops at the image download would otherwise leave a
    # panel whose password nobody was ever shown.
    mkdir -p secret && : > secret/owner-unshown
    ADMIN_PW=$(openssl rand -base64 18)
    # The value goes to awk through its environment, not its arguments: the
    # command line is visible in ps to every user of the server, and these are
    # the passwords. awk also takes it as it is, with no characters to escape.
    set_env() {
        case "$2" in *"$NL"*|*"$CR"*) die "$1: the value must be a single line" ;; esac
        (umask 077 && SET_NAME="$1" SET_VALUE="$2" awk '
            index($0, ENVIRON["SET_NAME"] "=") == 1 { print ENVIRON["SET_NAME"] "=" ENVIRON["SET_VALUE"]; next }
            { print }
        ' .env.new > .env.next) && mv .env.next .env.new || die "could not write .env"
    }
    set_env SEKVYR_ADMIN_PASSWORD "$ADMIN_PW"
    set_env SEKVYR_JWT_SECRET "$(openssl rand -hex 32)"
    set_env SEKVYR_DB_PASSWORD "$(openssl rand -hex 24)"
    set_env SEKVYR_DOMAIN "$DOMAIN"
    set_env SEKVYR_PANEL_URL "https://$DOMAIN"
    set_env SEKVYR_ALLOW_IPS "$ALLOW_IPS"
    set_env SEKVYR_CADDY_NETWORK "$CADDY_NETWORK"
    set_env SEKVYR_TIMEZONE "$TZONE"
    set_env SEKVYR_LANG en
    # Two proxies stand in front of the backend here (caddy and the frontend
    # nginx). With the wrong number the audit log and the login limiter see the
    # proxy address instead of the client - every client collapses into one key.
    set_env SEKVYR_TRUSTED_PROXY_HOPS 2
    set_env SEKVYR_BACKUP_STATE_FILE /data/backup.json
    mv .env.new .env
fi

if grep -q '^COMPOSE_FILE=' .env; then
    sed -i "s|^COMPOSE_FILE=.*|COMPOSE_FILE=$COMPOSE_LIST|" .env
else
    printf 'COMPOSE_FILE=%s\n' "$COMPOSE_LIST" >> .env
fi
# The images are of the same release the repository is on.
if [ "$BUILD" = "1" ]; then
    # A build does not need the image tag left by an earlier try on images.
    sed -i '/^SEKVYR_IMAGE_TAG=/d' .env
fi
if [ "$BUILD" = "0" ]; then
    if grep -q '^SEKVYR_IMAGE_TAG=' .env; then
        sed -i "s|^SEKVYR_IMAGE_TAG=.*|SEKVYR_IMAGE_TAG=${TAG#v}|" .env
    else
        printf 'SEKVYR_IMAGE_TAG=%s\n' "${TAG#v}" >> .env
    fi
fi

# -- 9. Start ----------------------------------------------------------------
SEKVYR_LANG=en python3 -c "$NETWORK_CHECK" || die "Docker network check failed; the panel was not started"
if [ "$BUILD" = "1" ]; then
    say "Building the images (a few minutes, needs about 2 GB of RAM)"
    docker compose $FILES up -d --build || die "the build failed"
else
    say "Starting the panel"
    docker compose $FILES up -d --pull missing ||
        die "the panel did not start, the reason is above. Its logs: docker compose logs --tail=50 in $DIR"
fi
# A start interrupted while a container was being replaced leaves the new one
# created, and compose v5 then only removes the old one.
if [ -n "$(docker compose $FILES ps -a --status created -q </dev/null 2>/dev/null || true)" ]; then
    docker compose $FILES up -d </dev/null || true
fi

say "Waiting for the panel to answer"
# Ask from the INSIDE: from outside we would connect from the server's own
# address, which the allow-list does not contain, and the check would always
# report failure while the panel works fine.
#
# </dev/null is mandatory: the script itself arrives on stdin under "curl | sh",
# and `docker compose exec` would swallow the unread remainder.
ready=0
i=0
while [ $i -lt 90 ]; do
    if docker compose $FILES exec -T backend \
        python -c "import urllib.request as r; r.build_opener(r.ProxyHandler({})).open('http://localhost:8000/api/health', timeout=3)" \
        </dev/null >/dev/null 2>&1; then
        ready=1
        break
    fi
    i=$((i + 1))
    sleep 2
done
# The panel has to answer with the version just installed. An overlay that
# replaces an image leaves the old panel running next to the new code.
RUNNING=""
if [ "$ready" = "1" ]; then
    RUNNING=$(docker compose $FILES exec -T backend python -c \
        "import json, urllib.request as r; print(json.load(r.build_opener(r.ProxyHandler({})).open('http://localhost:8000/api/health', timeout=3)).get('version', ''))" \
        </dev/null 2>/dev/null || true)
fi
WRONG=0
if [ "$BUILD" = "0" ] && [ -n "$RUNNING" ] && [ "$RUNNING" != "${TAG#v}" ]; then WRONG=1; fi
# The panel works: the way back that a failed update.sh wrote down is out of date.
if [ "$ready" = "1" ] && [ "$WRONG" = "0" ]; then rm -f "$DIR/.update-undo"; fi

# -- 10. Maintenance ---------------------------------------------------------
# Backups and the watchdog are installed right away, not "later": later never
# comes, and a panel holding other people's secrets without backups is worse
# than no panel at all. The schedules run the scripts straight from the
# installation: updating the panel updates them too, and there is no second
# copy to go stale.
BACKUP_NEW=$BACKUP_PRE
[ -s "$DIR/secret/backup.pass" ] || BACKUP_NEW=1
# Another panel may own the usual schedule files (a second panel installed
# with --dir): its backups must not stop because this one took the names.
CRON_NAME=sekvyr
OLD_CRON_DIR="$(sed -n 's|^.* root \(/[^ ]*\)/ops/backup\.sh.*$|\1|p' /etc/cron.d/sekvyr-backup 2>/dev/null | head -n 1)"
if [ -n "$OLD_CRON_DIR" ] && [ "$OLD_CRON_DIR" != "$DIR" ] && [ -f "$OLD_CRON_DIR/.env" ]; then
    CRON_NAME="sekvyr-$(compose_name "$DIR")"
fi
if [ "$CRON" = "1" ] && [ -d /etc/cron.d ]; then
    say "Installing nightly backups and the watchdog"
    printf '17 3 * * * root %s/ops/backup.sh\n' "$DIR" > "/etc/cron.d/$CRON_NAME-backup"
    printf '*/5 * * * * root %s/ops/panel-watchdog.sh\n' "$DIR" > "/etc/cron.d/$CRON_NAME-watchdog"
    chmod 644 "/etc/cron.d/$CRON_NAME-backup" "/etc/cron.d/$CRON_NAME-watchdog"
    "$DIR/ops/backup.sh" >/dev/null 2>&1 </dev/null || true
fi
if [ "$CRON" = "1" ] && [ ! -d /etc/cron.d ]; then
    say "WARNING: there is no /etc/cron.d here, so nightly backups and the watchdog are NOT scheduled. Run $DIR/ops/backup.sh daily and $DIR/ops/panel-watchdog.sh every 5 minutes some other way"
fi
# The directory alone means nothing: Debian and Ubuntu have it without cron too.
if [ "$CRON" = "1" ] && [ -d /etc/cron.d ] && ! command -v cron >/dev/null 2>&1 &&
    ! command -v crond >/dev/null 2>&1 && ! command -v crontab >/dev/null 2>&1; then
    say "WARNING: cron is not installed here, so nightly backups and the watchdog will NOT run. Install it (apt install cron), the schedules are already in /etc/cron.d"
fi

# caddy gets the certificate after the containers are up, and without it the
# address does not open. The machine API is not behind the allow-list, and curl
# checks the certificate as a browser would. Asked through this server first: a
# hosting without hairpin NAT does not answer on its own public address.
# After the backups and the watchdog: a closed port 443 makes this wait long, and an
# installation interrupted here must already have them. Ctrl-C only ends the wait.
CERT=1
CERT_ERROR=""
if [ "$ready" = "1" ] && [ "$WRONG" = "0" ] && command -v curl >/dev/null 2>&1; then
    CERT=0
    CHECK="https://$DOMAIN/api/v1/machine/install.sh"
    say "Waiting for the certificate of $DOMAIN"
    i=0
    UNTIL=$(($(date +%s) + 120))
    trap 'i=20' INT
    while [ $i -lt 20 ] && [ "$(date +%s)" -lt "$UNTIL" ]; do
        if CERT_ERROR=$(curl -q -fsS -o /dev/null --noproxy '*' --max-time 10 \
                --resolve "$DOMAIN:443:127.0.0.1" "$CHECK" 2>&1 </dev/null) ||
            curl -q -fsS -o /dev/null --max-time 10 "$CHECK" >/dev/null 2>&1 </dev/null; then
            CERT=1
            break
        fi
        i=$((i + 1))
        sleep 3 || true
    done
    trap - INT
fi

# Passwords are printed once: the owner password on the first install that
# reaches this screen, the backup password when this run created it (a first
# run that failed before the backups would otherwise never show either). A
# repeat run (an update, a CI log) has no business showing them again, and the
# owner password may have been changed in the panel long ago.
BACKUP_PW=""
[ "$BACKUP_NEW" = "1" ] && [ -s "$DIR/secret/backup.pass" ] && BACKUP_PW=$(cat "$DIR/secret/backup.pass")

printf '\n\033[32m════════════════════════════════════════════════════════\033[0m\n'
if [ "$CERT" = "0" ]; then
    printf '  The panel is running, but \033[1mhttps://%s\033[0m does not open yet:\n' "$DOMAIN"
    printf '  %s\n' "$CERT_ERROR"
    printf '  The usual reason is that caddy has no certificate. Let'"'"'s Encrypt must reach\n'
    printf '  this server on ports 80 and 443, and the name must point here: check DNS and\n'
    printf '  the firewall of your hosting. caddy retries by itself. Why it fails:\n'
    printf '  docker compose logs --tail=20 in %s\n' "$CADDY_DIR"
elif [ "$ready" = "1" ]; then
    printf '  The panel is ready:  \033[1mhttps://%s\033[0m\n' "$DOMAIN"
else
    printf '  The containers are up, but the panel does not answer yet.\n'
    printf '  Address: https://%s   Check: docker compose logs --tail=50\n' "$DOMAIN"
fi
printf '  Login:     \033[1m%s\033[0m\n' "admin"
# The first steps are for a new panel. A rerun is an update, and advice to
# create the root key for a panel that has been running for months only confuses.
SHOW_NEXT=0
if [ "$FRESH" = "1" ] || [ -f secret/owner-unshown ]; then
    SHOW_NEXT=1
    [ -n "$ADMIN_PW" ] || ADMIN_PW=$(grep '^SEKVYR_ADMIN_PASSWORD=' .env | cut -d= -f2-)
    printf '  Password:  \033[1m%s\033[0m\n' "$ADMIN_PW"
    rm -f secret/owner-unshown
else
    printf '  Password:  as before (the initial one is SEKVYR_ADMIN_PASSWORD in %s/.env,\n' "$DIR"
    printf '             the backup password is in %s/secret/backup.pass)\n' "$DIR"
fi
if [ -n "$BACKUP_PW" ]; then
    printf '\n  Backup password (nightly encrypted dumps):\n'
    printf '  \033[1m%s\033[0m\n' "$BACKUP_PW"
    printf '  Store it where you keep the root-key shares. Without it no backup opens.\n'
fi
if [ -z "$ALLOW_IPS" ]; then
    printf '\n\033[33m  WARNING: the admin UI is open to the whole internet (empty allow-list).\n'
    printf '  For a secrets panel that is not a state to live in. Set\n'
    printf '    SEKVYR_ALLOW_IPS="your.ip" in %s/.env and run\n' "$DIR"
    printf '    docker compose up -d frontend\033[0m\n'
fi
if [ "$V6_GATEWAY" = "1" ] && ip -6 addr show scope global 2>/dev/null | grep -q inet6; then
    printf '\n\033[33m  WARNING: this server has a public IPv6 address, but the caddy network\n'
    printf '  has no IPv6. Clients coming over IPv6 reach caddy as the Docker gateway,\n'
    printf '  and the allow-list refuses them. The network already exists, so it is\n'
    printf '  recreated together with everything attached to it:\n'
    printf '    docker network inspect caddy --format "{{range .Containers}}{{.Name}} {{end}}"\n'
    printf '    (stop those stacks: docker compose down in each, %s among them)\n' "$DIR"
    printf '    docker network rm caddy && docker network create --ipv6 caddy\n'
    printf '    (and docker compose up -d in each again)\n'
    printf '  Docker before 27 also needs a subnet: --subnet fd00:cad::/64.\n'
    printf '  Or publish caddy on IPv4 only.\033[0m\n'
fi
printf '\033[32m════════════════════════════════════════════════════════\033[0m\n\n'
if [ "$SHOW_NEXT" = "0" ]; then
    [ "$ready" = "1" ] || die "the update is not finished: the panel does not answer. See docker compose logs --tail=50 backend in $DIR"
    [ "$WRONG" = "0" ] || die "the panel answers as version $RUNNING, not ${TAG#v}: something replaces its images. Compare docker compose config --images in $DIR"
    printf 'The panel is updated%s: data, keys and settings are as they were.\n' "${RUNNING:+, version $RUNNING}"
    printf 'If the vault opens with shares or a key of your own, open it in "Vault":\n'
    printf 'after a restart the panel waits sealed.\n\n'
    return 0
fi
printf 'Next, in this order:\n'
printf '  1. Log in and change the password; enable two-factor authentication.\n'
printf '  2. Open "Vault" and create the root key. Until then the panel is sealed\n'
printf '     and stores nothing: the shares are printed once and never again.\n'
printf '  3. Open "Maintenance" and set up alerts — a secrets panel should not\n'
printf '     fail quietly.\n'
printf '  4. Add your first server on the "Servers" page: it shows the one-line\n'
printf '     install command for the agent.\n\n'
}

main "$@"
