#!/usr/bin/env bash
# One-command Docker installation of AI-ITMonitor on a fresh Ubuntu / Debian VM.
#
#     sudo bash scripts/docker_setup.sh
#
# What it does, in order (every step is safe to run again):
#   1. installs Docker Engine + Compose from Docker's own apt repository (skipped if already there)
#   2. points ALL Docker data (images, containers, volumes, build cache) to $APPDATA/docker
#   3. copies this project to $APPDATA/ai-itmonitor (unless it is already running from there)
#   4. creates backend/.env with a generated SECRET_KEY and database password (mode 600)
#   5. creates a private CA + server certificate for this VM's IP (HTTPS)
#   6. builds and starts postgres, backend, frontend (nginx) and ollama
#   7. creates the first administrator and stores its password in $APP_DIR/admin.pw (mode 600)
#
# Settings (environment variables, all optional):
#   APPDATA=/appdata       where everything lives
#   SERVER_IP=<ip>         the address browsers and agents will use (default: this VM's main address)
#   BACKEND_PUBLISH=0.0.0.0:8000   also expose the API port directly (default: only through nginx 80/443)
#   ALLOW_LOW_DISK=1       continue although less than 15 GB are free under $APPDATA
#   DRY_RUN=1              only show the locations and the plan, change nothing
set -euo pipefail

APPDATA="${APPDATA:-/appdata}"
APP_DIR="$APPDATA/ai-itmonitor"
DOCKER_ROOT="$APPDATA/docker"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DRY_RUN="${DRY_RUN:-0}"
MIN_FREE_GB=15

say() { printf '\n==> %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

detect_ip() {
    local ip
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") {print $(i + 1); exit}}')"
    [ -n "$ip" ] || ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    printf '%s' "$ip"
}
SERVER_IP="${SERVER_IP:-$(detect_ip)}"

show_locations() {
    cat <<EOF

 Where everything goes
 ---------------------------------------------------------------------------
  Project (code, compose file)  $APP_DIR
  Settings + secrets            $APP_DIR/backend/.env              (mode 600)
  First admin password          $APP_DIR/admin.pw                  (mode 600)
  HTTPS certificates            $APP_DIR/certs/  (ca/ca.crt = import this in browsers)
  Docker data root              $DOCKER_ROOT   (images, containers, build cache)
  Database (postgres volume)    $DOCKER_ROOT/volumes/ai-itmonitor_pgdata/_data
  App data (volume)             $DOCKER_ROOT/volumes/ai-itmonitor_appdata/_data
  AI model files (ollama)       $DOCKER_ROOT/volumes/ai-itmonitor_ollama_data/_data
  Docker daemon settings        /etc/docker/daemon.json
  Server address used           ${SERVER_IP:-<not detected: set SERVER_IP=...>}
 ---------------------------------------------------------------------------
EOF
}

show_locations
if [ "$DRY_RUN" = "1" ]; then
    echo "DRY_RUN=1: nothing was changed."
    exit 0
fi

[ "$(id -u)" -eq 0 ] || die "run as root:  sudo bash $0"
[ -n "$SERVER_IP" ] || die "could not detect this VM's IP address; run again with SERVER_IP=<address>"
[ -r /etc/os-release ] || die "cannot identify the operating system"
. /etc/os-release
case "$ID" in ubuntu | debian) ;; *) die "only Ubuntu and Debian are supported by this script (found: $ID)" ;; esac

# ---- disk space under $APPDATA ------------------------------------------------------------------
probe="$APPDATA"
while [ ! -d "$probe" ]; do probe="$(dirname "$probe")"; done
free_gb="$(df -BG --output=avail "$probe" | tail -1 | tr -dc '0-9')"
echo "Free space under $probe: ${free_gb} GB"
if [ "$free_gb" -lt "$MIN_FREE_GB" ] && [ "${ALLOW_LOW_DISK:-0}" != "1" ]; then
    die "less than ${MIN_FREE_GB} GB free for $APPDATA. Give it more space, or run again with ALLOW_LOW_DISK=1."
fi
mkdir -p "$APPDATA"

# ---- 1. base packages ------------------------------------------------------------------------------
say "1/7 Base packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y ca-certificates curl gnupg openssl python3 iproute2

# ---- 2. Docker daemon settings (written BEFORE Docker is installed, so nothing lands in /var/lib/docker) ----
say "2/7 Docker data location -> $DOCKER_ROOT"
mkdir -p /etc/docker "$DOCKER_ROOT"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    current_root="$(docker info --format '{{.DockerRootDir}}')"
    if [ "$current_root" != "$DOCKER_ROOT" ] && { [ -n "$(docker ps -aq)" ] || [ -n "$(docker images -q)" ]; }; then
        die "Docker is already in use and stores its data in $current_root. Moving existing containers is not done by this script (it is meant for a fresh VM)."
    fi
fi
python3 - "$DOCKER_ROOT" <<'PY'
import json, os, sys
root = sys.argv[1]
path = "/etc/docker/daemon.json"
conf = {}
if os.path.exists(path) and os.path.getsize(path):
    with open(path) as fh:
        conf = json.load(fh)
conf["data-root"] = root
# Keep the classic image store: with Docker 29's containerd image store the images would go to /var/lib/containerd.
conf.setdefault("features", {})["containerd-snapshotter"] = False
conf.setdefault("log-driver", "json-file")
conf.setdefault("log-opts", {"max-size": "10m", "max-file": "5"})
with open(path, "w") as fh:
    json.dump(conf, fh, indent=2)
    fh.write("\n")
PY

# ---- Docker Engine ------------------------------------------------------------------------------
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    echo "Docker is already installed: $(docker --version)"
else
    say "Installing Docker Engine from download.docker.com"
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$ID ${VERSION_CODENAME} stable" \
        > /etc/apt/sources.list.d/docker.list
    apt-get update -y
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
systemctl enable docker >/dev/null 2>&1 || true
systemctl restart docker
for _ in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 1; done
docker info >/dev/null 2>&1 || die "the Docker service did not start (see: journalctl -u docker)"

actual_root="$(docker info --format '{{.DockerRootDir}}')"
actual_driver="$(docker info --format '{{.Driver}}')"
[ "$actual_root" = "$DOCKER_ROOT" ] || die "Docker uses $actual_root instead of $DOCKER_ROOT (check /etc/docker/daemon.json)"
echo "Docker root: $actual_root   storage driver: $actual_driver"
if [ "$actual_driver" != "overlay2" ]; then
    echo "NOTE: storage driver is '$actual_driver', so image layers may be kept by containerd under /var/lib/containerd"
    echo "      (container volumes still go to $DOCKER_ROOT/volumes)."
fi

# ---- 3. project files ------------------------------------------------------------------------------
say "3/7 Project -> $APP_DIR"
if [ "$SRC_DIR" = "$APP_DIR" ]; then
    echo "Already running from $APP_DIR"
elif [ -f "$APP_DIR/docker-compose.yml" ]; then
    echo "$APP_DIR already contains a project; using it as it is (not overwritten)."
else
    mkdir -p "$APP_DIR"
    cp -a "$SRC_DIR/." "$APP_DIR/"
    echo "Copied from $SRC_DIR"
fi
cd "$APP_DIR"

# ---- 4. settings ----------------------------------------------------------------------------------
say "4/7 Settings (backend/.env)"
if [ -f backend/.env ]; then
    echo "backend/.env already exists; kept."
else
    python3 scripts/init_env.py
    python3 - <<'PY'
import secrets
path = "backend/.env"
lines = []
with open(path) as fh:
    for line in fh.read().splitlines():
        if line.startswith("POSTGRES_PASSWORD="):
            line = 'POSTGRES_PASSWORD="%s"' % secrets.token_urlsafe(24)
        lines.append(line)
with open(path, "w") as fh:   # same file, so the 600 permission set by init_env.py stays
    fh.write("\n".join(lines) + "\n")
PY
    echo "Created backend/.env with a generated SECRET_KEY and database password."
fi

# ---- 5. HTTPS certificates ------------------------------------------------------------------------------
say "5/7 HTTPS certificates for $SERVER_IP"
SERVER_IP="$SERVER_IP" sh scripts/setup_tls.sh

# ---- 6. build and start ------------------------------------------------------------------------------
say "6/7 Building and starting the containers (the first build takes several minutes)"
export BACKEND_PUBLISH="${BACKEND_PUBLISH:-127.0.0.1:8000}"
docker compose --env-file backend/.env up -d --build

echo "Waiting for the API ..."
ready=0
for _ in $(seq 1 60); do
    if curl -fsS -o /dev/null --max-time 4 http://127.0.0.1:8000/; then ready=1; break; fi
    sleep 5
done
[ "$ready" = "1" ] || die "the API did not answer within 5 minutes. See: cd $APP_DIR && docker compose --env-file backend/.env logs backend"

# ---- 7. first administrator ------------------------------------------------------------------------------
say "7/7 First administrator"
if [ -f admin.pw ]; then
    echo "admin.pw exists, so an administrator was already created; left unchanged."
else
    admin_pw="$(python3 -c 'import secrets; print(secrets.token_urlsafe(15))')"
    docker compose --env-file backend/.env exec -T -e ADMIN_PASSWORD="$admin_pw" -e SEED_OPERATOR=0 \
        backend python scripts/seed_users.py
    ( umask 077; printf '%s\n' "$admin_pw" > admin.pw )
fi

show_locations
cat <<EOF

 Ready
 ---------------------------------------------------------------------------
  Dashboard        https://$SERVER_IP/        (also http://$SERVER_IP:5173)
  Login            admin@ai-itmonitor.local
  Password         cat $APP_DIR/admin.pw
                   (you are asked to choose your own password at the first login)
  Browser warning  the certificate comes from a private CA: import $APP_DIR/certs/ca/ca.crt
                   as a trusted root, or accept the warning once.
  Firewall         open TCP 80 and 443 (and 5173 if you use it) towards the network.

 Daily use (run inside $APP_DIR)
  docker compose --env-file backend/.env ps
  docker compose --env-file backend/.env logs -f backend
  docker compose --env-file backend/.env restart
  docker compose --env-file backend/.env down          # stop (data stays in $DOCKER_ROOT/volumes)
  du -sh $DOCKER_ROOT                                   # how much space Docker uses
 ---------------------------------------------------------------------------
EOF
