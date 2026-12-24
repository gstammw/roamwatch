#!/bin/sh
# Exercise the old Compose upgrade failure and the current relay on an isolated network.
set -eu
umask 077
cd "$(dirname "$0")/.."

# Do not let an exported deployment setting select a real network or bind mount.
unset AP_TLS_BIND AP_TLS_PORT AP_TLS_ALLOWED_SOURCES OBSERVER_TLS_ALLOWED_SOURCES OBSERVER_TLS_PORT TLS_MAX_CONNECTIONS ROAMWATCH_AP_TLS_DIR
unset OBSERVER_ID OBSERVER_CHANNEL ROAMWATCH_CHANNEL_KEYS OBSERVER_ACTIONS TELEMETRY_COLLECTOR_IP TELEMETRY_COLLECTOR_PORT
unset OBSERVER_IP OBSERVER_DOCKER_NETWORK OBSERVER_INTERFACE OBSERVER_SYSLOG_PORT \
    OBSERVER_SYSLOG_ALLOWED_SOURCES SYSLOG_ALLOWED_SOURCES SYSLOG_MAX_CONNECTIONS \
    WEB_USER WEB_PASSWORD OBSERVER_TOKEN USTEER_IPV6 ROAMWATCH_CONFIG_DIR \
    ROAMWATCH_DEPLOY_SSH_DIR ROAMWATCH_OBSERVER_SSH_DIR OBSERVER_MEMORY_LIMIT OBSERVER_PIDS_LIMIT \
    MONITOR_WEB_BIND MONITOR_SYSLOG_BIND MONITOR_WEB_PORT MONITOR_SYSLOG_PORT \
    MONITOR_LAN_IP MONITOR_WEB_LAN_IP MONITOR_SYSLOG_LAN_IP \
    OBSERVER_INTERVAL OBSERVER_STALE_SECONDS TELEMETRY_INTERVAL MONITOR_CONTAINER_IP \
    MONITOR_DOCKER_NETWORK ROAMWATCH_PROXY_NETWORK ROAMWATCH_HTTPS_BIND_IP
work=$(mktemp -d)
mkdir "$work/tls" "$work/config" "$work/empty-ssh"
chmod 755 "$work/config"
project="roamwatch-relay-fixture-$(od -An -N8 -tx1 /dev/urandom | tr -d '[:space:]')"
network="$project-management"
monitor_image=${ROAMWATCH_TEST_MONITOR_IMAGE:-"$project-monitor:local"}
observer_image=${ROAMWATCH_TEST_OBSERVER_IMAGE:-"$project-observer:local"}
build=0
if [ -z "${ROAMWATCH_TEST_MONITOR_IMAGE:-}" ] && [ -z "${ROAMWATCH_TEST_OBSERVER_IMAGE:-}" ]; then
    build=1
fi

dc() {
    docker compose -p "$project" --env-file "$work/env" -f compose.yaml -f compose.observer.yaml \
        -f "$work/test.yaml" "$@"
}
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        dc logs --tail 20 >&2 || true
    fi
    dc down -v >/dev/null 2>&1 || true
    docker volume rm "$project-keys" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    if [ "$build" -eq 1 ]; then
        docker image rm "$monitor_image" "$observer_image" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

FIXTURE_WEB_PASSWORD=$(od -An -N24 -tx1 /dev/urandom | tr -d '[:space:]')
cat > "$work/env" <<EOF
WEB_USER=smoke
WEB_PASSWORD=${FIXTURE_WEB_PASSWORD}
OBSERVER_ID=fixture
ROAMWATCH_AP_TLS_DIR=$work/tls
AP_TLS_BIND=198.51.100.20
AP_TLS_ALLOWED_SOURCES=192.0.2.10
OBSERVER_TLS_ALLOWED_SOURCES=192.0.2.10
ROAMWATCH_CHANNEL_KEYS=$project-keys
OBSERVER_IP=192.0.2.58
OBSERVER_SYSLOG_PORT=5514
OBSERVER_DOCKER_NETWORK=$network
AP_TIMEZONE=UTC
ROAMWATCH_CONFIG_DIR=$work/config
ROAMWATCH_OBSERVER_SSH_DIR=$work/empty-ssh
MONITOR_CONTAINER_IP=198.51.100.20
MONITOR_DOCKER_NETWORK=$project-lan
ROAMWATCH_PROXY_NETWORK=$project-proxy
ROAMWATCH_HTTPS_BIND_IP=127.0.0.1
USTEER_IPV6=${ROAMWATCH_TEST_IPV6:-0}
EOF
cat > "$work/test.yaml" <<EOF
services:
  monitor:
    image: $monitor_image
    ports: !reset []
  observer:
    image: $observer_image
networks:
  backend:
    internal: true
EOF
cat > "$work/legacy.yaml" <<'EOF'
services:
  monitor:
    environment:
      SYSLOG_MODE: direct
    volumes: !override
      - monitor-data:/data
      - observer-channel:/run/roamwatch-channel
      - observer-keys:/run/roamwatch-keys:ro
  observer:
    volumes: !override
      - observer-channel:/run/roamwatch-channel:ro
      - observer-keys:/run/roamwatch-keys:ro
EOF

# Render each combination with synthetic inputs. Only the isolated profile is started.
validate() {
    python3 tests/check_observer_model.py "$monitor_image" "$observer_image" "$1"
}
for profile in "compose.yaml compose.observer.yaml" "compose.synology.yaml"; do
    for extra in "" "compose.proxy-network.yaml compose.proxy-private.yaml" \
            "compose.proxy-network.yaml compose.proxy-direct.yaml" "compose.https.yaml" "compose.lan.yaml"; do
        if [ "$profile" = compose.synology.yaml ] && [ "$extra" = compose.lan.yaml ]; then
            continue
        fi
        set -- -p "$project" --env-file "$work/env"
        for file in $profile $extra; do set -- "$@" -f "$file"; done
        for tls in compose.ingress-relay.yaml compose.ingress-direct.yaml; do
            docker compose "$@" -f "$tls" -f "$work/test.yaml" config --format json | validate base
            docker compose "$@" -f compose.deploy.yaml -f "$tls" -f "$work/test.yaml" config --format json | validate deploy
        done
        docker compose "$@" -f "$work/test.yaml" config --format json | validate base
        docker compose "$@" -f compose.deploy.yaml -f "$work/test.yaml" config --format json | validate deploy
    done
done
# A late override must fail specifically on the candidate tags, before any pull or start.
printf 'services:\n  observer:\n    image: fixture-observer:old\n' > "$work/old.yaml"
if dc -f "$work/old.yaml" config --format json | validate base 2>"$work/error"; then
    echo "Old observer image passed candidate validation" >&2
    exit 1
fi
grep -qx 'unexpected image selection' "$work/error"

set -- --driver bridge --internal --subnet 192.0.2.0/24
if [ "${ROAMWATCH_TEST_IPV6:-0}" = 1 ]; then
    set -- "$@" --ipv6 --subnet 2001:db8:37::/64
fi
docker network create "$@" "$network" >/dev/null
if [ "$build" -eq 1 ]; then
    dc build monitor observer
fi

monitor_id=$(docker image inspect -f '{{.Id}}' "$monitor_image")
observer_id=$(docker image inspect -f '{{.Id}}' "$observer_image")
docker volume create "$project-keys" >/dev/null
manage_key() {
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
        --volume "$project-keys:/run/roamwatch-keys" --entrypoint python "$monitor_id" /app/observer_channel.py "$@"
}
manage_key init
verify_candidate() {
    for service in monitor observer; do
        expected_id=$monitor_id
        if [ "$service" = observer ]; then expected_id=$observer_id; fi
        actual_id=$(docker inspect -f '{{.Image}}' "$(dc ps -q "$service")")
        if [ "$actual_id" != "$expected_id" ]; then
            echo "Unexpected running $service image" >&2
            exit 1
        fi
    done
    dc exec -T observer python - < tests/observer-runtime.py
}

# Obscure the packaged ACL in a one-shot, networkless container.
if docker run --rm --init --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --group-add 10001 \
    --tmpfs /run/ubus:rw,nosuid,nodev,noexec,uid=10003,gid=10003,mode=0700,size=1m \
    --tmpfs /etc/roamwatch/ubus-acl.d:ro,nosuid,nodev,noexec,size=1m \
    --env OBSERVER_ID=fixture --env OBSERVER_CHANNEL=unix --entrypoint python "$observer_id" \
    -c 'import signal, observer; signal.alarm(15); observer.main()' >"$work/no-acl" 2>&1; then
    echo "Observer started without an ACL" >&2
    exit 1
fi
grep -Fq "check the observer ACL" "$work/no-acl" || { cat "$work/no-acl" >&2; exit 1; }

check() {
    dc exec -T monitor python - "$1" "${2:-}" <<'PY'
import base64
import json
import os
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

expected = sys.argv[1]
credentials = f"{os.environ['WEB_USER']}:{os.environ['WEB_PASSWORD']}".encode()
headers = {"Authorization": "Basic " + base64.b64encode(credentials).decode()}
opener = build_opener(ProxyHandler({}))


def get(path):
    with opener.open(Request("http://127.0.0.1:8080" + path, headers=headers), timeout=3) as response:
        return json.load(response)


def wait_for(check, description):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except URLError:
            pass
        time.sleep(1)
    raise SystemExit(f"Timed out waiting for {description}")


mode = "relay" if expected == "reachable" else "direct"
health = {"observer": "online", "syslog_mode": mode, "syslog_relay": expected}
wait_for(lambda: get("/api/status?clients=0").get("health") == health, health)
assert get("/api/status?view=aps")["health"] == health
assert get("/api/deployments")["health"] == health
try:
    opener.open(Request("http://127.0.0.1:8080/api/observer", data=b"{}", headers=headers), timeout=3)
except HTTPError as exc:
    assert exc.code == 404
else:
    raise SystemExit("Unexpected HTTP observer endpoint")
print(f"PASS: observer online while the syslog relay is {expected}.")

if sys.argv[2]:
    wait_for(lambda: get("/api/logs?q=" + sys.argv[2]), "the forwarded syslog message")
    print("PASS: restored Compose relay forwards TCP syslog into SQLite.")
PY
}

dc -f "$work/legacy.yaml" up -d --no-build --pull never monitor observer
check unreachable
dc up -d --no-build --pull never monitor observer
send_marker() {
    docker run --rm -i --network "$network" --entrypoint python "$monitor_id" - "$1" <<'PY'
import socket
import sys
import time

for _ in range(20):
    try:
        with socket.create_connection(("192.0.2.58", 5514), timeout=1) as peer:
            stamp = time.strftime("%b %d %H:%M:%S", time.gmtime())
            peer.sendall(f"<29>{stamp} fixture-ap roamwatch: {sys.argv[1]}\n".encode())
    except OSError:
        time.sleep(1)
    else:
        break
else:
    raise SystemExit("The observer did not start listening on the management network.")
PY
}

check reachable
verify_candidate
send_marker compose-relay-recovered
check reachable compose-relay-recovered

# Force a new handshake and require a sample newer than the key switch.
manage_key rotate --overlap 60
manage_key revoke-old
dc exec -T monitor python - <<'PY'
import time
import monitor
start = time.time()
for _ in range(40):
    with monitor.database() as conn:
        row = conn.execute("SELECT received FROM observer WHERE id=1").fetchone()
    if row and row[0] > start:
        break
    time.sleep(1)
else:
    raise SystemExit("No fresh authenticated sample after key rotation")
PY

observer_before=$(dc ps -q observer)
started_before=$(docker inspect -f '{{.State.StartedAt}}' "$observer_before")
dc restart monitor
check reachable
verify_candidate
test "$(dc ps -q observer)" = "$observer_before"
test "$(docker inspect -f '{{.State.StartedAt}}' "$observer_before")" = "$started_before"
send_marker compose-relay-after-restart
check reachable compose-relay-after-restart

# Exercise UID 10003 with the deploy overlay and no usable private keys.
dc -f compose.deploy.yaml up -d --no-build --pull never monitor observer
check reachable
verify_candidate
send_marker compose-relay-deploy
check reachable compose-relay-deploy
