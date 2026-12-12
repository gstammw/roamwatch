#!/bin/sh
# Exercise the old Compose upgrade failure and the current relay on an isolated network.
set -eu
umask 077
cd "$(dirname "$0")/.."

work=$(mktemp -d)
project="roamwatch-relay-fixture-$$"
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
    docker network rm "$network" >/dev/null 2>&1 || true
    if [ "$build" -eq 1 ]; then
        docker image rm "$monitor_image" "$observer_image" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

FIXTURE_WEB_PASSWORD=$(od -An -N24 -tx1 /dev/urandom | tr -d '[:space:]')
FIXTURE_OBSERVER_TOKEN=$(od -An -N32 -tx1 /dev/urandom | tr -d '[:space:]')
cat > "$work/env" <<EOF
WEB_USER=smoke
WEB_PASSWORD=${FIXTURE_WEB_PASSWORD}
OBSERVER_TOKEN=${FIXTURE_OBSERVER_TOKEN}
OBSERVER_IP=192.0.2.58
OBSERVER_SYSLOG_PORT=5514
OBSERVER_DOCKER_NETWORK=$network
AP_TIMEZONE=UTC
EOF
cat > "$work/test.yaml" <<EOF
services:
  monitor:
    image: $monitor_image
    ports: !reset []
  observer:
    image: $observer_image
EOF
cat > "$work/legacy.yaml" <<'EOF'
services:
  monitor:
    environment:
      SYSLOG_MODE: direct
    volumes: !override
      - monitor-data:/data
  observer:
    volumes: !reset []
EOF

docker network create --driver bridge --internal --subnet 192.0.2.0/24 "$network" >/dev/null
if [ "$build" -eq 1 ]; then
    dc build monitor observer
fi

check() {
    dc exec -T monitor python - "$1" <<'PY'
import base64
import json
import os
import sys
import time
from urllib.error import URLError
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
print(f"PASS: observer online while the syslog relay is {expected}.")

if expected == "reachable":
    wait_for(lambda: get("/api/logs?q=compose-relay-recovered"), "the forwarded syslog message")
    print("PASS: restored Compose relay forwards TCP syslog into SQLite.")
PY
}

dc -f "$work/legacy.yaml" up -d --no-build --pull never monitor observer
check unreachable
dc up -d --no-build --pull never monitor observer
docker run --rm -i --network "$network" --entrypoint python "$monitor_image" - <<'PY'
import socket
import time

for _ in range(20):
    try:
        with socket.create_connection(("192.0.2.58", 5514), timeout=1) as peer:
            stamp = time.strftime("%b %d %H:%M:%S", time.gmtime())
            peer.sendall(f"<29>{stamp} fixture-ap roamwatch: compose-relay-recovered\n".encode())
    except OSError:
        time.sleep(1)
    else:
        break
else:
    raise SystemExit("The observer did not start listening on the management network.")
PY
check reachable
