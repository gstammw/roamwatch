#!/bin/sh
# Build and smoke-test RoamWatch on the selected Docker host.
set -eu
cd "${1:-$(dirname "$0")/..}"

prefix="roamwatch-smoke-$(date +%Y%m%d%H%M%S)-$$"
monitor="$prefix-monitor"
observer="$prefix-observer"
monitor_image="$monitor:local"
observer_image="$observer:local"

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        for container in "$monitor" "$observer"; do
            if docker container inspect "$container" >/dev/null 2>&1; then
                docker logs --tail 30 "$container" >&2 || true
            fi
        done
    fi
    docker rm -f "$observer" "$monitor" >/dev/null 2>&1 || true
    docker volume rm "$prefix-relay" >/dev/null 2>&1 || true
    docker network rm "$prefix" >/dev/null 2>&1 || true
    docker image rm "$observer_image" "$monitor_image" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

password=$(od -An -N32 -tx1 /dev/urandom | tr -d '[:space:]')
token=$(od -An -N32 -tx1 /dev/urandom | tr -d '[:space:]')
test "${#password}" -eq 64
test "${#token}" -eq 64

if [ -z "${DOCKER_BUILDKIT:-}" ]; then
    if docker buildx version >/dev/null 2>&1; then
        DOCKER_BUILDKIT=1
    else
        DOCKER_BUILDKIT=0
        printf '%s\n' 'Buildx unavailable. Using the classic Docker builder.'
    fi
fi
export DOCKER_BUILDKIT
docker build --tag "$monitor_image" .
docker build --file Dockerfile.observer --tag "$observer_image" .
docker network create --driver bridge --internal "$prefix" >/dev/null
docker run --detach --init --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 192 --memory 512m --volume "$prefix-relay:/run/roamwatch-relay" \
    --name "$monitor" --network "$prefix" --network-alias monitor \
    --env WEB_USER=smoke --env "WEB_PASSWORD=$password" --env "OBSERVER_TOKEN=$token" \
    --env SYSLOG_MODE=relay --env AP_TIMEZONE=UTC "$monitor_image" >/dev/null
docker run --detach --init --cap-drop ALL --security-opt no-new-privileges --group-add 10001 \
    --pids-limit 176 --memory 256m --volume "$prefix-relay:/run/roamwatch-relay:ro" \
    --name "$observer" --network "$prefix" --network-alias observer \
    --env "OBSERVER_TOKEN=$token" --env USTEER_INTERFACE=auto --env OBSERVER_SYSLOG_PORT=5514 \
    --env OBSERVER_SYSLOG_ALLOWED_SOURCES="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$monitor")" \
    --entrypoint sh "$observer_image" -ec '
        OBSERVER_IP=$(python -c "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((\"monitor\", 5514)); print(s.getsockname()[0])")
        export OBSERVER_IP
        exec python /app/observer.py
    ' >/dev/null

docker exec -i "$monitor" python - <<'PY'
import base64
import json
import os
import socket
import time
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

credentials = f"{os.environ['WEB_USER']}:{os.environ['WEB_PASSWORD']}".encode()
authorization = "Basic " + base64.b64encode(credentials).decode()
opener = build_opener(ProxyHandler({}))
origin = "http://127.0.0.1:8080"


def get(path):
    request = Request(origin + path, headers={"Authorization": authorization})
    with opener.open(request, timeout=3) as response:
        return json.load(response)


def wait_for(check, description):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except HTTPError:
            raise
        except OSError:
            pass
        time.sleep(1)
    raise SystemExit(f"Timed out waiting for {description}")


def fresh_snapshot():
    snapshot = get("/api/status?clients=0").get("observer")
    return snapshot is not None and not snapshot["stale"]


wait_for(fresh_snapshot, "a fresh usteer observer snapshot")
try:
    with opener.open(origin + "/api/status?clients=0", timeout=3) as response:
        raise SystemExit(f"Expected HTTP 401 without credentials, received {response.status}")
except HTTPError as error:
    if error.code != 401:
        raise
print("PASS: Monitor authentication and fresh usteer observer snapshot")

marker = "isolated-synology-syslog-test"
timestamp = time.strftime("%b %d %H:%M:%S", time.gmtime())
with socket.create_connection(("observer", 5514), timeout=5) as relay:
    relay.sendall(f"<13>{timestamp} smoke-ap roamwatch: {marker}\n".encode())
wait_for(lambda: get(f"/api/logs?q={marker}"), "the test message via the observer syslog relay")
print("PASS: TCP syslog through the observer relay into the monitor database")
try:
    with socket.create_connection(("monitor", 5514), timeout=3):
        raise SystemExit("Direct TCP syslog must be disabled in relay mode")
except ConnectionRefusedError:
    print("PASS: Monitor has no direct TCP syslog listener in relay mode")
PY

docker exec -i "$observer" python - <<'PY'
import socket
with socket.create_connection(("observer", 5514), timeout=3) as sock:
    try:
        assert sock.recv(1) == b"", "Observer accepted an out-of-scope peer"
    except ConnectionResetError:
        pass
print("PASS: Observer rejects an out-of-scope peer")
PY

docker exec "$observer" ubus call usteer remote_info >/dev/null
printf '%s\n' 'PASS: ubus responds inside the observer container'
