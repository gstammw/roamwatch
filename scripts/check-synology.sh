#!/bin/sh
# Check a running Synology Compose installation using read-only requests.
set -eu
cd "$(dirname "$0")/.."

if docker compose version >/dev/null 2>&1; then
    compose() { docker compose "$@"; }
else
    compose() { docker-compose "$@"; }
fi
dc() { compose -p "${COMPOSE_PROJECT_NAME:-roamwatch}" -f compose.synology.yaml "$@"; }

check_monitor() {
    dc "$@" exec -T monitor python - <<'PY'
import base64
import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

url = "http://127.0.0.1:8080/api/status?clients=0"
try:
    with urlopen(url, timeout=5) as response:
        raise SystemExit(f"Monitor unexpectedly returned HTTP {response.status} without authentication")
except HTTPError as error:
    if error.code != 401:
        raise

credentials = f"{os.environ.get('WEB_USER', 'admin')}:{os.environ['WEB_PASSWORD']}".encode()
authorization = "Basic " + base64.b64encode(credentials).decode()
with urlopen(Request(url, headers={"Authorization": authorization}), timeout=5) as response:
    status = json.load(response)
print("Monitor HTTP authentication passed.")
snapshot = status.get("observer")
if not snapshot or snapshot["stale"]:
    raise SystemExit("Monitor has no current observer snapshot")
print("Monitor has a current observer snapshot.")
print(f"APs in monitor inventory: {len(status.get('access_points', []))}")
print(f"Syslog sources recorded: {len(status.get('aps', []))}")
PY
}

dc "$@" config --quiet
dc "$@" ps
dc "$@" exec -T observer ubus call usteer remote_info | dc "$@" exec -T observer python -c '
import json, sys
aps = json.load(sys.stdin)
if not isinstance(aps, dict) or not aps:
    raise SystemExit("usteer returned no remote radios")
print(f"Observer reports {len(aps)} remote radios.")'
check_monitor "$@"
