#!/usr/bin/env bash
# RoamWatch D6.1. Run interactively on the isolated Linux Docker host.
set +x
set -euo pipefail
umask 077
export LC_ALL=C
unset SSLKEYLOGFILE

readonly commit=41574a852b8ec23bd85bcb7c681d5542a29f27ab
readonly collector_sha=5cfe1df72f322bc6e5555fee2c173de31c50373dcf0af647869ca2144f799f26
readonly collector_path=ap-station-telemetry.sh
readonly label=io.roamwatch.d61-lab

say() { printf '%s\n' "$*"; }
fail() { printf '%s\n' "$*" >&2; exit 1; }

if [[ $# != 5 ]]; then
    fail "Aufruf: bash $0 QUELLCLONE AP_SSH_ZIEL AP_IPV4 SYSLOG_HOSTNAME LAB_IPV4"
fi
source_repo=$1
ap_ssh=$2
ap_ip=$3
ap_host=$4
lab_ip=$5

[[ $(uname -s) == Linux ]] || fail "Ein Linux-Laborhost ist erforderlich."
[[ $ap_ssh =~ ^([A-Za-z0-9._-]+@)?[A-Za-z0-9][A-Za-z0-9._-]*$ ]] ||
    fail "AP_SSH_ZIEL muss ein vorhandener SSH-Hostname oder Alias sein, optional mit Benutzer."
[[ $ap_host =~ ^[a-z0-9][a-z0-9._-]{0,62}$ ]] || fail "Ungültiger kleingeschriebener SYSLOG_HOSTNAME."
for tool in git docker openssl python3 ip ssh timeout mktemp sha256sum tar; do
    command -v "$tool" >/dev/null || fail "Erforderliches Werkzeug fehlt auf dem Laborhost: $tool."
done
if ! exec 3<>/dev/tty; then
    fail "Für das temporäre Webpasswort und die Browserprüfung ist ein Terminal erforderlich."
fi

if [[ -n ${DOCKER_CONTEXT:-} || -z ${DOCKER_HOST:-} ]]; then
    endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}' "$(docker context show)")
else
    endpoint=$DOCKER_HOST
fi
[[ $endpoint == unix://* ]] || fail "Ein lokaler Docker-Unix-Socket ist erforderlich."
security=$(docker info --format '{{json .SecurityOptions}}')
[[ $security != *rootless* ]] || fail "Für die Prüfung der AP-Quelladresse ist ein rootful Docker-Daemon erforderlich."
docker_version=$(docker version --format '{{.Server.Version}}')
[[ $docker_version =~ ^([0-9]+)\. ]] && (( 10#${BASH_REMATCH[1]} >= 28 )) ||
    fail "Für die Web-Portbindung an Host-Loopback ist Docker Engine ab 28 erforderlich."

network_choice=$(python3 - "$ap_ip" "$lab_ip" <<'PY'
import ipaddress as ip
import json
import subprocess
import sys

ap, lab = (ip.IPv4Address(value) for value in sys.argv[1:])
pools = [ip.IPv4Network(prefix) for prefix in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
if ap == lab or not all(any(addr in pool for pool in pools) for addr in (ap, lab)):
    sys.exit("AP_IPV4 und LAB_IPV4 müssen verschiedene private RFC-1918-Adressen sein.")
interfaces = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show"]))
if not any(address.get("local") == str(lab) and address.get("scope") != "host"
           for entry in interfaces for address in entry.get("addr_info", [])):
    sys.exit("LAB_IPV4 muss auf einer Laborschnittstelle des Docker-Hosts liegen.")
routes = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "show", "table", "all"]))
used = [ip.IPv4Network(route["dst"], strict=False)
        for route in routes if route.get("dst", "default") not in {"default", "0.0.0.0/0"}]
for prefix in ("172.31.0.0/16", "172.28.0.0/16", "10.253.0.0/16", "192.168.250.0/24"):
    for candidate in ip.IPv4Network(prefix).subnets(new_prefix=29):
        if ap not in candidate and lab not in candidate and not any(candidate.overlaps(route) for route in used):
            print(candidate, candidate.network_address + 2)
            sys.exit(0)
sys.exit("Kein überlappungsfreies privates /29 für die Laborbridge gefunden.")
PY
)
read -r subnet monitor_ip <<< "$network_choice"

token="rw-d61-$(openssl rand -hex 12)"
work=$(mktemp -d)
network_id=
seed_id=
monitor_id=
image_id=
volumes=()

cleanup() {
    local status=$? failed=0 volume id
    set +e
    trap - EXIT HUP INT TERM
    for id in "$monitor_id" "$seed_id"; do
        [[ -z $id ]] || docker rm -f "$id" >/dev/null || failed=1
    done
    [[ -z $network_id ]] || docker network rm "$network_id" >/dev/null || failed=1
    for volume in "${volumes[@]}"; do
        if [[ $(docker volume inspect --format "{{index .Labels \"$label\"}}" "$volume" 2>/dev/null) == "$token" ]]; then
            docker volume rm "$volume" >/dev/null || failed=1
        else
            failed=1
        fi
    done
    if [[ -z $image_id && -s $work/image-id ]]; then
        image_id=$(<"$work/image-id")
    fi
    if [[ -n $image_id ]]; then
        if [[ $(docker image inspect --format "{{index .Config.Labels \"$label\"}}" "$image_id" 2>/dev/null) == "$token" ]]; then
            docker image rm --no-prune "$image_id" >/dev/null || failed=1
        else
            failed=1
        fi
    fi
    rm -rf -- "$work" || failed=1
    if ((failed)); then
        printf 'Laborbereinigung unvollständig. Ressourcenkennung %s.\n' "$token" >&2
        ((status != 0)) || status=1
    else
        say "Temporäre Laborressourcen entfernt."
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

ssh_ap=(timeout 45 ssh -T -a -x -o BatchMode=yes -o StrictHostKeyChecking=yes
        -o UpdateHostKeys=no -o VerifyHostKeyDNS=no -o ClearAllForwardings=yes
        -o ControlMaster=no -o ControlPath=none -o ControlPersist=no -o RemoteCommand=none
        -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 "$ap_ssh")

say "Prüfe die vorhandenen Werkzeuge und die Route auf dem AP."
preflight_status=0
"${ssh_ap[@]}" "ash -s -- '$ap_ip' '$ap_host' '$lab_ip'" <<'AP_PREFLIGHT' >"$work/ap-preflight" 2>&1 || preflight_status=$?
set -eu
for tool in awk cat date grep ip jshn jsonfilter mktemp openssl rm sha256sum sleep timeout tr ubus uci uname wc; do
    command -v "$tool" >/dev/null || exit 31
done
test -r /usr/share/libubox/jshn.sh || exit 31
help=$(openssl s_client -help 2>&1 || :)
for option in -4 -bind -connect -noservername -verify_ip -verifyCAfile -verify_return_error -tls1_2 -cert -key -quiet -no_ign_eof; do
    printf '%s\n' "$help" | grep -Eq -e "^[[:space:]]+$option([[:space:]]|$)" || exit 32
done
timeout 2 true || exit 31
ip -4 addr show | awk -v wanted="$1" '$1=="inet" {split($2, a, "/"); if (a[1]==wanted) ++found} END {exit found!=1}' || exit 33
ip -4 route get "$3" from "$1" >/dev/null || exit 34
host=$(uci -q get 'system.@system[0].log_hostname' 2>/dev/null || :)
[ -n "$host" ] || host=$(uname -n)
[ "$(printf '%s' "$host" | LC_ALL=C tr '[:upper:]' '[:lower:]')" = "$2" ] || exit 35
AP_PREFLIGHT
case "$preflight_status" in
    0) ;;
    31) fail "Auf dem AP fehlt ein erforderliches vorhandenes Werkzeug." ;;
    32) fail "OpenSSL auf dem AP unterstützt eine erforderliche TLS-Option nicht." ;;
    33) fail "Die angegebene AP-IPv4 ist auf dem AP nicht eindeutig zugewiesen." ;;
    34) fail "Der AP hat ausgehend von seiner angegebenen IPv4 keine Route zur Labor-IP." ;;
    35) fail "Der ausgelesene Syslog-Hostname stimmt nicht mit dem Eingabewert überein." ;;
    *) fail "Vorhandener SSH-Zugang, gepinnter Hostkey oder ash auf dem AP nicht verfügbar (Status $preflight_status)." ;;
esac

git --no-replace-objects -C "$source_repo" cat-file -e "$commit^{commit}" ||
    fail "Der Quellclone enthält den gepinnten RoamWatch-Commit nicht."
git --no-replace-objects -C "$source_repo" show "$commit:$collector_path" > "$work/collector.sh"
printf '%s  %s\n' "$collector_sha" "$work/collector.sh" | sha256sum -c --status ||
    fail "Die SHA-256-Prüfung des gepinnten Collectors ist fehlgeschlagen."

IFS= read -r -s -p 'Temporäres Webpasswort für lab (mindestens 12 druckbare ASCII-Zeichen): ' web_password <&3
printf '\n'
[[ ${#web_password} -ge 12 && $web_password =~ ^[[:print:]]+$ ]] ||
    fail "Das temporäre Webpasswort muss mindestens 12 druckbare ASCII-Zeichen enthalten."
printf 'WEB_USER=lab\nWEB_PASSWORD=%s\n' "$web_password" > "$work/web.env"
unset web_password

mkdir "$work/tls" "$work/ap"
make_ca() {
    openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -sha256 -days 1 -subj "/CN=RoamWatch D6.1 $1 CA" \
        -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout "$work/$1-ca.key" -out "$2"
}
make_leaf() {
    local role=$1 output=$2 cn=$3 eku=$4 san=$5 ca=$6
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' \
        "$eku" "$san" > "$work/$role.ext" || return
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -subj "/CN=$cn" -keyout "$output.key" -out "$work/$role.csr" || return
    openssl x509 -req -sha256 -days 1 -in "$work/$role.csr" -CA "$ca" -CAkey "$work/$role-ca.key" \
        -set_serial "0x$(openssl rand -hex 16)" -extfile "$work/$role.ext" -out "$output.crt"
}
say "Erzeuge Einmalzertifikate und baue das Monitor-Image aus dem gepinnten Commit."
{
    make_ca server "$work/ap/server-ca.crt" &&
    make_ca ap "$work/tls/ap-ca.crt" &&
    make_leaf server "$work/tls/server" rw-lab-server serverAuth "IP:$lab_ip" "$work/ap/server-ca.crt" &&
    make_leaf ap "$work/ap/client" lab-ap clientAuth URI:urn:roamwatch:ap:lab-ap "$work/tls/ap-ca.crt" &&
    openssl verify -purpose sslserver -verify_ip "$lab_ip" -CAfile "$work/ap/server-ca.crt" "$work/tls/server.crt" &&
    openssl verify -purpose sslclient -CAfile "$work/tls/ap-ca.crt" "$work/ap/client.crt"
} >"$work/cert.log" 2>&1 || fail "Temporäre Zertifikate konnten nicht erzeugt oder geprüft werden."
rm -- "$work/server-ca.key" "$work/ap-ca.key"
fingerprint=$(openssl x509 -in "$work/ap/client.crt" -outform DER | sha256sum)
printf '{"version":1,"aps":{"lab-ap":{"hostname":"%s","ip":"%s","site":"lab","radios":{"labunused":{"bssid":"02:00:00:00:00:01","ssid":"RoamWatch lab","ess":"lab"}},"pins":[{"sha256":"%s"}],"policies":{"syslog":"secure_required","telemetry":"secure_required"}}}}\n' \
    "$ap_host" "$ap_ip" "${fingerprint%% *}" >"$work/tls/aps.json"

if ! git --no-replace-objects -C "$source_repo" archive "$commit" |
    docker build --pull --quiet --iidfile "$work/image-id" --label "$label=$token" - >"$work/build.log" 2>&1; then
    fail "Der Laborbuild aus dem gepinnten Commit ist fehlgeschlagen."
fi
image_id=$(<"$work/image-id")
[[ $image_id =~ ^sha256:[0-9a-f]{64}$ ]] || fail "Der Build lieferte keine gültige Image-ID."

network_id=$(docker network create --driver bridge --label "$label=$token" --subnet "$subnet" "$token")
for purpose in tls data audit; do
    volumes+=("$(docker volume create --label "$label=$token" "$token-$purpose")")
    [[ ${volumes[-1]} == "$token-$purpose" ]] || fail "Unerwarteter Name für ein Laborvolume."
done
seed_code=$(cat <<'PY'
import os
import sys
import tarfile
from pathlib import Path

for name in ("/data", "/audit"):
    os.chmod(name, 0o700)
    os.chown(name, 10001, 10001)
os.chmod("/tls", 0o750)
os.chown("/tls", 0, 10001)
expected = {"aps.json", "ap-ca.crt", "server.crt", "server.key"}
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
    for entry in archive:
        if entry.name not in expected or not entry.isfile() or not 0 < entry.size <= 16384:
            sys.exit("Ungültiges Labor-TLS-Archiv.")
        expected.remove(entry.name)
        path = Path("/tls") / entry.name
        with path.open("xb") as target:
            target.write(archive.extractfile(entry).read())
        path.chmod(0o640)
        os.chown(path, 0, 10001)
if expected:
    sys.exit("Unvollständiges Labor-TLS-Archiv.")
PY
)
seed_id=$(docker create -i --pull=never --name "$token-seed" --label "$label=$token" \
    --network none --read-only --user 0:0 --cap-drop ALL --cap-add CHOWN \
    --security-opt no-new-privileges \
    --mount "type=volume,source=$token-tls,target=/tls,volume-nocopy" \
    --mount "type=volume,source=$token-data,target=/data,volume-nocopy" \
    --mount "type=volume,source=$token-audit,target=/audit,volume-nocopy" \
    --entrypoint python "$image_id" -c "$seed_code")
if ! tar -C "$work/tls" -cf - aps.json ap-ca.crt server.crt server.key |
    docker start -a -i "$seed_id" >"$work/seed.log" 2>&1 ||
    [[ $(docker inspect --format '{{.State.Status}}:{{.State.ExitCode}}' "$seed_id") != exited:0 ]]; then
    fail "Die privaten Laborvolumes konnten nicht vorbereitet werden."
fi
docker rm "$seed_id" >/dev/null
seed_id=
rm -- "$work/tls/server.key"

monitor_id=$(docker create --pull=never --name "$token-monitor" --label "$label=$token" \
    --label com.centurylinklabs.watchtower.enable=false \
    --network "$network_id" --ip "$monitor_ip" --publish "$lab_ip::15514/tcp" \
    --publish "127.0.0.1::8080/tcp" \
    --cap-drop ALL --security-opt no-new-privileges --pids-limit 96 --memory 256m \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
    --env-file "$work/web.env" -e AP_TIMEZONE=UTC -e OBSERVER_CHANNEL=off \
    -e "WEB_BIND=$monitor_ip" -e SYSLOG_BIND=127.0.0.1 -e SYSLOG_ALLOWED_SOURCES=127.0.0.1/32 \
    -e AP_TLS_MODE=direct -e "AP_TLS_BIND=$monitor_ip" -e "AP_TLS_ALLOWED_SOURCES=$ap_ip/32" \
    --mount "type=volume,source=$token-tls,target=/run/roamwatch-ap-tls,readonly,volume-nocopy" \
    --mount "type=volume,source=$token-data,target=/data,volume-nocopy" \
    --mount "type=volume,source=$token-audit,target=/audit,volume-nocopy" "$image_id")
rm -- "$work/web.env"
docker start "$monitor_id" >/dev/null
published=$(docker port "$monitor_id" 15514/tcp)
[[ $published == "$lab_ip:"* && ${published##*:} =~ ^[0-9]+$ && $published == "$lab_ip:${published##*:}" ]] ||
    fail "Der TLS-Port muss ausschließlich auf der angegebenen Labor-IP veröffentlicht sein."
port=${published##*:}

verify_code=$(cat <<'PY'
import base64
import json
import os
import sqlite3
import sys
import time
import urllib.request
from contextlib import closing

from wifi import normalize_system_inventory

authorization = base64.b64encode(f"{os.environ['WEB_USER']}:{os.environ['WEB_PASSWORD']}".encode()).decode()

def api(path):
    request = urllib.request.Request("http://" + os.environ["WEB_BIND"] + ":8080" + path,
                                     headers={"Authorization": "Basic " + authorization})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=3) as response:
        return json.load(response)

def ensure(ok, check):
    if not ok:
        sys.exit(check)

def rows():
    with closing(sqlite3.connect("file:/data/monitor.sqlite3?mode=ro", uri=True)) as db:
        return db.execute("SELECT ip, hostname, received, snapshot FROM ap_system_inventory").fetchall()

if sys.argv[1] == "empty":
    ensure(api("/api/status?view=aps")["access_points"] == [], "Leere AP-API")
    ensure(api("/api/ingress") == {"enabled": True, "counters": []}, "Leerer Ingress")
    ensure(rows() == [], "Leere Inventartabelle")
    sys.exit(0)

ip, hostname = sys.argv[2:4]
sent_after = int(sys.argv[4])
wire = sys.stdin.buffer.read(16386)
ensure(0 < len(wire) <= 16385 and wire.count(b"\n") == 1 and wire.endswith(b"\n") and b"\0" not in wire,
       "Genau ein LF-Frame")
header, separator, raw = wire.decode().partition(" wifi-monitor-telemetry: ")
ensure(separator and header.startswith("<30>") and header.endswith(" " + hostname), "Syslog-Präfix")
sample = json.loads(raw)
expected = normalize_system_inventory(sample)
ensure(sample.get("kind") == "system_inventory" and expected and expected["ap_ip"] == ip
       and expected.get("boot_id"), "Collectorbericht mit Boot-ID")
expected["trust"] = "mtls"
stored = rows()
ensure(len(stored) == 1, "Genau eine SQLite-Inventarzeile")
row_ip, row_host, received, snapshot = stored[0]
ensure(row_ip == ip and row_host == hostname and sent_after <= received <= time.time(), "SQLite-Identität und Empfangszeit")
ensure(json.loads(snapshot) == expected, "Exakter normalisierter SQLite-Snapshot mit mTLS-Vertrauen")
ap = api("/api/status?view=aps")["access_points"]
ensure(len(ap) == 1 and ap[0]["ips"] == [ip] and ap[0]["name"] == hostname, "Genau ein AP in der Topologie")
ensure(ap[0]["system_inventory"] == dict(expected, received=received, fresh=True), "Frischer exakter API-Snapshot")
ensure(api("/api/ingress") == {"enabled": True, "counters": [
    {"ap_id": "lab-ap", "stream": "telemetry", "outcome": "admitted", "frames": 1}
]}, "Genau ein zugelassener Telemetrieframe")
PY
)

ready=
for attempt in {1..15}; do
    if docker exec "$monitor_id" python -c "$verify_code" empty >"$work/ready.log" 2>&1; then
        ready=yes
        break
    fi
    sleep 1
done
[[ $ready == yes ]] || fail "Labor-Monitor mit leerer Inventartabelle und aktivem TLS-Ingress ist nicht bereit."

ap_script() {
    cat <<'AP_START'
set +x
set -e
umask 077
work=$(mktemp -d /tmp/roamwatch-d61.XXXXXXXX)
cleanup_remote() {
    result=$?
    trap - EXIT HUP INT TERM
    rm -rf -- "$work" || exit 91
    exit "$result"
}
trap cleanup_remote EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$work"
AP_START
    printf "cat >collector.sh <<'RW_COLLECTOR'\n"
    cat "$work/collector.sh"
    printf 'RW_COLLECTOR\n'
    for file in server-ca.crt client.crt client.key; do
        printf "cat >%s <<'RW_PEM'\n" "$file"
        cat "$work/ap/$file"
        printf 'RW_PEM\n'
    done
    cat <<'AP_REPORT'
printf '%s  collector.sh\n' "$5" | sha256sum -c >/dev/null
awk '
    /^report_system_inventory\(\) \($/ { in_function=1 }
    in_function { print }
    in_function && /^\)$/ { found=1; exit }
    END { if (!found) exit 1 }
' collector.sh >report.sh
. /usr/share/libubox/jshn.sh
. ./report.sh
boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || :)
case "$boot_id" in *[!0-9a-f-]*) boot_id= ;; esac
stamp=$(LC_ALL=C TZ=UTC0 date '+%b %d %H:%M:%S')
if report_system_inventory "<30>$stamp $2 wifi-monitor-telemetry: " "$1" >frame; then
    [ "$(wc -l <frame)" -eq 1 ] && [ "$(wc -c <frame)" -le 16385 ] || exit 20
else
    exit 20
fi
status=0
unset SSLKEYLOGFILE
{ cat frame; sleep 6; } |
    OPENSSL_CONF=/dev/null timeout 14 openssl s_client -4 -bind "$1:0" -connect "$3:$4" -noservername \
        -verify_ip "$3" -verifyCAfile server-ca.crt -verify_return_error -tls1_2 \
        -cert client.crt -key client.key -quiet -no_ign_eof >tls.out 2>tls.err || status=$?
cat frame
[ "$status" -eq 0 ] || exit 21
AP_REPORT
}

say "Sende genau einen System-Inventarbericht über direktes mTLS."
sent_after=$(date +%s)
ap_status=0
ap_script | "${ssh_ap[@]}" "ash -s -- '$ap_ip' '$ap_host' '$lab_ip' '$port' '$collector_sha'" \
    >"$work/frame" 2>"$work/ap-send.log" || ap_status=$?
if ((ap_status != 0 && ap_status != 21)); then
    fail "Einmaliger AP-Versuch fehlgeschlagen (Status $ap_status)."
fi
if ! docker exec -i "$monitor_id" python -c "$verify_code" report "$ap_ip" "$ap_host" "$sent_after" \
    <"$work/frame" >"$work/verify.log" 2>&1; then
    fail "Kein vollständiger Nachweis für genau einen mTLS-Bericht in Ingress, SQLite und Status-API (AP-Status $ap_status)."
fi
say "Ingress, SQLite und Status-API bestätigen genau einen frischen und authentifizierten AP-Bericht."
if ((ap_status == 21)); then
    say "Der TLS-Client meldete einen Fehler. Die serverseitige Aufnahme ist bestätigt."
fi

published_web=$(docker port "$monitor_id" 8080/tcp)
browser_port=${published_web##*:}
[[ $published_web == "127.0.0.1:$browser_port" && $browser_port =~ ^[0-9]+$ ]] ||
    fail "Der Browser-Port muss ausschließlich auf Host-Loopback veröffentlicht sein."
if ! python3 - "$browser_port" <<'PY'
import http.client
import sys

with_connection = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=5)
try:
    with_connection.request("GET", "/")
    response = with_connection.getresponse()
    if response.status != 401 or not response.getheader("WWW-Authenticate", "").startswith("Basic "):
        sys.exit("Der Browserzugang hat die erwartete Basic-Authentifizierung nicht angefordert.")
finally:
    with_connection.close()
PY
then
    fail "Browserzugang vom Laborhost aus nicht erreichbar."
fi
say "Browserprüfung unter http://127.0.0.1:$browser_port auf dem Laborhost, Benutzer lab."
say "Bei SSH-Zugriff kann dieser Host-Port auf einen lokalen Loopback-Port weitergeleitet werden."
say "Öffne Access points > System inventory. Prüfe Modell, Firmware, Empfangszeit, Uptime und Authenticated AP report."
IFS= read -r -p 'Beides im Browser gesehen? Bitte mit ja bestätigen. ' confirmed <&3
[[ $confirmed == ja ]] || fail "Browserprüfung nicht bestätigt."
say "Browserprüfung bestätigt."
