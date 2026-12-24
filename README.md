# RoamWatch for OpenWrt

RoamWatch is a self-hosted dashboard for OpenWrt access points. It collects TCP syslog in SQLite, follows live associations through usteer, and lets you request an 802.11v transition to a recently observed radio.

- Filter live clients by access point and SSID. See signal, frequency, channel, and a client's roaming history from the same dashboard.
- Inspect hostapd events and distinguish logged Fast Transition events from other authentication events. The statistics tab summarizes BSS switches and FT connections.
- Optionally install an AP telemetry agent for link rates, throughput, channel width, and negotiated Wi-Fi security.
- Optionally use FRITZ!Box TR-064 to resolve hostnames and IP addresses. Last-known identities are labeled in the UI.

## Screenshots

These views were captured from RoamWatch using anonymized example data.

![Live clients with Wi-Fi security, link rates, throughput, signal and a roaming shortcut](docs/screenshots/live-clients.png)

<details>
<summary>Roaming and logs, station details, access points, statistics, and AP telemetry</summary>

![Roaming and logs filtered to a smartphone with Fast Transition and SAE events](docs/screenshots/roaming-and-logs.png)

![Station details showing nearby roaming targets with channels, channel widths and signal](docs/screenshots/station-details.png)

![Access point radios grouped by AP with SSIDs, channels and channel widths](docs/screenshots/access-points.png)

![Roaming and Fast Transition statistics grouped by client and SSID](docs/screenshots/statistics.png)

![AP telemetry with agent versions, last reports and FRITZ!Box TR-064 status](docs/screenshots/ap-telemetry.png)

</details>

## Requirements

- Linux with Docker Engine and Docker Compose 2.36 or newer.
- OpenWrt access points that can reach the TCP syslog receiver. Live clients can come from the AP telemetry agent or the usteer observer. Roaming candidates require usteer on the APs and an observer on the same Layer 2 network.
- For AP enrollment and on-demand actions, Python 3 and an OpenSSH client on the Docker host, plus SSH access to the enrolled APs.

## 1. Start the monitor and collect syslog

Download the source archive and its SHA-256 file from [Releases](https://github.com/gstammw/roamwatch/releases). Verify both files with `sha256sum -c` using the downloaded checksum file. Extract the archive and open its project directory before running the commands below. Docker Compose builds the services locally from the unpacked files.

```sh
cp .env.example .env
chmod 600 .env
chmod 755 config
openssl rand -hex 24
```

Set `WEB_PASSWORD` in `.env` to the generated value. Web and syslog host ports default to loopback. For direct AP syslog, set `MONITOR_SYSLOG_LAN_IP` to the Docker host's AP-facing address and `SYSLOG_ALLOWED_SOURCES` to the AP addresses or tightly scoped IPv4 CIDRs. Use the same receiver address in the OpenWrt commands below. The monitor runs as UID 10001 and needs read access to the mounted configuration.

```sh
docker compose up -d --build
```

For a local test, open `http://127.0.0.1:8080` on the Docker host with the default binding. For regular browser access, put the dashboard behind an HTTPS reverse proxy such as Traefik or Caddy and keep port 8080 private. Sign in with `WEB_USER` and `WEB_PASSWORD` through the HTTPS URL. [Reverse proxy setup](docs/https.md) · [Browser access profiles and command audit](docs/browser-access.md)

Run on each AP with the actual receiver address and TCP port. The addresses in this guide are reserved for documentation.

```sh
collector=192.0.2.10
port=5514
uci set system.@system[0].log_ip="$collector"
uci set system.@system[0].log_port="$port"
uci set system.@system[0].log_proto='tcp'
uci set system.@system[0].log_remote='1'
uci commit system
/etc/init.d/log restart
logger -t wifi-monitor 'Syslog test'
```

Search for `Syslog test` under **Roaming and logs → All logs**. Logs are stored in the `monitor-data` volume. `RETENTION_DAYS` applies to receipt or import time. Cleanup runs at startup and every five minutes, with shorter intervals while draining expired logs. See [retention, upgrades and recovery](docs/operations.md).

## 2. Add the usteer observer

**Development build.** Use the [identity setup](docs/observer-ssh.md#select-the-observer-identity) before deployment. The observer defaults to UID/GID 10003 with a private ubus ACL. The deployment overlay requires a separate SSH runtime generation. Keep deployments on the previous validated release until the [SSH migration and runtime checks](docs/operations.md#non-root-observer-candidate) pass.

The observer listens on the APs' usteer network. Set up usteer on each AP. Use `apk add usteer` on OpenWrt 25.12 or `opkg install usteer` on releases that use opkg. Check `uci show usteer` first on an existing installation. A basic IPv4 configuration for a flat LAN is shown below.

```sh
uci set usteer.@usteer[-1].network='lan'
uci set usteer.@usteer[-1].local_mode='0'
uci set usteer.@usteer[-1].ipv6='0'
uci commit usteer
/etc/init.d/usteer enable
/etc/init.d/usteer restart
```

For a separate management VLAN, set `network` to its logical OpenWrt interface name. For IPv6 multicast, set `ipv6='1'` on the APs and `USTEER_IPV6=1` in `.env`.

Create or reuse a Docker network on that Layer 2 segment. The following macvlan example assumes the APs use the host's untagged LAN through `eth0`. Substitute your network, gateway, and a reserved address pool.

```sh
docker network create --driver macvlan \
  --subnet 192.0.2.0/24 --gateway 192.0.2.1 \
  --ip-range 192.0.2.192/28 --opt parent=eth0 wlan-observer
```

For VLAN 37 tagged at the Docker host, for example, use a parent such as `eth0.37` and the management subnet. If the hypervisor presents the management VLAN untagged to a dedicated VM interface, use that interface as the parent. Reserve the observer's IP in the selected network.

First [provision a private observer key volume](docs/observer-channel.md) with the matching monitor image. This candidate replaces the HTTP observer API. Upgrade both images and Compose files together. Set the following in the private `.env` file and use your own volume name.

```dotenv
OBSERVER_ID=local
ROAMWATCH_CHANNEL_KEYS=roamwatch-local-keys
OBSERVER_DOCKER_NETWORK=wlan-observer
OBSERVER_IP=192.0.2.200
OBSERVER_INTERFACE=management
OBSERVER_SYSLOG_PORT=5514
OBSERVER_SYSLOG_ALLOWED_SOURCES=192.0.2.101,192.0.2.102
```

`OBSERVER_INTERFACE` is the interface **inside the container**. With `OBSERVER_SYSLOG_PORT` enabled, APs can send TCP syslog to the observer's fixed IP. The observer relays it through a Unix socket on a volume shared only by the two services. The monitor opens no TCP syslog listener in this mode. In the example above, use `192.0.2.200:5514` on the APs if you choose this route.

```sh
docker compose -f compose.yaml -f compose.observer.yaml up -d --build
docker compose -f compose.yaml -f compose.observer.yaml exec observer ubus call usteer remote_info
```

If the observer sees no APs, check its Docker network, the APs' usteer interface, and IPv4/IPv6 settings. To add display names, copy `config/access-points.example.json` to `config/access-points.json` and map observer-facing AP addresses to names.

For a dedicated web UI address, set `MONITOR_CONTAINER_IP` and `MONITOR_DOCKER_NETWORK` and include `-f compose.lan.yaml` in your Compose commands.

In relay mode clear `SYSLOG_ALLOWED_SOURCES` and set `OBSERVER_SYSLOG_ALLOWED_SOURCES`. A conflicting direct allowlist stops startup. Set `OBSERVER_SYSLOG_PORT=0` on both services via Compose to run an observer alongside direct syslog. [Two installation profiles and HTTPS](docs/quickstart.md)

## 3. Enroll APs for telemetry and roaming requests

The [action allowlist](docs/observer-channel.md#ap-action-policy) controls station reads, steering and deployment separately. Deployment requires an approved telemetry collector. By default it uses the observer relay. For a separate collector set `TELEMETRY_COLLECTOR_IP` and `TELEMETRY_COLLECTOR_PORT` before enrollment. The AP telemetry agent uses `iw`, `ubus`, `jsonfilter`, `nc`, and `jshn.sh`. Negotiated security details also require `hostapd_cli` with station MIB support.

Verify the AP's SSH host-key fingerprint before storing it in `~/.ssh/known_hosts`. The enrollment helper on the Docker host uses your existing administrator SSH key.

```sh
ssh -o StrictHostKeyChecking=ask root@192.0.2.101 uname -n
# Only for initial enrollment in a new installation without a key
python3 prepare-ap-telemetry-deploy.py --create-key 192.0.2.101 AP-Living-Room
```

For additional APs omit `--create-key`. When upgrading an existing deployment, preserve its enrolled key and pins. Follow [Stage observer SSH access](docs/observer-ssh.md) to create and select a runtime generation before adding `-f compose.deploy.yaml`. Repeat staging after an enrollment or pin change. A migration of file ownership alone requires no AP re-enrollment.

The helper uses a separate administrator key to install a restricted observer key on the AP. The dispatcher permits station actions and only the telemetry archive and collector configuration approved during enrollment. Re-enroll an existing AP to replace its unrestricted RoamWatch key entry. Repeat enrollment when the agent or collector settings change. The helper also stores the verified host key and authorized target locally. If the observer-facing AP address differs from the SSH address, use `--interface` to specify the AP interface holding that IPv4 address.

For a management address reachable through an SSH jump host, verify and save the AP's host key on the Docker host using `ssh -J`, then supply `--jump` to the helper. `--host-key-ip` can reference an already verified host key for the same AP under a different address. The observer uses its direct management-network route for deployment and actions.

For multiple sites, copy `config/sites.example.json` to `config/sites.json`. Each AP has a name, SSH IP and site. Sites can specify a default interface and jump host. Use `--site <name>` to select a site or `--site all` to enroll all enabled entries.

Open **AP telemetry** and select **Deploy telemetry** or **Deploy to all APs**. **Service running** confirms the installer started the service. **Running version** confirms the monitor received a report from the AP. For direct rollout with administrator SSH credentials, use `./deploy-ap-telemetry.sh --site main --target 192.0.2.200 --port 5514`.

## Read roaming and client data

- **Live clients** shows one row per MAC. A recent hostapd association list takes precedence for the BSS it covers, including IoT and guest BSSs outside the usteer SSID allowlist. The observer remains the fallback for BSSs without a recent agent report and supplies target sightings. The AP and SSID filters also search other reports, which remain available under **Multiple reports**. A station can still be associated when its last signal reading is unavailable.
- **WLAN measurements** displays explicitly started Linux WLAN probe sessions imported by a local operator. [Lab setup and timing interpretation](docs/wlan-measurements.md)
- **Station details → 802.11v dialog history** shows authenticated BTM request, response and authorization evidence with separate target comparisons and coverage. [Dialog evidence and metrics](docs/btm-dialogs.md)
- **Roaming diagnostics** under station details shows weak coverage, sticky-client evidence and repeated returns within the enrolled site and ESS. [Evidence, thresholds and pilot configuration](docs/roam-diagnostics.md)
- **Roaming and logs** filters by AP, SSID, MAC, and time. An `auth_alg=ft` connection event is evidence of a logged FT transition. A negotiated FT-capable AKM in **Station details** describes the current association's security. Events retain the most recent matching BSS report available when they arrived. Older and imported events can have an unknown SSID.
- **⇄ → Request roam** recommends a target from eligible same-SSID radios using 802.11v. Targets are based on recent sightings by the APs. Older and missing sightings are shown in the dialog. The client decides whether to move.
- **Access points** shows radios, channel widths, usteer coverage and selected fields from the generated hostapd configuration. Expand **usteer · Runtime configuration** to see effective settings, version, transport interfaces and the peers reported by that AP. The summary describes the reported signal thresholds and load-kick switch. Observed kick events appear in **Statistics**. An excluded BSS can still serve clients. The coverage column compares the AP's reported local BSSID list with its runtime SSID filter. A listing does not prove steering. Missing inventory, absence from a reported list and conflicting evidence are shown separately.
- **Statistics** separates logged FT connections from observed BSS switches. The FT share uses switches with a reported authentication type as its denominator. FT-SAE and FT-PSK require a matching AKM sample from the same AP, BSSID, client and association start time. The remaining FT switches show an unknown AKM. Observed BTM responses, manual requests sent, and usteer kick events use separate totals with independent logging coverage.
- **AP telemetry** shows the last agent report and its reporting status in the deployment table, including APs that have yet to be enrolled. Select an AP name to open its filtered logs.
- For client identity, copy `config/fritzboxes.example.json` to `config/fritzboxes.json` and configure the router URL, TR-064 user, and password file. Make the relevant files readable by UID 10001. Optional per-router SSID scopes keep lookups associated with their network.
- **AP telemetry → FRITZ!Box TR-064** shows the result of the last check and the last successful refresh for each configured router. For an access denial, check the router's TR-064 credentials and user permissions. For a timeout or unreachable router, check connectivity from the monitor and whether TR-064 is enabled. Restart the monitor after editing `fritzboxes.json`.

## Configuration and upgrades

See [operational limits, backup, rollback and revocation](docs/operations.md).

Keep your site's settings and SSH material on the installation host. [Local installation files and Git hooks](docs/local-installation-files.md)

The defaults are in [`.env.example`](.env.example). Keep the action and sighting limits larger than the corresponding reporting intervals.

| Setting | Default | Purpose |
|---|---:|---|
| `RETENTION_DAYS` | 30 days | Log retention by receipt or import time |
| `SYSLOG_MAX_ROWS` | 250,000 | Maximum retained log entries |
| `SQLITE_MAX_MIB` | 512 MiB | SQLite database page limit |
| `SYSLOG_MAX_CONNECTIONS` | 128 | Concurrent connections per syslog listener |
| `SYSLOG_ALLOWED_SOURCES` | empty | Optional IP/CIDR allowlist for direct syslog |
| `OBSERVER_SYSLOG_ALLOWED_SOURCES` | empty | Optional AP IP/CIDR allowlist for the observer relay |
| `AP_TIMEZONE` | Europe/Berlin | Time zone for syslog without an offset |
| `OBSERVER_INTERVAL` | 3 s | Observer reporting interval, 1–30 s |
| `OBSERVER_STALE_SECONDS` | 90 s | Age limit for the live observer snapshot |
| `OBSERVER_ACTION_MAX_AGE_SECONDS` | 15 s | Snapshot age limit for live actions |
| `ROAM_CANDIDATE_MAX_AGE_SECONDS` | 30 s | Maximum age of an eligible target sighting |
| `TELEMETRY_INTERVAL` | 8 s | AP agent reporting interval applied at deployment |
| `TELEMETRY_STALE_SECONDS` | 30 s | Lifetime of AP and station telemetry samples |
| `ROAM_WINDOW_SECONDS` | 900 s | Window for classifying successive connections as a BSS switch |
| `FRITZBOX_INTERVAL` | 90 s | FRITZ!Box inventory polling interval |

To import a saved `logread` export, identify the AP and specify the time zone of the log.

```sh
docker compose exec -T monitor python /app/monitor.py import-logread \
  --ap AP-Living-Room --timezone Europe/Berlin < access-point.log
```

New installations use the Compose project name `roamwatch`. For an upgrade, keep your current project name, `.env`, `config/`, `deploy-ssh/`, Compose file selection and data volume. [Preserve the existing project and volume](docs/operations.md#upgrade-and-rollback).

The monitor accepts both legacy and current AP-agent reports. Direct association lists and the runtime-policy view require the updated AP agent. Update the monitor before deploying the agent. If you use restricted SSH deployment, re-enroll each AP to approve the new agent hash before deployment. The runtime-policy report is read-only and sends allowlisted settings on its first sample and at intervals of about a minute. Per-AP data availability depends on the installed OpenWrt and usteer versions.

To compare reported settings with a site's intended policy, optionally add `expected_usteer` to that site's entry in `config/sites.json`. Use the field names and types reported under **usteer · Runtime configuration**, for example `"expected_usteer": {"assoc_steering": false, "load_kick_enabled": false}`. AP names in the site inventory are matched to enrolled names or reported hostnames. Configure transport interface expectations only for sites with a uniform setup.

## Credits and sources

RoamWatch is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). See [licensing and commercial use](LICENSING.md) and the [third-party notices](THIRD_PARTY_NOTICES.md). Use the [Synology guide](docs/synology.md) for DSM or [HTTPS](docs/https.md) for a reverse proxy.

### Optional mutual TLS for AP data

Use [AP ingress](docs/ap-ingress.md) for the direct or observer-relayed AP listener.
Keep the legacy port separate during migration. The tests require Python with
`cryptography` (Ubuntu package `python3-cryptography`).

For OpenWrt sender enrollment, per-stream migration and rotation see the
[isolated single-AP pilot](docs/ap-tls-pilot.md).

The [bounded roaming history](docs/roam-events.md) adds separate SQLite evidence and signal rollups.
