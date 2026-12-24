# RoamWatch on Synology DSM

Install **Container Manager** from DSM's Package Center. The commands below use SSH and an administrator account on the NAS. Use a directory on your Docker share, for example `/volume1/docker/roamwatch`.

## Test DSM while RoamWatch runs elsewhere

Copy the complete source including `tests/observer-runtime.py` and `scripts/test-synology-isolated.sh` to a separate directory on the NAS. Run the test from that directory:

```sh
sh scripts/test-synology-isolated.sh
```

The test builds both images and uses temporary containers and a private bridge. On DSM installations without the Buildx plugin, it selects the classic Docker builder. It checks `ubus`, the observer snapshot, monitor authentication and TCP syslog through the relay. The test publishes zero host ports, uses fresh temporary data and requires zero changes to AP settings. The Docker host needs internet access to build the images. The test removes its containers and network when it exits. Use the cutover checks below to verify actual AP traffic over the management VLAN when migrating to DSM.

The test also checks the observer credentials, private tmpfs mounts and allowed and denied ubus calls. It warns if a configured PID limit is absent or cannot be confirmed through the container cgroup. Verify the effective configuration in Container Manager. A raw Docker smoke test cannot confirm the DSM Compose parser or shared-folder ACLs.

Docker may report `PIDs limit discarded` if the DSM kernel lacks an available PID cgroup controller. The smoke checks can pass on this host. Per-container process limits require a Docker host with the PID controller available.

## Connect to the AP management VLAN

If the NAS has a spare Ethernet port, configure its switch port as an access port for the management VLAN. For VLAN 37, set PVID 37 and carry VLAN 37 untagged on that port. Disable VLAN tagging on that NAS interface in DSM. Keep the NAS's regular LAN connection and default gateway on its existing port. The management port only needs an active link for macvlan. If DSM requires an address, assign a separate free management IP to the NAS port.

Identify the actual Linux interface for the management port by its MAC address or link state. For example, `eth1` may correspond to LAN 2.

```sh
sudo -i
ip link show
ip -4 addr show
ip route show default
```

Create the external network once and substitute your actual parent and subnet. This example uses the documentation subnet `192.0.2.0/24`. Reserve the observer IP outside DHCP. Add `--gateway YOUR_MANAGEMENT_GATEWAY` if the observer needs to reach destinations outside this subnet and you have a router on it.

```sh
docker network create --driver macvlan \
  --subnet 192.0.2.0/24 \
  --opt parent=eth1 \
  wlan-observer
```

For one Ethernet cable, configure the switch port to carry the regular LAN untagged and VLAN 37 tagged. Use an existing VLAN 37 interface as the macvlan parent. On a standard Linux Ethernet interface, Docker can also create it from a parent name such as `eth0.37`. Check the actual interfaces with `ip -d link show` first, especially if DSM uses a bond or Open vSwitch. The connected switch port must allow the observer's additional MAC address. [Docker macvlan documentation](https://docs.docker.com/engine/network/drivers/macvlan/).

## Configure and build

Extract the source files on the NAS, including the Dockerfiles, `sources/` and `data/`. For a migration, copy your current `.env`, the contents of `config/` and, if you use the deployment feature, `deploy-ssh/`. The latter contains `id_ed25519` and `known_hosts`. Generate a random `WEB_PASSWORD` with `openssl rand -hex 24` on new installations. [Provision the private channel](observer-channel.md) using the matching monitor image on this NAS. Confirm numeric permissions and peer credentials in an isolated DSM test before migration.

Set these values in `.env`, using your reserved management address for the observer IP and the actual AP addresses for the allowlist.

```dotenv
MONITOR_WEB_LAN_IP=127.0.0.1
MONITOR_WEB_PORT=8080
ROAMWATCH_CHANNEL_KEYS=roamwatch-local-keys
OBSERVER_ID=local
OBSERVER_DOCKER_NETWORK=wlan-observer
OBSERVER_IP=192.0.2.200
OBSERVER_SYSLOG_PORT=5514
OBSERVER_SYSLOG_ALLOWED_SOURCES=192.0.2.101,192.0.2.102
USTEER_IPV6=0
```

The dashboard is published on loopback for the DSM HTTPS reverse proxy and the observer receives TCP syslog and telemetry on its management address. The observer chooses its usteer interface by that address inside its container. It forwards syslog to the monitor through the shared Unix socket.

```sh
cd /volume1/docker/roamwatch
chmod 600 .env

dc() {
  if docker compose version >/dev/null 2>&1; then
    docker compose -p "${COMPOSE_PROJECT_NAME:-roamwatch}" -f compose.synology.yaml "$@"
  else
    docker-compose -p "${COMPOSE_PROJECT_NAME:-roamwatch}" -f compose.synology.yaml "$@"
  fi
}

dc config --quiet
if ! docker buildx version >/dev/null 2>&1; then
  export DOCKER_BUILDKIT=0
fi
dc build
```

In the DSM GUI, you can instead use **Container Manager → Project → Create**. Select the project directory, upload `compose.synology.yaml` and use `roamwatch` as the project name for a new installation. When updating a project from the shell, export `COMPOSE_PROJECT_NAME` with its existing name before running the commands above. [Keep the original project and data volume](operations.md#upgrade-and-rollback). Keep `.env` in the project directory. Create the macvlan network from the shell beforehand. [Synology Container Manager projects](https://kb.synology.com/en-global/DSM/help/ContainerManager/docker_project).

## Cutover and checks

For a migration using the same observer IP, stop the old observer before starting the Synology project. Leave the APs configured with that IP and port. If you want the previous logs, stop the old monitor as well and restore its data volume before starting the new monitor. For a new project named `roamwatch`, the default volume is `roamwatch_monitor-data`.

On the old host, after stopping both services, create an archive of the volume. Substitute the volume mounted at `/data` in the old monitor. Transfer the archive privately to the project directory on the NAS.

```sh
docker run --rm -v roamwatch_monitor-data:/data:ro alpine \
  tar -C /data -czf - . > roamwatch-data.tar.gz
```

On the NAS, restore into the new, empty volume.

```sh
dc create monitor
docker run --rm -i -v roamwatch_monitor-data:/data alpine \
  tar -C /data -xzf - < roamwatch-data.tar.gz
```

Start both services and verify the syslog listener and usteer.

```sh
dc up -d
dc ps
dc logs --tail 40 observer
dc exec -T observer ubus call usteer remote_info
```

Configure the [DSM HTTPS reverse proxy](https.md) and open its HTTPS URL. Check **Live clients** and **AP telemetry**. On an OpenWrt AP run `logger -t roamwatch 'Synology syslog test'` and look for the message under **Roaming and logs → All logs**. Test the observer address from an AP in VLAN 37. Linux macvlan isolates the host's parent interface from its child, so testing from DSM itself can fail even when the APs can reach the observer. [Docker macvlan documentation](https://docs.docker.com/engine/network/drivers/macvlan/).

For this candidate, keep web AP actions on the previously validated release until the [non-root SSH migration](operations.md#non-root-observer-candidate) has passed on DSM. Follow the [DSM staging checks](observer-ssh.md#synology-dsm) for shared-folder ACLs, mapped ownership, selection and rollback. See [the upgrade guide](operations.md) and [HTTPS](https.md).

For a repeatable check of an already running installation, run this from the source checkout. Add the same optional Compose files and `--env-file` used to start the NAS stack. If the project has a name other than `roamwatch`, export `COMPOSE_PROJECT_NAME` with that name before running the check.

```sh
sh scripts/check-synology.sh
```

The check validates Compose, calls the observer's usteer socket, tests monitor authentication and requires a fresh snapshot. To verify the AP-to-NAS syslog path as well, run `logger -t roamwatch 'Synology syslog test'` on an AP and confirm that the message appears in **Roaming and logs → All logs**.
