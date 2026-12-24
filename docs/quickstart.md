# Installation profiles

Use the [README](../README.md) to create a private `.env` and configure OpenWrt's TCP syslog settings. The example addresses below are reserved for documentation. Replace them with your own host, observer and AP addresses. Reserve static addresses outside DHCP. Use the same Compose files and project name for subsequent commands.

## Flat LAN with syslog

Create `.env` from the example. Set a random `WEB_PASSWORD` and add:

```dotenv
MONITOR_WEB_LAN_IP=127.0.0.1
MONITOR_SYSLOG_LAN_IP=192.0.2.10
SYSLOG_ALLOWED_SOURCES=192.0.2.101,192.0.2.102
```

With a proxy on the same host, start the monitor using the shared network and publish just the syslog port. Create the external proxy network and configure the proxy as described in [HTTPS](https.md).

```sh
docker compose -f compose.yaml -f compose.proxy-network.yaml \
  -f compose.proxy-direct.yaml config --quiet
docker compose -f compose.yaml -f compose.proxy-network.yaml \
  -f compose.proxy-direct.yaml up -d --build
```

Point the APs at `192.0.2.10:5514/TCP`. Send a log marker from an allowed AP and confirm it appears. Test an unlisted test host and confirm its marker is absent. Live associations require the optional observer. The observer can also use this flat LAN.

## Observer and syslog relay on a dedicated VLAN

Use the observer setup from the README and bind its external Docker network to the interface on the management VLAN. On Proxmox, a VLAN tag on the VM NIC can present that VLAN untagged inside the VM. Use the actual interface in Docker's macvlan configuration. Ensure the switch permits the observer's additional MAC address. Provision the [private channel](observer-channel.md) and configure its volume along with the network settings.

```dotenv
ROAMWATCH_CHANNEL_KEYS=roamwatch-local-keys
OBSERVER_ID=local
OBSERVER_DOCKER_NETWORK=wlan-observer
OBSERVER_IP=198.51.100.200
OBSERVER_SYSLOG_PORT=5514
OBSERVER_SYSLOG_ALLOWED_SOURCES=198.51.100.101,198.51.100.102
SYSLOG_ALLOWED_SOURCES=
```

```sh
docker compose -f compose.yaml -f compose.observer.yaml \
  -f compose.proxy-network.yaml -f compose.proxy-private.yaml up -d --build
```

Keep `compose.lan.yaml` out of this proxy-only example. With an existing dedicated web IP, keep the LAN overlay if needed and restrict direct HTTP on that path. The default observer overlay may inherit a legacy Docker publish rule for port 5514. In relay mode the process listens exclusively on the Unix socket. The proxy-only overlay removes the unnecessary host rule as well.

Point APs at `198.51.100.200:5514/TCP`. Test with a log marker and a live association. Confirm that TCP 5514 at the monitor's LAN and proxy IPs does not accept a session. Check the observer with `ubus call usteer remote_info` inside the container and verify the actual AP and radio count. A timestamp alone can describe an empty snapshot.

For the [DSM profile](synology.md), use a fixed observer IP, DSM HTTPS proxy and matching network configuration. TLS protects the web path. Restrict the AP network and set a source allowlist since TCP syslog and agent reports have no message authentication or encryption.
