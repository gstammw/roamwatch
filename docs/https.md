# HTTPS reverse proxy

RoamWatch serves HTTP on port 8080 inside Docker. Your reverse proxy handles TLS. The observer remains on the backend network and AP syslog uses its separately configured TCP endpoint.

## Existing Traefik or Caddy on the same host

Attach the existing proxy to a trusted Docker network, for example `roamwatch-proxy`. Set `ROAMWATCH_PROXY_NETWORK=roamwatch-proxy` in the RoamWatch `.env` and add `-f compose.proxy-network.yaml` to the RoamWatch command. The new Docker alias is `roamwatch-monitor` by default. Keep the networks that hold the observer and any optional AP actions.

For a proxy-only dashboard, omit `compose.lan.yaml`. Add `-f compose.proxy-private.yaml` if the observer receives syslog and the installed Compose supports `!reset`. This removes the monitor's host port mappings. On older Synology Compose, remove the monitor's web port mapping from the base file instead. Preserve a direct syslog port mapping if your installation uses it.

- Copy [the Traefik example](../examples/traefik-roamwatch.yaml) into the file provider directory. Adjust the hostname, HTTPS entrypoint and certificate configuration.
- Alternatively, add [the Caddy site block](../examples/Caddyfile.existing) to the existing Caddyfile. Adjust the hostname and the `tls` directive.

The examples proxy to `http://roamwatch-monitor:8080` and exclude `/api/observer` from the web route. Add the alias to `NO_PROXY` on the proxy service if it also uses an outbound HTTP proxy. Verify that HTTPS login works, direct HTTP access is limited as intended and the proxy returns 404 for the observer path.

## Proxy on another host

Publish the monitor web port on the private IP of the RoamWatch host only. Route to that IP and restrict access to the proxy's IP with firewall rules for Docker-published ports. Keep the HTTP hop on a trusted link or in an encrypted tunnel.

## Dedicated Caddy instance or DSM reverse proxy

For the included Caddy instance, set `ROAMWATCH_HOSTNAME`, `ROAMWATCH_HTTPS_BIND_IP` and, if needed, `ROAMWATCH_HTTPS_PORT`, then add `-f compose.https.yaml`. Remove the direct monitor web mapping. The example uses Caddy's local CA. Install only the public CA certificate on clients and keep the Caddy data volume private.

For the DSM reverse proxy, serve HTTPS under a hostname covered by your certificate and forward to `http://127.0.0.1:8080`. Set `MONITOR_LAN_IP=127.0.0.1` and check its actual reachability from the LAN. Docker versions before 28 can expose ports published to loopback to devices in the same Layer-2 network. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)
