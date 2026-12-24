# HTTPS reverse proxy

Use HTTPS for regular dashboard access, including on the LAN. Let Traefik, Caddy or another reverse proxy terminate TLS. Bind the proxy to a trusted LAN or make it available through a VPN. Use a certificate trusted by your browsers and open the dashboard by the hostname covered by that certificate.

RoamWatch serves HTTP on port 8080 inside Docker. Basic Auth sends the same Base64-encoded credentials with authenticated requests, so the browser-facing connection needs TLS. Use a unique random password generated with `openssl rand -hex 24`. Basic Auth is suitable for a private dashboard with trusted administrators. It provides one shared account with full dashboard privileges. For named accounts, MFA or access logging, restrict access through a VPN or an identity-aware proxy in front of RoamWatch. Keep RoamWatch Basic Auth enabled and preserve the `Authorization` header to the monitor. [HTTP Basic authentication](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Authentication#basic_authentication_scheme)

Keep the HTTP upstream on a trusted Docker network. The observer reports over an [authenticated local socket](observer-channel.md). The monitor returns 404 for HTTP snapshot submissions on every interface. Keep the proxy exclusions during upgrades and rollback. AP syslog and agent telemetry use their own TCP endpoint, separate from the HTTPS dashboard. Use an AP source allowlist and a trusted network for that traffic.

## Existing Traefik or Caddy on the same host

Attach the existing proxy to a trusted Docker network, for example `roamwatch-proxy`. Create it once with `docker network create roamwatch-proxy` if it does not exist. Declare it as an external network in the proxy's Compose project and attach the proxy service to it. Set `ROAMWATCH_PROXY_NETWORK=roamwatch-proxy` in the RoamWatch `.env` and add `-f compose.proxy-network.yaml` to the RoamWatch command. The new Docker alias is `roamwatch-monitor` by default. Keep the networks that hold the observer and any optional AP actions.

For a proxy-only dashboard, omit `compose.lan.yaml` so the monitor has no separate LAN address. If the observer receives syslog, add `-f compose.proxy-private.yaml` as the last port-mapping override. This removes the monitor's host port mappings. For example, a project with an observer but without AP actions uses:

```sh
docker compose -f compose.yaml -f compose.observer.yaml \
  -f compose.proxy-network.yaml -f compose.proxy-private.yaml up -d
```

Keep your existing project name and any `--env-file` or `compose.deploy.yaml` arguments. If APs send syslog directly to the monitor, use `compose.proxy-direct.yaml` in place of `compose.proxy-private.yaml`. Set `MONITOR_SYSLOG_LAN_IP` and `SYSLOG_ALLOWED_SOURCES`.

On older Synology Compose versions that lack the override tags, remove the monitor's web port mapping from the base file and preserve any required direct syslog mapping.

- Copy [the Traefik example](../examples/traefik-roamwatch.yaml) into the enabled file provider directory. Adjust the hostname and HTTPS entrypoint. `tls: {}` uses the certificates available to Traefik. If using a certificate resolver for this host, set `tls.certResolver` to its name. For a private name such as `roamwatch.home.arpa`, load a certificate from a private CA and trust that CA on your clients. [Traefik TLS certificates](https://doc.traefik.io/traefik/https/tls/)
- Alternatively, add [the Caddy site block](../examples/Caddyfile.existing) to the existing Caddyfile. Adjust the hostname and the `tls` directive.

The examples proxy to `http://roamwatch-monitor:8080` and exclude `/api/observer` from the web route. Set the same proxy filter when using another proxy. Add the alias to `NO_PROXY` on the proxy service if it also uses an outbound HTTP proxy. Avoid enabling a second Basic Auth middleware on this route, because both layers use the `Authorization` header. If the proxy also listens on port 80, redirect that traffic to HTTPS before requesting credentials.

## Proxy on another host

Publish the monitor web port on the private IP of the RoamWatch host only. Route to that IP and restrict access to the proxy's IP with firewall rules for Docker-published ports. Use an encrypted tunnel if the upstream hop crosses an untrusted network.

## Dedicated Caddy instance or DSM reverse proxy

For the included Caddy instance, set `ROAMWATCH_HOSTNAME`, `ROAMWATCH_HTTPS_BIND_IP` and, if needed, `ROAMWATCH_HTTPS_PORT`, then add `-f compose.https.yaml`. Remove the direct monitor web mapping. The example uses Caddy's local CA. Install only the public CA certificate on clients and keep the Caddy data volume private.

If Docker injects outbound proxy variables into containers, add `monitor` to `NO_PROXY` and `no_proxy` in the `https` service so Caddy reaches the monitor directly on the Compose network.

For the DSM reverse proxy, serve HTTPS under a hostname covered by your certificate and forward to `http://127.0.0.1:8080`. Set `MONITOR_LAN_IP=127.0.0.1` and check its actual reachability from the LAN. Docker versions before 28 can expose ports published to loopback to devices in the same Layer-2 network. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)

## Verify the setup

From a client on the allowed network, check the dashboard and the Observer route. Replace the example hostname and username. The `--user` check prompts for the password.

```sh
curl -sS -o /dev/null -w '%{http_code}\n' https://roamwatch.home.arpa/
curl -sS -o /dev/null -w '%{http_code}\n' --user admin https://roamwatch.home.arpa/
curl -sS -o /dev/null -w '%{http_code}\n' -X POST https://roamwatch.home.arpa/api/observer
```

With the included Traefik and Caddy examples the expected codes are `401`, `200` and `404`. Also check that port 8080 is unreachable directly from a regular LAN client and that AP telemetry and syslog continue to arrive. Keep proxy access logs private and avoid recording authorization headers.


For shared administration, configure request limits at the reverse proxy and consider MFA at your VPN or identity-aware gateway. With Traefik, you can add a `rateLimit` middleware to the dashboard router. Start with `average: 10`, `period: 1s` and `burst: 30`, then adjust for the number of open dashboards. Keep the proxy's trusted forwarded-header list limited to your own ingress so source IP limits remain meaningful. For Caddy or DSM, use the limits available in your chosen proxy or upstream firewall. The monitor's `WEB_MAX_CONNECTIONS` bounds concurrent connections.
