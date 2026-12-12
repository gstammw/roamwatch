# Security policy

For a vulnerability, use **Report a vulnerability** in the GitHub Security tab when available. You can also send a confidential report to [gstammw@gmx.net](mailto:gstammw@gmx.net). Include the version and steps to reproduce it. Remove credentials, private SSH keys and client identifiers from attachments.

- Put the dashboard behind an HTTPS reverse proxy and limit access to the management LAN or a VPN. Keep port 8080 private and block `/api/observer` at the proxy. Use separate random values for `WEB_PASSWORD` and `OBSERVER_TOKEN`. [Reverse proxy setup and checks](docs/https.md)
- HTTP Basic Auth grants full dashboard access through one shared account. Use it for a private installation with trusted administrators. An identity-aware proxy can add individual accounts, MFA and access logging when several people need access. Every user who reaches the dashboard with the RoamWatch credentials has the same permissions.
- Restrict syslog TCP traffic to the AP management IPs or CIDRs. Syslog and telemetry use unauthenticated TCP.
- Enable AP actions only if required. Enroll APs using a separate administrator key and replace legacy unrestricted observer keys. Revoke the public key from enrolled APs if the observer private key is exposed.
- Protect configuration, backups and the SQLite volume. The logs can contain local device data.
- Keep Docker, the reverse proxy and the RoamWatch images up to date. Use the repository's image scan before releases and review its findings against the components used at runtime.
- Activate the local Git hooks when developing RoamWatch and keep real installation files outside the source checkout. [Local installation files](docs/local-installation-files.md)

Use the matching Compose ingress profile from the [installation guide](docs/quickstart.md). Relay mode accepts AP syslog at the observer and delivers it over a shared Unix socket. Configure the AP allowlist on the observer. Direct mode uses the monitor's separate syslog binding and allowlist. Keep raw traffic on a trusted network. A source-IP filter alone does not establish an AP's identity.

See [operations](docs/operations.md) for controlled updates, data retention and key revocation.
