# Security policy

For a vulnerability, use **Report a vulnerability** in the GitHub Security tab when available. You can also send a confidential report to [gstammw@gmx.net](mailto:gstammw@gmx.net). Include the version and steps to reproduce it. Remove credentials, private SSH keys and client identifiers from attachments.

- Put the dashboard behind an HTTPS reverse proxy and limit access to the management LAN or a VPN. Keep port 8080 private and block `/api/observer` at the proxy. Protect the [private observer key volume](docs/observer-channel.md) separately from `WEB_PASSWORD` and all SSH keys. This build has no HTTP snapshot receiver. [Reverse proxy setup and checks](docs/https.md)
- HTTP Basic Auth defaults to shared read access. Configure a signed-assertion proxy for individual identity, MFA and scoped permissions. The temporary legacy action profile retains the shared identity for the three existing Observer operations. [Browser access and command audit](docs/browser-access.md)
- Restrict syslog TCP traffic to the AP management IPs or CIDRs. Syslog and telemetry use unauthenticated TCP.
- Enable AP actions only if required. Enroll APs using a separate administrator key and replace legacy unrestricted observer keys. Use a [read-only runtime generation](docs/observer-ssh.md) and protect the administrative source and all previous copies. Revoke the public key from enrolled APs if the observer private key is exposed.
- Protect configuration, backups and the SQLite volume. The logs can contain local device data.
- Keep Docker, the reverse proxy and the RoamWatch images up to date. Use the repository's image scan before releases and review its findings against the components used at runtime.
- Activate the local Git hooks when developing RoamWatch and keep real installation files outside the source checkout. [Local installation files](docs/local-installation-files.md)

Use the matching Compose ingress profile from the [installation guide](docs/quickstart.md). Relay mode accepts AP syslog at the observer and delivers it over a shared Unix socket. Configure the AP allowlist on the observer. Direct mode uses the monitor's separate syslog binding and allowlist. Keep raw traffic on a trusted network. A source-IP filter alone does not establish an AP's identity.

See [operations](docs/operations.md) for controlled updates, data retention and key revocation.

### AP identity

[AP ingress](docs/ap-ingress.md) separates AP certificate authority, per-device
pins, stream policies, and TLS key storage from observer and web credentials.
Only secure_required authenticates the production feed. Restrict both legacy
and TLS source lists at the actual TCP listener. Inventory changes take effect
on the next batch. Never expose the monitor key directory to other services.
