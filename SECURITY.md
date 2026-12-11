# Security policy

For a vulnerability, use private vulnerability reporting once enabled in the RoamWatch repository. Include the version and steps to reproduce it. Remove credentials, private SSH keys and client identifiers from attachments.

- Use HTTPS for browser access. Keep the upstream HTTP port on a trusted network.
- Restrict syslog TCP traffic to the AP management IPs or CIDRs. Syslog and telemetry use unauthenticated TCP.
- Enable AP actions only if required. Enroll APs using a separate administrator key and replace legacy unrestricted observer keys. Revoke the public key from enrolled APs if the observer private key is exposed.
- Protect configuration, backups and the SQLite volume. The logs can contain local device data.
- Activate the local Git hooks when developing RoamWatch and keep real installation files outside the source checkout. [Local installation files](docs/local-installation-files.md)
