# Release checklist

- [x] Restore the Synology and standard Compose profiles and the ubus kernel fallback.
- [x] Restore the Debian 13 base and the checksum-verified OpenSSH client.
- [x] Review the UI, telemetry enrollment, syslog limits and Traefik and Caddy profiles against the documented candidate.
- [x] Record Gunther Stammwitz as the copyright holder of the original project and record the commercial licensing contact.
- [ ] Confirm the final license scope and move the chosen project license into place before making a public release.
- [ ] Run the source check and tests, then build and scan both images. [Previous image scan and code-path review](docs/image-cve-triage.md)
- [ ] Verify on the physical Synology and an OpenWrt AP. Test syslog, live updates and a restricted deployment or roaming action.
- [ ] Enable private vulnerability reporting for the public repository.
- [ ] Tag the verified release and produce its source archive and checksums from that tag. Keep site configuration and generated artifacts out of Git.
