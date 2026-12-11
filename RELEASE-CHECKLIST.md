# Release checklist

- [x] Restore the Synology and standard Compose profiles and the ubus kernel fallback.
- [x] Use the Debian 13 base and install the OpenSSH client from Debian Trixie Backports.
- [x] Review the UI, telemetry enrollment, syslog limits and Traefik and Caddy profiles against the documented candidate.
- [x] Record Gunther Stammwitz as the copyright holder of the original project and record the commercial licensing contact.
- [x] Apply PolyForm Noncommercial 1.0.0 to the original project code and retain the upstream terms and notices.
- [ ] Run the source check and tests, then build and scan both images. [Previous image scan and code-path review](docs/image-cve-triage.md)
- [ ] Verify on the physical Synology and an OpenWrt AP. Test syslog, live updates and a restricted deployment or roaming action.
- [ ] Enable private vulnerability reporting for the public repository.
- [ ] Tag the verified release and produce its source archive and checksums from that tag. Keep site configuration and generated artifacts out of Git.
