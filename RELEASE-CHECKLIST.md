# Release checklist

- [ ] Identify the commit and check the maintained source, the staged archive and all Git refs for local installation data. Review author and tag metadata and confirm which identities may be public.
- [ ] Run the source check with full history, unit tests, shell syntax and Docker context check. Verify the dashboard and active HTTPS profile.
- [ ] Build and scan both runtime images on amd64 and arm64 from that revision. Review the raw Grype reports, package versions and image IDs. Investigate the bundled OpenWrt components separately. Record the Security owner and review date for any justified exception.
- [ ] Verify native runtime and Compose relay checks on both platforms, the isolated OCI index fixture, and registry-digest-linked security evidence for the actual staged images. Before distributing multiarch images, assemble each OCI index only from the exact approved scanned manifest digests and verify native pulls; see [multiarchitecture support](docs/multiarch.md).
- [ ] Run the isolated DSM test using the current source, then verify syslog, live updates and a restricted station action on a real OpenWrt test AP. Record the DSM, Docker and OpenWrt versions and the tested network path.
- [ ] Verify a data backup and rollback, the AP-agent version and enrollment requirements. Keep the existing installation's addresses, credentials and volume private.
- [ ] Check the license notices on both images and the AP bundle. Include the sources and patches for redistributed components under their upstream terms.
- [ ] Use a separate private prerelease tag from the selected commit. Attach a clean source archive and SHA-256 if the asset upload is available. Link exact CI and source revisions in the release notes.
- [ ] Review and approve GitHub visibility and the final tag. Enable private vulnerability reporting after opening the repository, verify the release anonymously and finalize the forum post.

See the [maintainer guide](docs/maintainers.md) for the GitHub settings and release procedure.
