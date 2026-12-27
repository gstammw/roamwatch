# Preparing a release

Use a dedicated branch for candidate changes. Run the required source checks, then dispatch **Source and image checks** on the exact candidate ref. Tag pushes also run the image checks. The workflow checks the runtime packages and retains Grype JSON, source commit, built image ID and package versions. The severity gate rejects High and Critical findings outside its documented package-specific exceptions. Verify distribution backports against the installed package revision and check whether the affected code is present and reachable. Record the evidence in [the image CVE review](image-cve-triage.md). Review build-time copies of bundled OpenWrt code and maintain the corresponding source. Base tags and distribution repositories can change between builds. Keep package and image evidence for each validation run.

For a source archive, use `git archive` of the approved commit or tag and verify the resulting file list. Release notes should give the exact ref, platform evidence, remaining limitations and upgrade notes. Keep database dumps, environments and SSH state out of release artifacts. Preserve the existing release tag until its replacement has been explicitly approved.

## Alpine base image policy

Use the official `alpine:latest` tag in every Alpine build and runtime bootstrap stage. Track the latest stable Alpine release, never Edge. The final images remain shell-free `FROM scratch` images with signed APK packages. For a fresh candidate build, pull the current base and bypass the Docker build cache so that an unchanged base tag cannot hide updated APK packages. CI applies both `--pull` and `--no-cache`; local Compose candidate builds should likewise use `docker compose build --pull --no-cache` with the selected deployment overlays.

A moving base tag is not an immutable release identity. Retain the actual Alpine release and package versions, build logs, image/manifest digests and raw security results. Requalify both native architectures on new Alpine versions; never extend version-specific CVE exceptions to another distribution release automatically. Promote only the exact scanned image manifests, not a rebuild from the moving tag. No automatic production update or release approval follows from an updated Alpine base.

Decision 2026-12-27: wait for the official Alpine SQLite security update covering both outstanding High findings. No custom SQLite rebuild, distribution switch or new CVE exception. The release remains blocked until official corrected packages are present and the existing QA and security gates pass.

## GitHub security settings

Complete these with a repository administrator before announcing the release.

1. In **Settings → Rules → Rulesets**, add a branch ruleset for the default branch. Require a pull request and successful source checks. Restrict destructive updates. Apply a tag ruleset to protect the release tag pattern `v*` against deletion or replacement. Retain the maintainers' ability to create planned release tags.
2. In **Settings → Security → Advanced Security**, enable the dependency graph, Dependabot alerts and supported security updates. The repository configuration also schedules monthly Actions and Docker base-image version updates. Confirm that the configuration is present on the default branch. Image packages still need the independent image scan.
3. Review Secret scanning and push protection in the same security settings. Check the plan and repository visibility for available controls. Review findings with full redaction and confirm which commit identities may be disclosed. A mailmap leaves historical identities in Git objects.
4. After the owner approves public visibility, enable Private vulnerability reporting under **Settings → Security → Advanced Security**. Confirm that the public Security tab offers **Report a vulnerability**. Keep the confidential contact in SECURITY.md operational.
5. Check the README, source archive, license, screenshots and release notes from a signed-out browser. Verify checksums and ensure that links point to the approved tag. Review current Actions logs and artifacts along with repository contents.

The CodeQL workflow analyzes Python and JavaScript when the repository is public. Review its first submission in the Security tab. For private CodeQL scans, first confirm that the repository's plan covers Code Security, then adjust the workflow's visibility condition. Use the committed workflow as the advanced setup.

[GitHub private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository)
