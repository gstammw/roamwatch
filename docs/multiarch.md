# Native multiarchitecture support (D5)

Target platforms are Linux amd64 and arm64 for both monitor and observer. Use the existing Alpine scratch-image Dockerfiles, with the official stable `alpine:latest` base in all Alpine stages; see [base image policy](maintainers.md#alpine-base-image-policy). The Alpine package bootstrap and observer C/CMake build run natively on each target; no architecture-specific application forks, QEMU or additional production services are required.

## D5.1: native CI and runtime qualification

The source regression and the isolated Compose relay fixture run on GitHub-hosted Ubuntu 24.04 x64 and arm64 runners. Fail-fast is disabled so that evidence for both architectures is retained. The runner and Docker daemon architecture must match the target; both built images must report the target platform and execute Python on that architecture. Existing runtime package/identity/permission and observer native-binary checks run for both images on each runner. The relay fixture uses the same local images that passed those checks. Evidence artifacts identify the source commit, local image IDs, platforms and installed packages. The existing full source regression, root-only test, history, AP and context checks remain mandatory.

The first native run (52176274621) passed both full source regressions and all four native image builds and runtime package checks. Both relay fixtures stopped during container creation because the runner Docker Engine/API did not support `interface_name`. Preserve the production Compose configuration. The disposable CI runner checks Engine >= 28.1 and API >= 1.49 and, only if needed, installs Docker's signed stable packages (Engine 29.10.2); record the effective versions. The corrected run [52177682278](https://github.com/gstammw/roamwatch/actions/runs/52177682278) passed both complete source regressions, all four native runtime image builds/checks and both relay fixtures using Docker 29.10.2/API 1.57. The image security scans were not triggered. D5.1 is functionally qualified in CI, not a production or physical-device release.

## D5.2: security and distribution

Manual and version-tag image scans cover the four service/platform combinations separately and preserve the existing severity gate and exact reviewed exceptions. D5 does not grant any additional vulnerability exception or risk acceptance. The unresolved SQLite upstream dependency remains a release blocker. The native runtime test alone does not establish security or publication readiness.

### D5.2a: isolated index fixture

The CI fixture uses two synthetic scratch images (no application content, no foreign-platform execution) and a temporary registry bound only to loopback. The first fixture run (52178434365) failed because the default Docker driver pushed a Docker schema-2 manifest despite the requested OCI media type. Use the standard disposable `docker-container` BuildKit driver with host networking to reach the loopback registry and explicit HTTP limited to that registry; remove the builder on exit. Docker Buildx exports OCI manifests and combines their immutable digests with `imagetools create`. The read-only verifier checks exactly two distinct Linux runtime descriptors, correct platform/variant, OCI media types and exact expected digests. The fixture tests a dry-run, the resulting index, explicit pulls from its immutable digest, config identity and the selected fixture file, and rejects swapped, missing, duplicate and extra descriptors. The corrected fixture in [run 52178645442](https://github.com/gstammw/roamwatch/actions/runs/52178645442) passed all index and selection checks, including negative cases. It is not a security scan or qualification of actual release images.

### D5.2b: digest-bound security evidence (local CI qualified; release blocked)

No external publication workflow or registry write permissions are enabled. The manual/tag image scan matrix builds each real service/platform on a native runner with the OCI Buildx registry exporter and stages it in a temporary loopback registry. It records the exporter manifest digest, verifies the raw manifest/config hashes, checks the platform, pulls by immutable digest, runs the existing runtime checks, then removes the builder. Initially the registry was removed at that point; D5.4b.1 retains it until job cleanup. Grype scans that exact digest reference in the Docker daemon (explicit Docker source). The gate requires scanner evidence of both the staged manifest digest and config image ID, as well as the existing unchanged severity policy. Raw scan and manifest/config evidence are retained even if the severity gate rejects the image. The manual [run 52179064413](https://github.com/gstammw/roamwatch/actions/runs/52179064413) passed all four native OCI staging/runtime checks and verified all four scan-to-manifest/config identities. Each scan reported two High findings and no Critical findings; all four severity gates failed. The complete raw evidence is retained in the workflow artifacts. No external publication, image export, or release approval follows automatically.

After an external registry is explicitly selected, integrate an approved staging and promotion path that preserves the actual manifest bytes and all blobs or scans the final staged digest directly. The ephemeral local evidence alone cannot authorize a different registry artifact. Native relay QA currently uses separate builds; before release it must be run on the exact staged service pair. Never reconstruct or convert a manifest after scanning, and do not treat an image/config ID as its registry manifest digest.

Once both platform digests for a service are approved and all release blockers are closed, the operator procedure is:

```sh
# REPO, AMD64, ARM64 and CANDIDATE are approved registry/digest/tag values.
# These commands are not run by the current CI fixture against any external registry.
docker buildx imagetools create --dry-run --tag "$REPO:$CANDIDATE" \
    "$REPO@$AMD64" "$REPO@$ARM64" > preview.json
python3 scripts/check-multiarch-index.py preview.json "$AMD64" "$ARM64"
docker buildx imagetools create --tag "$REPO:$CANDIDATE" \
    "$REPO@$AMD64" "$REPO@$ARM64"
docker buildx imagetools inspect --raw "$REPO:$CANDIDATE" > index.json
python3 scripts/check-multiarch-index.py index.json "$AMD64" "$ARM64"
```

Record the registry-reported immutable index digest and verify default native pulls and actual container runtime on both architectures. Final tags require separate explicit release approval. A registry index made from unscanned fixture or runtime-test images is not a release candidate. Keep the existing SQLite upstream release blocker; no additional exceptions are introduced.

## D5.3: physical acceptance

Qualify an isolated monitor/observer pair on a Raspberry Pi 4 running a 64-bit OS and on the existing amd64 environment. Test startup, authenticated access, ubus/usteerd, relay, data persistence, backup/restore and rollback; record the exact revision, image IDs/digests, OS and Docker versions. Do not modify production containers or the AP configuration. The WLAN measurement client has already been exercised on ARM64, but that is not proof of the ARM64 container pair. Natural roaming and FT episode coverage remain separate tasks.

### D5.3 functional qualification record

Tested application revision: `0fccdd2ef8c19f65711cd64583421ab2a78bb7c3`. Both native service pairs were built from this source revision using `alpine:latest`, fresh package installation and separate local QA tags. The following results are based on operator-provided host test output; raw host logs and configuration remain private.

| Evidence | ARM64 | AMD64 |
|---|---|---|
| Host | Raspberry Pi 4, four cores, Debian 13.8, kernel 6.18.70-v8+, 1.8 GiB usable RAM | Existing x86_64 VM, four vCPUs, Debian 13.8, kernel 6.12.122, 1.9 GiB RAM |
| Local monitor image ID | `sha256:1f639de605f9a170e057e3ca34694513ffdf3577bc5b5c5e9eac7e23d91805ad` | `sha256:dc9cced58127011bed913372debd51fbc27f1d9a4db4721ffbb327948043c8e3` |
| Local observer image ID | `sha256:8b73a655ee2873220ece34aca6d3670d8cc7b9424aca714d03ef830f9c60515e` | `sha256:e8592912363f838b7069d8c2ec4be71dc7aa61cd71fb7c0fafd3b377b6a525de` |
| Native build/runtime package checks | PASS, both images | PASS, both images |
| Isolated Compose relay fixture | PASS, repeated after enabling memory controller | PASS, Docker 29.10.2/API 1.57, Compose 5.8.1 |
| Production impact | Temporary test resources removed | Existing production container IDs, running state and start timestamps unchanged |

The initial Raspberry Pi relay test passed functionally but Docker discarded memory limits. The host used cgroup v2 with the memory controller disabled in the effective kernel command line. Adding `cgroup_enable=memory` to the existing Pi boot command line and rebooting enabled the controller. A networkless test confirmed `memory.max=134217728`, `memory.swap.max=0`, `pids.max=32`. The repeated relay fixture passed without memory-limit warnings. No application changes or AP configuration changes were needed.

D5.3.4 on ARM64 verified the actual 512/256 MiB memory limits and 192/176 PID limits, 100 distinct synthetic syslog messages before and after monitor recreation, SQLite quick_check, zero sampled OOM events and zero sampled container swap. Docker stats reported 25.47 MiB for monitor and 14.03 MiB for observer after the moderate 10-message/s test; these are sampled values, not capacity or sustained throughput guarantees. Highest observed cgroup peaks were approximately 30.92/18.79 MiB. Keep the existing limits. D5.3.5 verified the documented cold tar volume backup, archive checksum, restore to a fresh volume, UID/GID 10001, SQLite integrity and preservation of the newer source volume. This was data rollback, not a rollback between different application versions. The existing separately accepted infrastructure Restic recovery QA was not repeated.

D5.3 is functionally qualified for this isolated native-host test scope. The AMD64 comparison covers builds and relay, not a matched resource benchmark or a repeat of the backup test. Local Docker image identifiers above are not approved external registry manifests; no claim of byte-identical packages across platforms or final-release scan coverage is made. Real management-network peer discovery, natural roaming, full FT episode coverage, actual version rollback, exact final staged-pair relay QA and remaining release checklist checks remain separate. The two High SQLite CVEs (CVE-2026-154739 and CVE-2026-154740) remain release blockers until the official Alpine correction and the existing security gates pass. No exception, external image publication or production rollout is approved.

## D5.4: GHCR distribution (selected; publication not authorized)

The selected registry is GitHub Container Registry: `ghcr.io/gstammw/roamwatch-monitor` and `ghcr.io/gstammw/roamwatch-observer`. Keep source builds as a supported installation path. Do not change the historical `compose.images.yaml` or existing production deployments. No registry package, credential, tag, or visibility change is authorized yet.

### D5.4a: preserve exact image identity across transfer

Use standard OCI transport tooling rather than a custom upload implementation. Extend the existing synthetic loopback fixture to export each immutable platform manifest with Skopeo `copy --preserve-digests` to an OCI archive, then copy it to a separate repository on the same disposable registry. Compare raw manifest bytes before and after each transfer, verify the expected digest, and assemble and test the index from the transferred images. TLS verification is disabled only for the loopback test registry; never disable it for GHCR. This validates the transfer mechanism locally, not GHCR permissions, production images or publication. The fixture archives are temporary and contain synthetic data only. See [Skopeo copy documentation](https://github.com/podman-container-tools/skopeo/blob/main/docs/skopeo-copy.1.md).

### D5.4b: future release pipeline, subject to separate approval

1. On native amd64 and arm64 runners build each service once from the selected source revision, with current stable Alpine packages. Keep exact OCI manifests/configs/layers available until qualification completes. Scan by immutable digest and require the existing severity gate for every image. Test the exact native service pair with the existing Compose fixture. Any failure blocks transfer to GHCR. Do not publish vulnerable or unapproved image archives as CI artifacts. The D5.4b.1 local export is an intermediate step, not a cross-runner handoff or a release authorization.
2. Only after all four images pass and a separate operator approval is recorded, enable a dedicated manual release transfer job. Use a short-lived repository-scoped GitHub Actions token with `contents: read` and `packages: write` only in the transfer job; no PAT in the source tree. No registry permissions on pull-request, branch-build or ordinary security-check jobs. Verify package linkage, access and visibility explicitly; stage privately before any public release. See [GitHub Packages publishing documentation](https://docs.github.com/en/packages/managing-github-packages-using-github-actions-workflows/publishing-and-installing-a-package-with-github-actions).
3. Transfer exact approved manifests and blobs with digest preservation (or scan the final registry digest directly if transfer cannot preserve it). Verify destination raw manifest bytes and SHA-256, config digest and platform, then assemble each OCI index from the exact two approved manifest digests using the existing Buildx procedure and verifier. Use unique candidate tags tied to the source revision and run, and verify default native pulls and actual service startup. Do not rebuild, convert or substitute an image after approval. Keep evidence for both services as a matching pair.
4. Approve final version tags and visibility separately, after the remaining release checklist checks pass. Never make a failed or incomplete candidate available under a release tag. A floating RoamWatch `latest` tag is not implied by the Alpine base-image policy; defer that decision. Keep immutable index digests for installation and rollback. Existing production deployment and OpenWrt configuration remain unchanged until an independently approved rollout.

D5.4a local-only fixture passed in [run 52183829879](https://github.com/gstammw/roamwatch/actions/runs/52183829879), including both digest-preserving archive transfers, index construction, both platform pulls and all negative index checks. The SQLite security update and final release gates remain mandatory before D5.4b publication.

### D5.4b.1: runner-local export after the severity gate

Retain the disposable loopback registry until the existing scan and severity gate finish. On success only, use the same Skopeo export helper as the synthetic fixture to write a private runner-local OCI archive from the scanned immutable manifest reference. The helper validates the loopback address, immutable digest and OCI media type, compares raw archive manifest bytes with the original, and refuses to replace an existing archive. Negative fixture cases reject mismatched source evidence and non-loopback references. The existing severity gate is unchanged. The job always removes the archive and temporary registry; the existing raw scan evidence remains available even on failure. No image archive is uploaded to Actions artifacts and no external registry is contacted by the export helper. Positive execution after a real image security pass, exact paired-image relay and controlled cross-runner handoff remain open. No GHCR permission change or publication is authorized.

### D5.4b.2: native paired qualification

Run the existing native Compose fixture and immutable OCI staging on the same runner per architecture, for every normal CI run. Both service images are built once and pulled by manifest digest, and the fixture checks their actual running config IDs; retain source, platform, manifest, config and relay-pair evidence. On manual/tag runs only, Grype scans both of these same immutable references on that runner. The existing severity gate is extracted verbatim into a reusable Python script; scan and gate failures remain job failures. The second scan is still attempted if the first security gate fails, provided native staging and relay passed. Both gates and the relay must pass before any runner-local archive export; the two registries and archives are always cleaned up. Ordinary CI runs do not scan or export real images. No archive artifact uploads or external writes are enabled. This removes the separate four-job rebuild matrix and eliminates cross-runner transfer between native build, relay and security QA. D5.4b.1 synthetic export helper qualification passed in [run 52184305891](https://github.com/gstammw/roamwatch/actions/runs/52184305891). The new paired path still requires CI verification and a manual security run; the official SQLite fix and separate publication approval remain required.
