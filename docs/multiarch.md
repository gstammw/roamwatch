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

No external publication workflow or registry write permissions are enabled. The manual/tag image scan matrix builds each real service/platform on a native runner with the OCI Buildx registry exporter and stages it in a temporary loopback registry. It records the exporter manifest digest, verifies the raw manifest/config hashes, checks the platform, pulls by immutable digest, runs the existing runtime checks, then removes the local registry and builder. Grype scans that exact digest reference in the Docker daemon (explicit Docker source). The gate requires scanner evidence of both the staged manifest digest and config image ID, as well as the existing unchanged severity policy. Raw scan and manifest/config evidence are retained even if the severity gate rejects the image. The manual [run 52179064413](https://github.com/gstammw/roamwatch/actions/runs/52179064413) passed all four native OCI staging/runtime checks and verified all four scan-to-manifest/config identities. Each scan reported two High findings and no Critical findings; all four severity gates failed. The complete raw evidence is retained in the workflow artifacts. No external publication, image export, or release approval follows automatically.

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
