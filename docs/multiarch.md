# Native multiarchitecture support (D5)

Target platforms are Linux amd64 and arm64 for both monitor and observer. Use the existing Alpine scratch-image Dockerfiles. The Alpine package bootstrap and observer C/CMake build run natively on each target; no architecture-specific application forks, QEMU or additional production services are required.

## D5.1: native CI and runtime qualification

The source regression and the isolated Compose relay fixture run on GitHub-hosted Ubuntu 24.04 x64 and arm64 runners. Fail-fast is disabled so that evidence for both architectures is retained. The runner and Docker daemon architecture must match the target; both built images must report the target platform and execute Python on that architecture. Existing runtime package/identity/permission and observer native-binary checks run for both images on each runner. The relay fixture uses the same local images that passed those checks. Evidence artifacts identify the source commit, local image IDs, platforms and installed packages. The existing full source regression, root-only test, history, AP and context checks remain mandatory.

The first native run (52176274621) passed both full source regressions and all four native image builds and runtime package checks. Both relay fixtures stopped during container creation because the runner Docker Engine/API did not support `interface_name`. Preserve the production Compose configuration. The disposable CI runner checks Engine >= 28.1 and API >= 1.49 and, only if needed, installs Docker's signed stable packages (Engine 29.10.2); record the effective versions. The subsequent relay result remains required.

## D5.2: security and distribution

Manual and version-tag image scans cover the four service/platform combinations separately and preserve the existing severity gate and exact reviewed exceptions. D5 does not grant any additional vulnerability exception or risk acceptance. The unresolved SQLite upstream dependency remains a release blocker. The native runtime test alone does not establish security or publication readiness.

Publication is not implemented by D5.1. Before distribution, stage the exact scanned native image manifests in an approved registry, identify them by immutable manifest digests, and assemble one OCI image index per service from those digests using standard Docker tooling. Verify both descriptors and pull/run the selected digest on each native architecture. Do not rebuild after scanning or publish a platform that failed a gate. Require a separate release approval before publishing final tags. No registry credentials or package-write permissions are introduced in this step.

## D5.3: physical acceptance

Qualify an isolated monitor/observer pair on a Raspberry Pi 4 running a 64-bit OS and on the existing amd64 environment. Test startup, authenticated access, ubus/usteerd, relay, data persistence, backup/restore and rollback; record the exact revision, image IDs/digests, OS and Docker versions. Do not modify production containers or the AP configuration. The WLAN measurement client has already been exercised on ARM64, but that is not proof of the ARM64 container pair. Natural roaming and FT episode coverage remain separate tasks.
