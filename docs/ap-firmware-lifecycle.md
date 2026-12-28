# Auftrag 06 / D6 — AP inventory and targeted maintenance (v0.5.0)

Status: narrowed by maintainer 2026-12-28; implementation not started. Supersedes the broader firmware lifecycle scope in commit 6839bc129c344ede81a5a3810ebcab1230955639. Detailed design/independent architecture and security review remains pending.

## Product direction and release isolation

RoamWatch is Wireless Experience Management (DEX for OpenWrt Wi-Fi): how well does the network actually work? Core: roaming quality analysis, wireless client diagnostics and targeted actions. Do not build a configuration controller. Prefer standard upstream capabilities and only the missing integration and safety logic. Configuration/adoption/provisioning belongs to a separate controller (OpenWISP or OpenSOHO, evaluation in D7), not to RoamWatch. Mandatory usteer remains part of the maintainer's standard AP setup.

v0.4.0 remains independent: source tag v0.4.0-rc.1 and release/v0.4.0 are at a14033301ad78bf6b6d4876dff7b4f5862d05b4b. The stable release is blocked until the official Alpine SQLite corrections and unchanged qualification/publication gates pass. D6 targets v0.5.0 on development/d6. No D6/D7 changes enter the v0.4.0 release branch. No existing tag moves. No production/AP configuration changes or real reboot/upgrade without separate explicit lab-device or deployment approval.

## Mandatory scope

| ID | Deliverable | Estimate (developer hours incl. feature QA) |
|---|---|---:|
| D6.1 | Read-only AP inventory | 8–12 |
| D6.2 | Explicit individual AP reboot | 6–10 |
| D6.3 | Trigger native Attended Sysupgrade (ASU) on an individual AP, including native update check and minimal status/reconnect | 12–20 |
| D6.4 | Combined regression, lab acceptance and operational documentation | 4–6 |
| Total | v0.5.0 D6 scope | 30–48 |

Previous estimate 60–96 h; planning reduction about 50%, not a measured result. Assumes supported owut/ASU on representative devices and reuse of existing telemetry, restricted dispatcher and authorization infrastructure. Reassess after D6.2 and a real read-only owut check. No implementation-time or AI runtime guarantee.

D6.2 replaces previous D6.2a and separate discovery moves into D6.3. Previous advanced D6.3–D6.5 firmware orchestration, off-device automatic backup platform and recovery workflow are not required as separate features. Retain the basic safety gates below. D6.6 batch rollouts and D6.7 scheduled/unattended upgrades are removed from scope, not automatic future commitments. No periodic central firmware catalogue, fleet planner, custom package/firmware builder, custom-build detection system, automated rollback, controller, UCI/SSID/VLAN editor or dependency on OpenWISP/OpenSOHO.

## D6.1 — Inventory

Extend existing Access points view and API with hostname, management IP, model, board, target, OpenWrt release, revision, kernel, uptime, last report/freshness and optional native ASU availability. Distinguish firmware version from existing RoamWatch agent hash. Use allowlisted data from ubus system board / system info and boot ID, through existing telemetry (initial proposal on start and about every 300 s); additive nullable storage, bounded input, older agents and missing/stale reports supported. No full configuration dump, package binaries, serial numbers or secrets. Do not require a separate controller to obtain inventory. Do not turn inventory into an independent asset-management platform.

## D6.2 — Reboot

One explicit operator action, with AP/site identity, outage warning and active-client information where available. Reuse standard OpenWrt reboot facility via existing authenticated Observer channel and restricted SSH dispatcher. The AP-specific capability and authorization must be separately enabled; do not inherit existing ESS/client rights. Typed fixed action only, no arbitrary commands or arguments. Prevent concurrent maintenance/deploy action on same AP. Record actor, target, request ID, expiry, dispatch state and result. Do not automatically retry uncertain dispatch. Confirm reconnect and changed boot identity for the same enrolled device; distinguish offline/unknown from success. Preserve monitoring-only mode and old agent compatibility.

## D6.3 — Native ASU trigger

Functional reference: LuCI System / Attended Sysupgrade. Prefer supported owut CLI as a thin adapter rather than browser automation, custom ASU client, image pipeline or package inventory engine. Verify actual supported tool version and options on lab AP (owut not installed on every device; no silent package installation). Native check selects an explicitly displayed, compatible stable target; default to current supported stable release, not snapshots or an implicit incompatible major migration. Native upgrade requests image with the current installed package set and retains configuration. Standard ASU dependency resolution, renamed packages and release-required base package changes may affect the exact list; do not silently omit unavailable required packages. No version pin of old binaries. If required package unavailable/incompatible or native check/validation fails, abort, do not force. Accept replacement of a locally compiled standard package by target release's repository build of the same package name. No preservation of custom patches or same-name binary identity required; explicitly disclose before confirmation. This is not permission to force an unsupported device/profile, silently lose required packages, or weaken security gates.

Reuse owut native image request/build/download/verification and sysupgrade. No own ASU server, custom image upload UI, separate package planner, manual binary handling, or independent image-signing implementation. Use configured trusted ASU endpoint; no arbitrary URL supplied by browser. Keep settings, never request no-keep-settings or force options. Present target version, ASU readiness, known native warnings and standard-package replacement warning; operator explicitly confirms after native check. Bind approved target to operation; changed plan/target or validation errors require fresh approval. Reuse native preparation/install separation where appropriate, but do not build a second full state machine for the ASU build stages. Actual command/options to be qualified, including whether native check/download/upgrade handles the installed package set and verification as required.

Standard OpenWrt backup and recovery: require a current off-device configuration backup before first lab/approved upgrade (operator may use existing LuCI/sysupgrade backup; no new RoamWatch backup repository or encryption/key-management subsystem). Check standard sysupgrade preservation of necessary RoamWatch collector/dispatcher, service files, enrollment/SSH host identity, trust material and controller agents if present. Manually installed files may not be retained automatically; if required files would be lost, block the upgrade until a separately approved standard preservation/provisioning path exists. No silent editing of /etc/sysupgrade.conf, UCI, network or security settings. A config backup is not a universal firmware rollback. Lab AP must have a documented device-specific recovery path.

Use minimal shared maintenance job status and native command results: requested, checking/preparing, dispatched/running, reconnecting, completed/failed/unknown; map native results only as evidence allows. Existing local authenticated channel has short frame timeout: do not run long tasks synchronously inside it. Persist job/dispatch state, bind target and request identity, prevent replay and concurrent actions; reconcile after restart, never automatically flash again on a lost ACK. Use fresh telemetry to verify actual target firmware, changed boot ID, agent/management reachability and basic radio/usteer availability. Unknown is not success; detailed roaming quality is measured separately by existing RoamWatch functions, not a bespoke upgrade acceptance engine.

## D6.4 — QA and release gates

Maintain existing authentication, host pinning, action freshness, bounded input, audit, default-disabled AP-wide actions and independent architecture/security review. Existing capabilities station.read/steer/deploy and ESS-scoped authorization do not grant reboot/upgrade. Add only required explicit verbs; no general shell or broad administrative credential, no secret logs, no automatic retry after uncertain dispatch. Older agent/observer versions must fail closed for unsupported actions.

Lab QA: read-only inventory/missing data; native owut check with no flash; explicit reboot and upgrade on approved representative test APs with recovery available; verify current package intent, standard package replacement, config/agent preservation, boot identity and reconnect. Negative cases include stale/wrong target, unauthorized action, replay/conflicting job, unsupported ASU, unavailable required packages, failed native verification, backup absent, lost ACK and reconnect timeout. Existing amd64/arm64 regressions and security gates unchanged. No production deployment by CI.

## D7 boundary and architecture review

D6 standalone is retained even without a configuration controller; D7 is a separate evaluation, not a dependency. If a controller offers the same action, prefer optional delegation to its supported API rather than duplicate concurrent action execution. One action owner per device/operation, no independent configuration writer in RoamWatch. See [D7 controller integration evaluation](controller-integration-evaluation.md). Independent Astra review requested earlier remains pending; no claim it ran. Review AP-wide RBAC, fixed dispatcher, async replay/timeout, native ASU trust, backup/preservation and release isolation before enabling actions. Source references: observer_actions.py, browser_security.py, ap-roamwatch-ssh.sh, docs/observer-channel.md.

## Upstream references (checked 2026-12-28)

- https://github.com/openwrt/asu/
- https://github.com/efahl/owut
- https://lists.openwrt.org/pipermail/openwrt-announce/2026-March/000081.html
- https://openwrt.org/docs/guide-user/installation/generic.sysupgrade

Upstream ASU documents retaining the package selection and settings; actual support, package normalization and preservation of local files must be validated on the device. No access to or changes on the maintainer's local LuCI endpoint were needed for this planning revision.

## D6.1a implementation increment

The station collector now emits a bounded version-1 system_inventory report at startup and roughly every 300 seconds using read-only system board/info. The authenticated ingress checks the existing AP identity and management address. The monitor stores one latest report per reported IPv4 address (2048-row cap and existing retention), distinguishes trust and freshness, and does not attach it to a conflicting agent hostname or a grouped multi-IP topology entry. Existing agent and radio reports remain independent. The existing Access points UI displays reported firmware/model plus expandable details and uptime at report, not estimated live uptime. No action authorization follows from inventory, and legacy reports remain unverified or inventory-bound. Synthetic tests added; native CI and real AP acceptance still pending. No firmware checks, reboot or configuration changes in this increment.

## D6.1b qualification record (2026-12-28)

CI [52289138084](https://github.com/gstammw/roamwatch/actions/runs/52289138084) on source 6e9bc3ee8ee1e5f370f8d35e840bdbf979ced5a7 passed all five jobs. Logs reviewed: both native source matrices collected 386 tests, 385 passed unprivileged and the single designated root-only test passed separately. All six added inventory tests, native container builds, isolated Compose relay and local multiarch index checks passed. Earlier runs failed on the exact expected regression count (380 vs expanded suite); the gate was updated to 386, not removed. No security release qualification is implied by a branch push.

Next gate: explicitly selected test AP, local native collector smoke test only. The manual helper tests the actual inventory function with the native ubus/jsonfilter/jshn tools; it does not start the collector loop, contact a monitor, use the actual management IP, or change configuration. It checks the fixed collector SHA256, compares native fields and the uptime bounds, checks boot identity locally without printing it, and detects owut presence without invoking it. Use a copy of ap-station-telemetry.sh from the exact tested commit above. Run tests/check-ap-system-inventory.sh with the copy as its only argument. Record missing fields and the PASS/FAIL output; no claim of end-to-end hardware qualification from this local smoke test alone. After this, qualify real report ingestion in an isolated monitor if needed. No live AP access or result has yet been obtained; no production agent install or re-enrollment authorized.

D6.2 must not treat a self-reported inventory boot ID/IP/hostname as action authorization or definitive completion evidence. Reboot identity must be bound to the existing enrolled and host-pinned device; authenticated fresh observation or a separately verified pinned SSH query is needed for completion. Independent architecture review still pending.
