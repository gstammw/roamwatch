# Auftrag 06 / D6 — AP inventory and targeted maintenance (v0.5.0)

Status (2026-12-28): D6.1 implemented and qualified on the approved lab AP. CI, the native collector smoke test and the direct AP-to-monitor qualification passed. D6.2–D6.4 remain open. This scope supersedes commit 6839bc129c344ede81a5a3810ebcab1230955639.

## Product direction and release isolation

RoamWatch is Wireless Experience Management (DEX for OpenWrt Wi-Fi): how well does the network actually work? Core: roaming quality analysis, wireless client diagnostics and targeted actions. Do not build a configuration controller. Prefer standard upstream capabilities and only the missing integration and safety logic. Configuration/adoption/provisioning belongs to a separate controller (OpenWISP or OpenSOHO, evaluation in D7), not to RoamWatch. Mandatory usteer remains part of the maintainer's standard AP setup.

v0.4.0 remains independent: source tag v0.4.0-rc.1 and release/v0.4.0 are at a14033301ad78bf6b6d4876dff7b4f5862d05b4b. The stable release is blocked until the official Alpine SQLite corrections and unchanged qualification/publication gates pass. D6 targets v0.5.0 on development/d6. No D6/D7 changes enter the v0.4.0 release branch. No existing tag moves. No production/AP configuration changes or real reboot/upgrade without separate explicit lab-device or deployment approval.

## Mandatory scope

| ID | Deliverable | Estimate (developer hours incl. feature QA) |
|---|---|---:|
| D6.1 | Read-only AP inventory | 8–12 |
| D6.2 | Explicit individual AP reboot | 6–10 |
| D6.3 | Native Attended Sysupgrade (ASU) for an individual AP within its installed stable release series | 12–20 |
| D6.4 | Combined regression, lab acceptance and operational documentation | 4–6 |
| Total | v0.5.0 D6 scope | 30–48 |

Previous estimate 60–96 h; planning reduction about 50%, not a measured result. Assumes supported owut/ASU on representative devices and reuse of existing telemetry, restricted dispatcher and authorization infrastructure. Reassess after D6.2 and a real read-only owut check. No implementation-time or AI runtime guarantee.

D6.2 replaces previous D6.2a and separate discovery moves into D6.3. Previous advanced D6.3–D6.5 firmware orchestration, off-device automatic backup platform and recovery workflow are not required as separate features. Retain the basic safety gates below. D6.6 batch rollouts and D6.7 scheduled/unattended upgrades are removed from scope, not automatic future commitments. No periodic central firmware catalogue, fleet planner, custom package/firmware builder, custom-build detection system, automated rollback, controller, UCI/SSID/VLAN editor or dependency on OpenWISP/OpenSOHO.

## D6.1 — Inventory

Extend existing Access points view and API with hostname, management IP, model, board, target, OpenWrt release, revision, kernel, uptime, last report/freshness and optional native ASU availability. Distinguish firmware version from existing RoamWatch agent hash. Use allowlisted data from ubus system board / system info and boot ID, through existing telemetry (initial proposal on start and about every 300 s); additive nullable storage, bounded input, older agents and missing/stale reports supported. No full configuration dump, package binaries, serial numbers or secrets. Do not require a separate controller to obtain inventory. Do not turn inventory into an independent asset-management platform.

## D6.2 — Reboot

One explicit operator action, with AP/site identity, outage warning and active-client information where available. Reuse standard OpenWrt reboot facility via existing authenticated Observer channel and restricted SSH dispatcher. The AP-specific capability and authorization must be separately enabled; do not inherit existing ESS/client rights. Typed fixed action only, no arbitrary commands or arguments. Prevent concurrent maintenance/deploy action on same AP. Record actor, target, request ID, expiry, dispatch state and result. Do not automatically retry uncertain dispatch. Confirm reconnect and changed boot identity for the same enrolled device; distinguish offline/unknown from success. Preserve monitoring-only mode and old agent compatibility.

### D6.2 design review (2026-12-29)

An independent review checked the source at `f88e80b94762cad3f15be176a6879a5c2f2567c2`. Implement D6.2 in the following order. The first increment fixes the existing legacy browser rights and default Observer capabilities to their current sets.

| Boundary | Implementation and release gate |
| --- | --- |
| Browser approval | Require an exact AP and site grant with the authenticated proxy identity. Resolve the AP through its enrollment and present its site, the outage and a fresh client count when available. Bind a short-lived, single-use confirmation to the actor, session, operation, AP enrollment and boot baseline. Reuse the origin, CSRF, authenticated body and bounded JSON checks. Revalidate permission and target at handoff. |
| Observer channel | Declare the reboot capability only with explicit Monitor and Observer configuration and a compatible AP enrollment. Negotiate the maintenance reply field in the authenticated exchange. Preserve the existing reply shape for older Observers. Execute outside the four-second exchange timeout and remove maintenance results from the retained snapshot. |
| AP dispatcher | Use a separately enrolled restricted SSH role and an exact host-key pin. Existing deploy and station-only keys keep their current verbs. Restrict the reboot role to fixed read-only boot probes and a typed reboot request, with no operator-controlled native arguments. Use the OpenWrt [procd reboot operation](https://lxr.openwrt.org/source/procd/system.c#0479). Recheck the boot baseline under the AP lock immediately before calling it. |
| AP reservation | Reserve the canonical AP across deploy and maintenance paths, including group deploy. Bind each job to the observer, AP enrollment generation and host-key pin. Share the local AP lock with the direct installer, which currently bypasses the remote dispatcher. Keep the reservation through reconnect or recorded operator reconciliation. An expired deadline alone cannot release an uncertain mutation. |
| Durable handoff | Reserve the AP and record approval in one durable transaction, using the command-audit database as the proposed authoritative store. Compare and set the approved state to handed off before returning work. Failure after that commit, including a rollback of the separate monitor snapshot transaction, must leave the action ineligible for redispatch. Reconcile outstanding work after restart or restore before re-enabling new mutations. |
| Reconnect evidence | Record dispatch outcome separately from observed effect. Compare valid boot identities from fresh fixed SSH probes using the same AP enrollment and pinned key before and after the operation. Record a changed boot identity as observed even if dispatch acknowledgement is unavailable. Use the authorized management reconnect and available agent evidence for completion. An SSH error, successful command response or D6.1 inventory snapshot alone provides insufficient evidence for completion. |

Run isolated tests with a stub for the native reboot call. Cover missing opt-in or incompatible peers, legacy and cross-site rights, unchanged old enrollment keys, wrong AP or pin, expired or reused approval, parallel deploy in both orders (including the direct path), unavailable audit storage and transaction rollback. Simulate lost command and result replies, restarts and stale or wrong-device boot evidence. Assert zero native calls for rejected requests and at most one for an accepted request. Require a reviewed implementation and passing native CI on both architectures before seeking separate approval for a real lab reboot.

### D6.2 AP reservations and durable handoff

The audit database reserves each canonical deployment address in the same transaction that records approval. A pending AP operation also blocks a conflicting group approval. The Monitor verifies and hands off the reserved job once. If the separate Monitor transaction rolls back after the audit commit, the same request remains ineligible for delivery.

A successful deployment result releases the reservation. A reported failure also releases it when the Observer can confirm the remote command ended or the deployment never started. Transport loss, a local timeout or a failure reported by an older Observer without completion evidence retains the reservation. A late authenticated, definitive result can release a reservation after the Monitor stops displaying the job as running. If audit storage is temporarily unavailable, the Monitor still records fresh observations and the Observer keeps the unacknowledged result for a later exchange. An expired approval that never reached handoff can be reclaimed.

Existing audited deployments with an unresolved pre-migration handoff or an old error without completion evidence also block their AP. An authenticated definitive result can resolve either case. Other unresolved cases require operator reconciliation before this path is put into service.

The central protection covers Monitor/Observer work. The direct installer and the restricted SSH dispatcher acquire the same local AP lock. The updated dispatcher returns a distinct error status when its installer exits normally with an error. When either wrapper or its installer is interrupted, the local lock is retained for reconciliation. The local interruption guarantee requires the updated dispatcher on the device. The reboot action must use this lock and bind the management address to the enrolled AP before taking the reservation.

### D6.2 AP-side reboot adapter and offline reconciliation

Install the standalone AP adapter as the root-owned executable `/etc/roamwatch-reboot-v1` during explicitly approved enrollment. The reboot-only key requires a separate SSH key entry with that exact forced command and the standard forwarding and terminal restrictions. Bind its SSH transport to the approved AP host key. Keep the executable at its dedicated path so re-enrollment or rollback of the ordinary dispatcher at `/etc/roamwatch-ssh` cannot change the matching key's permissions.

The role accepts exactly `roamwatch-boot-evidence` and `roamwatch-reboot <BOOT_ID>`. A boot probe returns the current Linux boot UUID. A reboot request must match that UUID under the same AP-local lock used by both deploy paths. The dispatcher calls the fixed OpenWrt procd reboot method. It keeps the lock once the native request is attempted. Exit status 0 indicates acceptance of the native request. Status 70 indicates an uncertain outcome. Completion requires an authenticated reconnect to the same pinned device with a new boot identity.

List unresolved deployments from the audit database. Use the same audit volume as the Monitor.

```sh
python /app/monitor.py list-unresolved-deployments
```

For manual reconciliation, stop the Observer for this installation so it discards pending work, stop the Monitor and verify independently that the selected AP and its installer are idle. Run the command with the Monitor's service identity and its actual audit and Observer channel volumes. The command holds the same directory lock as the Monitor's private Observer listener. Its confirmation options record the operator's assertions about isolation and AP state.

```sh
python /app/monitor.py reconcile-deployment \
  --ap AP_ADDRESS --job-id JOB_ID --confirm-offline --confirm-ap-idle
```

The audit transaction records reconciliation and releases only the reservation belonging to that command. It preserves the unknown outcome of the original deployment and leaves the job ineligible for delivery. AP-local lock recovery is a separate operator action after the same quiescence check. An authenticated definitive result can still resolve an earlier unresolved job through the ordinary Observer path.

### D6.2 Monitor and Observer integration

The Access points view offers a single-device restart for an exact proxy grant on a currently enrolled AP. Opening the confirmation requests a fresh boot probe through the private Observer channel. The dialog displays the management address, site, expected service interruption and observed active client count when available. Confirm within 25 seconds of the probe. The confirmation is bound to the operator session, enrollment generation, host pin and boot ID. The Monitor rechecks the grant at handoff. An accepted request is handed off once, and the Observer repeats only read-only probes after the single reboot attempt.

Keep the feature off unless the instance is explicitly approved. To configure an approved isolated instance:

1. Select the private Observer channel and a proxy policy with MFA enabled. In its `aps` map enroll the exact management IPv4 and site. Add a separate grant such as `"reboot_grants": {"lab-operator": [{"ap": "192.0.2.23", "site": "lab"}]}` in the proxy policy. Existing view, ESS, steer and deploy grants provide no restart permission.
2. Keep the enrollment JSON out of Git. Map each management address to `{"generation": "lab-gen-01", "pin": "SHA256:..."}` using the independently verified Ed25519 host-key fingerprint from the AP. Each address needs a distinct host pin. Replace the generation when re-enrolling. Use only a separate key authorized by the dedicated AP adapter. Stage it with the existing Observer SSH staging procedure into a **separate** runtime generation. Its `known_hosts` needs exact `IPv4 ssh-ed25519 key` entries, one per line. Keep the root-owned forced-command path and SSH restrictions described above.
3. Append `compose.reboot.yaml` to the approved Compose configuration and set `ROAMWATCH_AP_REBOOT_TARGETS` to the absolute enrollment file and `ROAMWATCH_AP_REBOOT_SSH_DIR` to the separate staged directory. The overlay mounts the enrollment file read-only for both services and the SSH files read-only for the Observer only. Both services must be on the audited build. Verify the effective configuration before starting the isolated instance.

The Observer verifies the same host pin and baseline before the single attempted dispatch. Completion requires an authenticated reconnect with a valid changed boot ID within the 120-second window. An accepted command without that evidence is unresolved, as is a lost result. The audit keeps the reservation across Monitor restarts and the Observer never retries the mutation. Check status and the audit before starting another operation. The local offline tools `list-unresolved-reboots` and `reconcile-reboot` use the same exact AP/job check, independent idle verification and offline prerequisite as deployment reconciliation.

An application or input-only test cannot qualify a device. Native Dropbear enrollment, the AP reconnect and a separately approved physical restart are part of lab qualification.

The adapter is a device-side prerequisite for D6.2. The Monitor approval route, AP-specific Observer enrollment and dispatch, and verified reconnect state remain separate implementation and device qualification gates.

## D6.3 — Native ASU trigger

Functional reference: LuCI System / Attended Sysupgrade. Prefer supported owut CLI as a thin adapter rather than browser automation, custom ASU client, image pipeline or package inventory engine. Verify actual supported tool version and options on lab AP (owut not installed on every device; no silent package installation). Offer the latest compatible stable patch within the installed release series, for example 25.12.6 to 25.12.7. Require a strictly newer stable patch with the same first two version components. Show the exact patch version and revision before approval. An AP already at the latest compatible patch is up to date. A failed native check leaves update availability undetermined. Release-series changes, release candidates and snapshots are outside the D6.3 update path.

The [native target check](../scripts/check-ap-firmware.py) is a lab tool for an approved AP with existing non-interactive root SSH and an independently verified host key. From a Linux lab host with OpenSSH and Python 3, run:

```sh
python3 scripts/check-ap-firmware.py 192.0.2.23 --show-native
```

Replace the example address with the approved AP address. Use `--show-native` when reviewing the native package report and keep that output private. The check reads the installed release and revision from `ubus`, skips non-Stable releases and reports a missing `owut` separately. It runs `owut check --verbose --version-to` for the installed series. A newer target requires an exact version and revision, a matching source release and a successful native verdict. `up_to_date` means the same firmware patch and revision, even if package-only updates are available. `check_failed` leaves firmware availability unknown. An eligible target is input to later package review and image validation. The lab command only checks metadata and lets `owut` use its temporary working files. The Monitor and Observer upgrade path still requires implementation.

Request the current top-level packages at their target versions and retain configuration. Let native ASU resolve dependencies and standard package changes. Review any disappearance or replacement of an explicitly installed package before approval. Block the operation if there is no verified replacement for a required package. Check the built manifest for the required packages and variants. Preserve the full hostapd-mbedtls variant for APs, the full wpad-mbedtls variant for Mesh or STA, and usteer where required by the device profile. A native check or validation failure blocks the flash. Accept replacement of a locally compiled standard package by target release's repository build of the same package name. No preservation of custom patches or same-name binary identity required; explicitly disclose before confirmation. This is not permission to force an unsupported device/profile, silently lose required packages, or weaken security gates.

Reuse owut native image request/build/download/verification and sysupgrade. No own ASU server, custom image upload UI, separate package planner, manual binary handling, or independent image-signing implementation. Custom package matching across release series is outside the D6.3 scope. Use configured trusted ASU endpoint; no arbitrary URL supplied by browser. Keep settings, never request no-keep-settings or force options. Present target version, ASU readiness, known native warnings and standard-package replacement warning; operator explicitly confirms after native check. Bind approved target to operation; changed plan/target or validation errors require fresh approval. Reuse native preparation/install separation where appropriate, but do not build a second full state machine for the ASU build stages. Actual command/options to be qualified, including whether native check/download/upgrade handles the installed package set and verification as required.

Standard OpenWrt backup and recovery: require a current off-device configuration backup before first lab/approved upgrade (operator may use existing LuCI/sysupgrade backup; no new RoamWatch backup repository or encryption/key-management subsystem). Check standard sysupgrade preservation of necessary RoamWatch collector/dispatcher, service files, enrollment/SSH host identity, trust material and controller agents if present. Manually installed files may not be retained automatically; if required files would be lost, block the upgrade until a separately approved standard preservation/provisioning path exists. No silent editing of /etc/sysupgrade.conf, UCI, network or security settings. A config backup is not a universal firmware rollback. Lab AP must have a documented device-specific recovery path.

Use minimal shared maintenance job status and native command results: requested, checking/preparing, dispatched/running, reconnecting, completed/failed/unknown; map native results only as evidence allows. Existing local authenticated channel has short frame timeout: do not run long tasks synchronously inside it. Persist job/dispatch state, bind target and request identity, prevent replay and concurrent actions; reconcile after restart, never automatically flash again on a lost ACK. Use fresh telemetry to verify actual target firmware, changed boot ID, agent/management reachability and basic radio/usteer availability. Unknown is not success; detailed roaming quality is measured separately by existing RoamWatch functions, not a bespoke upgrade acceptance engine.

## D6.4 — QA and release gates

Maintain existing authentication, host pinning, action freshness, bounded input, audit, default-disabled AP-wide actions and independent architecture/security review. Existing capabilities station.read/steer/deploy and ESS-scoped authorization do not grant reboot/upgrade. Add only required explicit verbs; no general shell or broad administrative credential, no secret logs, no automatic retry after uncertain dispatch. Older agent/observer versions must fail closed for unsupported actions.

Lab QA: read-only inventory/missing data; native owut check with no flash; explicit reboot and upgrade on approved representative test APs with recovery available; verify current package intent, standard package replacement, config/agent preservation, boot identity and reconnect. Cover a same-series stable patch and an AP already at the latest patch. Negative cases include a different release series, snapshot or release candidate, downgrade, stale or wrong target, unauthorized action, replay or conflicting job, unsupported ASU, invalid metadata, unavailable required package or wrong package variant, failed native verification, absent backup, lost ACK and reconnect timeout. Existing amd64/arm64 regressions and security gates unchanged. No production deployment by CI.

## D7 boundary and architecture review

D6 standalone is retained even without a configuration controller; D7 is a separate evaluation, not a dependency. If a controller offers the same action, prefer optional delegation to its supported API rather than duplicate concurrent action execution. One action owner per device/operation, no independent configuration writer in RoamWatch. See [D7 controller integration evaluation](controller-integration-evaluation.md). The independent D6.2 design review is recorded above. Review the implemented AP-wide RBAC, fixed dispatcher, asynchronous replay and timeout handling before enabling actions. The D6.3 review must also cover native ASU trust, backup and preservation. Preserve release isolation. Source references: observer_actions.py, browser_security.py, ap-roamwatch-ssh.sh, docs/observer-channel.md.

## Upstream references (checked 2026-12-28)

- https://github.com/openwrt/asu/
- https://github.com/efahl/owut
- https://lists.openwrt.org/pipermail/openwrt-announce/2026-March/000081.html
- https://openwrt.org/docs/guide-user/installation/generic.sysupgrade

Upstream ASU documents retaining the package selection and settings; actual support, package normalization and preservation of local files must be validated on the device. No access to or changes on the maintainer's local LuCI endpoint were needed for this planning revision.

## D6.1a implementation increment

The station collector now emits a bounded version-1 system_inventory report at startup and roughly every 300 seconds using read-only system board/info. The authenticated ingress checks the existing AP identity and management address. The monitor stores one latest report per reported IPv4 address (2048-row cap and existing retention), distinguishes trust and freshness, and does not attach it to a conflicting agent hostname or a grouped multi-IP topology entry. Existing agent and radio reports remain independent. The existing Access points UI displays reported firmware/model plus expandable details and uptime at report, not estimated live uptime. No action authorization follows from inventory, and legacy reports remain unverified or inventory-bound. Synthetic tests cover processing and rendering. Real AP-to-monitor acceptance is tracked below. No firmware checks, reboot or configuration changes in this increment.

## D6.1b qualification record (2026-12-28)

CI [52289138084](https://github.com/gstammw/roamwatch/actions/runs/52289138084) on source 6e9bc3ee8ee1e5f370f8d35e840bdbf979ced5a7 passed all five jobs. Logs reviewed: both native source matrices collected 386 tests, 385 passed unprivileged and the single designated root-only test passed separately. All six added inventory tests, native container builds, isolated Compose relay and local multiarch index checks passed. Earlier runs failed on the exact expected regression count (380 vs expanded suite); the gate was updated to 386, not removed. No security release qualification is implied by a branch push.

CI [52290137936](https://github.com/gstammw/roamwatch/actions/runs/52290137936) on source `41574a852b8ec23bd85bcb7c681d5542a29f27ab` also passed all five jobs.

The maintainer ran [the native smoke test](../tests/check-ap-system-inventory.sh) on the selected OpenWrt lab AP using the collector from `6e9bc3ee8ee1e5f370f8d35e840bdbf979ced5a7` (SHA-256 `5cfe1df72f322bc6e5555fee2c173de31c50373dcf0af647869ca2144f799f26`). **PASS:** seven board fields matched, reported uptime was between the two native readings, and boot identity matched locally. The collector function ran without its main loop. No report was sent. The tested firmware was a snapshot and `owut` was absent. The native collector gate is complete for this device and collector revision.

### D6.1 AP-to-monitor qualification — PASS (2026-12-28)

The verified collector and monitor were sourced from `41574a852b8ec23bd85bcb7c681d5542a29f27ab`. The collector SHA-256 was `5cfe1df72f322bc6e5555fee2c173de31c50373dcf0af647869ca2144f799f26`. The lab runner was based on `f88e80b94762cad3f15be176a6879a5c2f2567c2`, which passed [CI run 52323946774](https://github.com/gstammw/roamwatch/actions/runs/52323946774).

The isolated monitor received exactly one native system inventory report directly from the approved lab AP over mTLS. The runner verified ingress, the SQLite snapshot and the authenticated status API before the browser check. The dashboard displayed **Authenticated AP report** and the system inventory. Current radio data was absent, as expected for a single inventory report. The maintainer confirmed the browser check, Docker lab cleanup and removal of the temporary AP OpenSSL directory.

The approved test wrapper used the OpenSSL command-line utility from the official OpenWrt snapshot feed in a separate APK root under `/tmp`. The wrapper used BusyBox-compatible ASCII ranges for hostname case conversion and the OpenWrt package architecture.

#### Procedure for repeat qualification

Use the reviewed collector and a monitor built from the full source SHA above. Record the monitor image ID and the collector hash. Use a disposable lab instance with fresh private data and audit storage, a separate read-only configuration directory, a loopback-only browser endpoint with temporary credentials, and no Observer control channel or deploy capability. Never mount production volumes or credentials. Start with an empty `ap_system_inventory` table and confirm the web endpoint and intended ingress are ready.

For the approved temporary direct mTLS path, use [the opt-in lab runner](../tests/check-ap-system-inventory-e2e.sh) on an isolated Linux Docker host with a local rootful Docker Engine 28 or newer, Git, Python 3, OpenSSL and an existing host-key-verified SSH shell to the designated test AP. The test AP must already provide the native collector dependencies and OpenSSL client commands. The source clone must contain the pinned commit. Supply real lab parameters locally and choose a disposable browser password when prompted.

```bash
bash tests/check-ap-system-inventory-e2e.sh SOURCE_CLONE AP_SSH_TARGET AP_IPV4 SYSLOG_HOSTNAME LAB_IPV4
```

The runner checks the actual AP address, syslog hostname and route before creating the monitor. It generates short-lived lab certificates, stages the sender only in AP temporary storage, verifies one admitted report against SQLite and the read API, and waits for manual browser confirmation on the host's loopback web port. For a remote lab host, forward that port through an existing SSH connection. The runner cleans up its own containers, volumes, network, image and temporary files. Shared build cache may remain. A Docker, SSH or TLS preflight failure prevents qualification of that run.

Prefer an existing authorized isolated transport. For a direct authenticated test, admit only the selected lab AP on the lab listener. Use the [existing mTLS ingress](ap-ingress.md), server certificate verification, a client certificate bound to the lab AP ID, and a private registry containing the matching certificate pin, syslog hostname and management IPv4 claim. The registry requires at least one radio declaration, although the AP-wide report carries no radio claims. Set its telemetry policy to `secure_required` and keep the plaintext listener unexposed. A temporary transport or AP-side changes require separate maintainer approval. Disposable lab trust material must stay separate from the active enrollment.

Generate a single fresh `system_inventory` frame by calling the verified native collector function on the AP with its authorized management address and ordinary `wifi-monitor-telemetry` syslog header. Use an existing approved sender or the separately approved temporary path. Do not start the agent main loop: `--inventory-only` emits BSS mappings, and a one-shot `stations` run also samples other telemetry and can reach the active relay. Never fall back to plaintext on mTLS failure.

1. Check that the isolated ingress admits the one AP telemetry frame. An ingress counter alone is insufficient.
2. Read `ap_system_inventory` from `/data/monitor.sqlite3` in read-only mode. Require one row for that AP, a receipt time after the start of the test, and a snapshot matching the native frame. Compare the boot identity locally without printing it.
3. Authenticate to `GET /api/status?view=aps`. Find the AP by its single management address in `access_points`. Require the same inventory and receipt time, `period=300`, `fresh=true` and the expected source. For the authenticated gate require `trust=mtls`. A legacy source can only be inventory-bound or unverified; shadow TLS does not persist the TLS copy.
4. Open **Access points** in the isolated dashboard and expand **System inventory**. Verify the firmware/model, details, uptime at report, receipt time and **Authenticated AP report** label. Radio data can be absent for this single-frame test.
5. Tear down the lab instance and remove its temporary volumes and credentials. Retain only the pinned revisions and pass/fail results. Keep management addresses, boot IDs, keys, payloads, logs and other device identifiers out of public evidence.

A native frame copied from the device and replayed from the lab host can validate this monitor processing chain with real device data. It does not qualify the AP-to-monitor transport. Document the path actually exercised.

D6.2 must not treat a self-reported inventory boot ID/IP/hostname as action authorization or definitive completion evidence. Reboot identity must be bound to the existing enrolled and host-pinned device; authenticated fresh observation or a separately verified pinned SSH query is needed for completion. The D6.2 design review is recorded above. The implementation and device-action gates remain open.
