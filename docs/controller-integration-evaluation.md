# Auftrag 07 / D7 — Controller integration evaluation (after D6)

Status: evaluation mandate, no controller chosen, no integration implementation or release tag authorized. Maintainer direction 2026-12-28: Wireless Experience Management / DEX for OpenWrt Wi-Fi; how well does the network actually work? RoamWatch focuses on roaming quality, wireless client diagnosis and targeted actions. No central configuration controller development. D7 is separate from v0.5.0 delivery; a subsequent version (previously proposed v0.6.0) is not committed until evaluation yields a useful integration scope.

## Responsibilities

OpenWISP or OpenSOHO owns AP adoption, provisioning, configuration templates/profiles, VLANs, SSIDs, radios, security, usteer desired settings, config deployment and rollback. The current master framework remains until the selected controller is qualified; prospective bootstrap/recovery reduction is a separate decision. RoamWatch remains independently functional with existing telemetry/Observer and no controller dependency. It owns actual WLAN experience analysis: FT/BTM, sticky clients, ping-pong, client diagnostics and targeted actions. D6 supplies read-only inventory, reboot and native ASU triggering without a controller. In integrated mode prefer supported action delegation where useful and prevent concurrent maintenance by two systems. Never maintain competing UCI desired state.

## Existing firmware/reboot capabilities — source review 2026-12-28

- OpenWISP 26.09 Firmware Upgrader provides single and mass upgrades, status, retries and REST API; its documented standard workflow uploads an image to a build then selects that image for a device. Native sysupgrade preserves settings with the applicable flags; do not equate this with automatic ASU request of that device's installed package set. A supported native ASU integration was not established in the inspected documentation. OpenWISP also has a reboot command and API; extension/delegation of native owut may be evaluated without general shell access in RoamWatch.
- OpenSOHO explicitly excludes central firmware updates and refers to manual per-device Attended Sysupgrade. Reboot capability not established in inspected docs. Its controller uses OpenWISP agents and has a monitoring REST API. Check its actual capabilities and authorization boundaries rather than assume full OpenWISP API compatibility.
- RoamWatch need not reproduce either controller's firmware management. Its thin native ASU action addresses standalone operation and per-device package selection. No own image repository/build pipeline.

References:
- https://openwisp.io/docs/26.09/firmware-upgrader/user/intro.html
- https://openwisp.io/docs/26.09/firmware-upgrader/user/quickstart.html
- https://openwisp.io/docs/dev/firmware-upgrader/user/rest-api.html
- https://openwisp.io/docs/26.09/controller/user/shell-commands.html
- https://github.com/rubenbe/opensoho
- https://opensoho.github.io/docs/

## Evaluation packages

| ID | Deliverable |
|---|---|
| D7.1 | Fit/gap: current versions, documented APIs, resource/operational cost, adoption/config ownership, licensing, native reboot/ASU versus uploaded image workflow. |
| D7.2 | Isolated coexistence pilot: both agents, existing DSA and management reachability, selected full hostapd/wpad, mandatory usteer, SSID-specific assisted/non-enforcing and IoT-excluded behavior; no production adoption or master framework rewrite. |
| D7.3 | Read-only integration feasibility: stable device/site/SSID/BSSID mapping, inventory overlap, expected configuration/profile and deployment revision/time if actually exposed; minimal scoped API access, no secrets. |
| D7.4 | Wireless policy effectiveness: compare expected WLAN behavior to reported runtime settings and observed client experience, correlate change timestamps and roaming events without inferring causality solely from correlation; distinguish missing, stale, mismatch and confirmed observations. |
| D7.5 | Evaluate targeted action handoff (reboot/ASU and relevant diagnostics), identity/permissions and exclusive maintenance ownership; decision on independent operation, deep links, read-only adapter or explicitly approved narrow action integration. |
| D7.6 | Decision record with evidence, benefits, limitations, cost/effort and recommendation; no implementation until approval. |

Planning estimate: 12–20 developer hours for evaluation and a narrow isolated lab coexistence/API feasibility pilot (assumes available test controller/AP; setup or hardware incompatibility may add time). Optional later read-only integration estimated 8–16 h as a provisional planning range, separately approve/re-estimate after D7.6. No promise of full configuration parity or write integration. Prefer simplest useful option, including no integration if no measurable benefit.

## Meaning of effective WLAN policy deviation

Not general UCI configuration drift or centralized compliance. RoamWatch already has a limited read-only comparison: monitor.py policy_status / site_inventory reads expected_usteer from config/sites.json, compares allowlisted reported values, distinguishes missing/different/stale; wifi.py KICK_SETTINGS checks zero roam_scan_snr, roam_trigger_snr, min_snr and disabled load_kick_enabled. Dashboard displays usteer Runtime configuration, local BSS coverage/SSID filter and site policy comparison. It does not prove a specific client roamed or that every policy is enforced. Keep existing functionality.

D7 evaluates if expected profile can optionally be read from selected controller instead of maintaining duplicate desired settings. Example: intended non-enforcing roaming but effective runtime reports signal kick threshold enabled; IoT SSID expected excluded but BSS participation is reported; FT configured in a BSS but client negotiated non-FT (a diagnostic observation, not automatically a config error). Distinguish per-BSS 802.11r/v/k configuration and client negotiation from daemon-global usteer parameters and SSID participation filter. Missing/stale values unknown, not drift. No automatic remediation or remote configuration in RoamWatch. If controller cannot expose trustworthy intended values, retain existing site baseline and mark comparison limited.

## Guardrails

Evaluation only, lab only on explicit approval; no production/AP config changes, controller adoption, credentials or integration deployment without approval. Use standards and upstream APIs. No new controller, general-purpose UCI manager, duplicated template engine, fork or general shell. No change to v0.4.0 release line/security hold. D6 remains independent of D7.
