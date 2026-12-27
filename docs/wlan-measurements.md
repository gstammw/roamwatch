# Opt-in WLAN measurements on Linux

This pilot measures from one Linux WLAN client to a wired UDP echo service. A second Linux host on Ethernet can measure the same echo service concurrently as a control. Each session requires explicit foreground starts. The monitor imports results from a local file and displays them under **WLAN measurements**. APs, phones, Compose and the monitor start no measurement process. Android and iOS, physical WLAN timing, and production use require separate acceptance.

## Prepare an isolated lab

Use three Linux endpoints with direct Layer 2 reachability on an isolated test network, three distinct private IPv4 addresses, Python 3 and `iw` on the WLAN client. Use an authenticated WLAN profile. List each approved BSSID in that ESS. The selected address must be the primary IPv4 address of the named interface. The reflector and wired reference require physical Ethernet interfaces with carrier. Bind only the designated private reflector address. Allow its UDP port at the lab firewall only from the two exact test sources. Keep the ticket, calibration and output files outside the checkout and distribute tickets privately. Use only permissions needed for `SO_BINDTODEVICE` on the lab kernel.

On the designated operator machine, issue a one-time ticket. This example uses synthetic lab values. Prepare the private file transfer and commands before issuance. Starts are scheduled 45 seconds after issuance and rely on the lab clocks being close enough for the sessions to overlap.

```sh
python3 wlan_probe.py issue --ess 'Lab WLAN' \
  --bssid 02:00:00:00:01:01 --bssid 02:00:00:00:01:02 \
  --reflector 10.77.0.1 --wlan 10.77.0.2 --reference 10.77.0.3 \
  /private/lab/session.json
```

Use one trusted lab account with a stable absolute `HOME` on each endpoint. The home directory must be owned by that account and must not be writable by group or others. Use a persistent local filesystem that supports exclusive creation and directory sync. The final home and state directory components must be real directories. Keep this account and home fixed across restarts.

Open an interactive terminal on each endpoint. Copy the ticket privately with mode `0600` and start the three commands on their respective endpoints.

```sh
python3 wlan_probe.py reflect --interface enp1s0 /private/lab/session.json
python3 wlan_probe.py reference --interface enp1s0 /private/lab/session.json /private/lab/reference.json
python3 wlan_probe.py wlan --interface wlan0 /private/lab/session.json /private/lab/wlan.json
```

Press Enter on the WLAN terminal to mark the observed episode. Allow at least 10 seconds before the episode and 15 seconds after it within the session. Use Ctrl-C for early stop. Results flag uncovered windows, skipped sends and unresolved requests. Each run creates a new report file with mode `0600`.

The default profile is 50 ms for 120 seconds, capped at 300 seconds. Select FT at ticket issuance using `--ft` and add `--confirm-ft` to both test endpoints. The WLAN FT profile uses 20 ms for at most 60 seconds and the wired reference keeps the 50 ms interval. The local deadline includes the reply observation window. The Linux client requires both socket binding to the interface and source address and directly attached routing (`SO_DONTROUTE`). It periodically checks the primary address, the SSID and the approved BSSID list (100 ms between checks plus time to complete a check). An observed disconnect ends the run. A BSSID change between approved radios can continue while the observed binding stays valid. Terminal backgrounding, suspend, loss of binding or an invalid echo ends the client run. Linux foreground terminal state cannot detect a desktop application switch. A failure to bind or verify the interface prevents transmission.

Report format version 2 schedules probes in absolute monotonic slots, not relative to the preceding send. A delayed slot can recover phase only within the next slot, with a minimum gap of half the nominal interval (25 ms standard, 10 ms WLAN FT) and at most 20 standard/reference or 50 FT WLAN sends in any rolling second. A slot that cannot meet these limits before its end remains skipped; no backfill or burst catch-up is allowed. The reflector independently tolerates bounded arrival compression: per role, a token bucket refills at the nominal rate with a capacity of three packets, and at most the nominal quota plus two replies can be accepted in a rolling second (22 standard/reference or 52 WLAN FT). The sender quota and ticket sequence space remain unchanged. All participants should use the same source revision, and the importing monitor must understand version 2. Version 1 reports retain their original full-interval validation. The new report's `binding_checks` gives count, total and maximum duration of the synchronous in-run interface checks in nanoseconds (excluding initial socket setup); it is diagnostic, not a proof of uninterrupted association. The reflector prints aggregate and source-attributed per-role request/rejection/reply counters on normal exit. Counters for timing, source and rate rejection are evaluated before authentication and do not prove packet loss or authenticated traffic. Retain the reflector output with both reports. Do not qualify or import a run as a network-outage measurement if the reflector rejected requests for rate, timing or other local reasons or could not send replies; local sample summaries cannot distinguish these from network loss. An aggregate match is not packet-by-packet proof. No secrets or packet payloads are printed.

The reflector verifies a 64-byte HMAC-authenticated request for the scheduled session, source IP, source role and sequence. It pins the UDP source port after authenticating the first request per role, rejects replay and sends one 64-byte authenticated reply per accepted request. Request pacing is local to each client. Reflector quotas are enforced independently per role using both a rolling-second cap and a bounded token bucket; no queued or delayed echo responses are added. All endpoints use their own hard monotonic deadline. Capture and termination continue during a monitor outage. The ticket also has a wall-clock expiry. A restart needs a new opt-in ticket and run.

### Single use and recovery

After local argument, ticket and foreground checks, each command exclusively creates an empty `$HOME/.roamwatch-probe/<session>.<role>` file before accessing the network interface. The private directory has mode `0700` and markers are created with mode `0600`. They contain no key or packet data. Each session allows one start per role (`reflect`, `reference`, `wlan`). Concurrent attempts and renamed ticket copies use the same marker. Creation or sync errors stop startup.

A failed link check, interruption or crash after reservation consumes the start. Stop the other roles, issue a fresh ticket, distribute it to all participants and use fresh output paths. When upgrading, retire any older tickets issued before this check was installed.

This is a local guard for the designated account and state directory. Another host or home, manual deletion and restoring older state fall outside its protection. Markers stay in place across clock changes. For this low-volume pilot, retain them until the lab is decommissioned and all related tickets are retired. There is no automatic cleanup.

## Import and interpret

Import reports using the monitor service account and its actual `MONITOR_DB` setting. The following example assumes the candidate image is running in an isolated lab and accepts standard input into the import command.

```sh
docker compose -p roamwatch-pilot exec -T monitor python /app/monitor.py import-wlan-measurement - \
  < /private/lab/reference.json
docker compose -p roamwatch-pilot exec -T monitor python /app/monitor.py import-wlan-measurement \
  --station 02:00:00:00:00:21 - < /private/lab/wlan.json
```

The optional station selects AP evidence. The monitor retains compact summaries separately from its main SQLite file. The store is limited to 24 sessions and excludes results after seven days from import. Reimport of the same session and role preserves the first result. Raw reports stay with the operator and contain schedules, sends, first replies, duplicate and reordered reply counts and clock anchors. Only trusted operators should supply reports. UDP keys stay in the ticket and are absent from imports. The read-only GET endpoint /api/wlan-measurements uses the same authorization as BTM history. In proxy mode it requires global `station.read` for all sites and ESSes, including queries for an individual session. The shared Basic profiles retain read access. Active measurement needs neither dashboard access nor a new monitor listener.

- The usability deadline defaults to 100 ms. The loss deadline defaults to 1 s. Change them at client startup with `--useful-ms` and `--lost-ms`. An early stop can leave a sent packet unresolved at the loss deadline. RTT percentiles use first replies within the loss deadline and report nearest rank.
- Success gap uses consecutive usable responses’ actual send times. Failure span covers the first through last unsuccessful send in an observed series. A skipped send breaks the observed series. At 20 ms cadence, successes at 0 and 100 ms and failures at 20, 40, 60 and 80 ms yield 100 ms success gap and 60 ms failure span. These values describe the sample pattern. A 60–100 ms outage estimate additionally assumes one contiguous outage, no other loss and usable sends that bracket the outage.
- Boot ID, `CLOCK_BOOTTIME`, realtime, clock-pair bracket and observed clock epoch characterize the client timestamp. A detected realtime step starts a new epoch. Local elapsed times use the same boot clock. User-space timestamps include application and kernel scheduling effects. Differences across sources retain their sign.
- The optional `--calibration` file supplies an independently established same-boot bound. It contains `boot`, `mono_ns`, `offset_ns` (source clock minus reference UTC), `uncertainty_ns`, `drift_ppb` and `method` (`external-clock-bound` or `four-timestamp-bound`). Include clock error, uncertainty from path asymmetry if used, and capture delay in the supplied bound. Never derive it from a one-way receive timestamp or sysntpd status. Bounds expire after five minutes and across possible clock steps. UTC alignment is unavailable when these requirements are unmet.
- With a station address, the session detail includes `track_window` and up to 12 events per track for usteer, BTM and authorization. The monitor selects by **receipt time**. It uses the entire calibrated UTC interval of the WLAN marker, extended by 60 seconds on both sides, or the WLAN start if no marker was set. Without a valid bound for the chosen anchor, the window uses the uncorrected client reading ±60 seconds and reports `client_calibrated=false`. A stale calibration or a clock step can therefore leave unrelated events in view or relevant events outside the window.
- The monitor has no independent UTC error bound (`monitor_clock=unverified`). Even with a calibrated client, clock skew and delivery delay can shift the apparent order. Treat these events as context only. Do not infer AP clock alignment, causality or interruption duration from this selection. The data-path track keeps local WLAN and reference metrics separate.
- Local WLAN coverage requires actual sends at or before marker −10 s and at or after marker +15 s. Every slot between those sends must have been sent and either answered or observed through the loss deadline. A confirmed loss can be part of a complete measurement. A stopped run never gets credit for an unobserved final interval. Older summaries without `coverage_basis=observed-sends-v1` display incomplete local coverage. Retain the original report for reanalysis in a separate database.
- The wired reference is evaluated against the WLAN marker. It needs no marker of its own. Every scheduled wired probe before the reserved reply window must have been sent and answered. Any skipped slot, truncated schedule or early stop prevents an `available` result, even outside the episode. Observed losses or missed usability deadlines remain `disturbed`.
- For a complete run the monitor stores the latest plausible first send and earliest plausible last send in `reference_window_utc_ns`. These bounds must span 10 seconds before the earliest possible WLAN marker through 15 seconds after its latest possible time. The final reply window adds no coverage. Leave extra margin for clock uncertainty and scheduling. A healthy reference alone cannot identify the cause of a WLAN disruption.
- Older stored summaries lack these bounds and cannot establish full reference coverage. Reimporting the same session preserves the original summary. Use a new session for a fresh assessment.

### Marker-specific evidence and clock quality

For new WLAN imports, `episode` groups consecutive missed usability deadlines by actual send time from 10 seconds before to 15 seconds after the marker. `bursts` includes runs without usable sends on both sides inside that window. Skipped and unresolved slots break a run. Incomplete coverage leaves the example empty. With complete coverage the example selects the bracketed run with most misses, breaking ties by longer failure span, then proximity to the marker. The example's span and success gap belong to that same run. The two session-wide maxima can come from different runs. Neither measure establishes continuous packet loss.

Both roles report `clock_quality` at the marker or, if absent, at the scheduled start. The error radius includes the supplied uncertainty, clock pairing and drift. A step or suspend anywhere in the report, missing or expired calibration, insufficient nearby anchors, or an observed clock trajectory incompatible with the supplied drift bound disables the affected UTC projections. A local episode remains measurable on the client clock. A running NTP service alone supplies no bound.

The receipt window still selects context. For an authenticated BTM or authorization event with usable sequence evidence, site, ESS and a positive `uncertainty_us`, the sender must include its entire UTC and capture error in that bound. The stock AP event sender currently omits this field. If the WLAN marker also has a validated bound, `marker_delta_us` gives the AP timestamp minus the marker as a signed interval, rounded outwards. No monitor arrival time enters this difference. When the example has two bounded surrounding sends, `probe_relation` places the AP timestamp before, inside or after their interval only on strict separation. Touching or overlapping boundaries give `uncertain`. These comparisons describe timing only. They do not identify the measured ESS, an outage or its cause. Ordinary usteer syslog stays contextual.

Each event in the measurement tracks now explicitly reports `ap_clock_quality`: `unknown` with `bound_us: null` for a clean authenticated event without a positive source bound, `context_only` with `bound_us: null` for context-only or incomplete source evidence, or `reported_bound` with a positive `bound_us` for an eligible authenticated source report. A reported bound is advisory, not independently verified by the monitor, and does not by itself establish alignment with the WLAN marker. The dashboard renders the same distinction; legacy rows without a source-quality field remain readable. A source with unknown uncertainty cannot receive a cross-device delta or a probe relation. Local monotonic measurement and the receipt-time context are unchanged.

Passive D4.2 checks on two OpenWrt platforms (D-Link COVR-X1860 A1, SNAPSHOT; Cudy AP3000 Wall v1, 25.12.6) each reported 31 valid samples over 30 seconds, no observed clock step, no cadence gaps and continuous `sysntpd`. The maximum local clock-pair widths were 486 and 89 microseconds, respectively. Neither AP exposed kernel time-quality information to the checker; both returned `utc_bound=UNVERIFIED` and `uncertainty_us=UNKNOWN`. These observations do not calibrate the APs. Keep existing NTP configuration unchanged; do not install additional services, infer UTC accuracy from local stability, or enable precise cross-device correlation without a valid source bound.

Existing summaries remain readable without new evidence. No automatic recapture or migration takes place. For a retrospective comparison, reimport the original reports into a separate lab database.

### Site and ESS on AP events

Each event in the selected session's `tracks` has independent `site` and `ess` fields. Missing IDs are JSON `null` and appear as `(unknown)`. BTM and authorization use the IDs recorded with the source event. They can differ even when the station address and SSID are identical. The dashboard warns when the returned rows contain multiple sites or ESS IDs. A single visible ID does not establish which ESS the probe measured. The query still selects by station and receipt window across sites.

For usteer syslog, only the sender site established by the mTLS registry at receipt is retained. The message has no authoritative ESS binding. Client MAC, hostname, free text, an adjacent BTM event and the current AP inventory are never used to fill missing IDs. Imported, legacy and plaintext usteer rows keep both IDs unknown.

On initialization the monitor adds one nullable column, `logs.usteer_site`, without backfilling history. The ordinary log API omits this field. Before upgrading, take a consistent SQLite backup. If reverting to an older monitor that exposes all log columns, restore the matching pre-upgrade database in isolation to avoid exposing the new field. Preserve newer data separately before restoring.

## Compare runs and stop the pilot

For lab acceptance, repeat the same route, stations, traffic and WLAN configuration in alternating runs with and without the probe. Record route, run order, BSSID transitions, battery or power-saving mode, and any background traffic. For the control run retain the AP evidence or an existing flow with known sequences. Record whether the probe changed client wake state, roaming behavior or traffic. Use artificial 40, 100 and 300 ms disruptions, a clock step, reordered replies and a reference interruption before comparing physical runs. These cases are covered by synthetic tests. Physical WLAN, mobile acceptance and production approval remain open.

Stop the three foreground commands and remove the private ticket. To remove retained summaries, take the lab monitor out of service and remove the dedicated `wlan-measurements.sqlite3` file. The main monitor database and AP configuration are independent of this file.
