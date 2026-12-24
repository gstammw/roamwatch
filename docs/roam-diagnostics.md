# Roaming diagnostics

Open **Roaming diagnostics** under **Live clients → Station details**. An authenticated GET to `/api/roam-diagnostics?mac=02:00:00:00:00:21` returns the same evidence, grouped by enrolled site and ESS. Add both `site` and `ess` to select one group. SSID text is a display label. The dashboard displays thresholds, measurements, the reason for the current state and the evidence behind return cycles. Both rules are diagnostic and issue no requests or station actions.

## Evidence and collection

The monitor uses the connection projections described in [roaming history](roam-events.md). Ping-pong uses BTM's interval logic. Monotonic time is used inside one AP boot. An interval from two APs must fit the applicable rule after adding both clock uncertainties. Sequence gaps, clock ambiguity, access point restarts, association ambiguity and missing transition continuity exclude a return from the warning counter. Continuity requires a departure on the same connection or explicit activity on the source receiver after authorization. The entire bounded sighting interval must fit before the next authorization and within the continuity limit. A byte delta across two polls alone cannot establish continuity. RSSI, load, retries and FT are shown where captured. APs using the same physical device can still have separate BSSIDs and bands.

A secure-required AP running the station sender included here produces authenticated `station` records with boot ID, receiver frequency and `iw` inactivity. The monitor uses AP-received RSSI inferred from the last station observation and successive byte counters from the same boot. Driver inactivity and counters are approximations. The unchanged legacy station sender lacks the observation age needed by this detector. Legacy or unenrolled transport cannot trigger a finding. If an AP provides only station telemetry, weak coverage can be shown, while an alternative requires comparable observations on both BSSIDs.

An AP-local passive capture provider may submit the following newline-delimited telemetry record through the AP's secure-required TLS relay. Send one record for each BSS receiver, with the RFC 3164 header used by the AP station sender and the JSON object as the body of `wifi-monitor-telemetry`. The current station agent supplies station observations. It has no off-BSS passive capture provider. An AP runtime offering only bulk usteer readings does not establish a comparable frame subtype, so those readings cannot substitute for this input. Capture support and actual radio visibility belong in lab acceptance.

```json
{
  "kind": "diagnostic_sample",
  "version": 1,
  "mac": "02:00:00:00:00:21",
  "bssid": "02:00:00:00:00:01",
  "boot_id": "boot-token",
  "method": "data_frame",
  "direction": "ap_rx",
  "sent_us": 1800000000000000,
  "measurement_us": 1800000000000000,
  "measurement_id": "frame-123",
  "uncertainty_us": 1000,
  "signal": -77,
  "freq": 5180,
  "usable": true,
  "data_active": true,
  "load_percent": 20
}
```

Use a BSSID and receiver interface enrolled on the sending AP. A provider may send `probe_frame` as a separate measurement class. Pairing never mixes the classes. Set `data_active` only from independent data-traffic evidence. A measured frame on the candidate band proves the client has transmitted on that band. Set `usable` only when the candidate BSS can accept a connection and its channel is available. If absent or false, the detector leaves that candidate out. Unknown load reduces confidence. `seen_ms` can replace `measurement_us`; subtract it from the capture time, preserving the age between observation and collection. Repeated polls with the same measurement ID or native time count once. When only age is available, sightings within a one-second tolerance count once. Optional `noise`, `noise_us`, and `noise_freq` must describe the same receiving BSS and channel within one second. Missing noise yields unknown SNR.

The RSSI data is a proxy for the client's view. Reports delivered over five seconds from their capture time are ineligible. Raw diagnostic samples share the monitor's page budget and are limited to one hour and 48,000 rows. Requests refuse to infer findings if their retained data exceeds the analysis bound. Historical logs and the original 900-second statistic remain available through their existing routes.

## Interpretation of the read-only response

The latest qualifying connection supplies the receiver identity. Inclusive maintenance, DFS and manual intervals on the serving BSS reset its series even between polls. Receiver, boot, channel and gap boundaries split the evidence. A boundary on a candidate resets its own confirmation. Other candidates retain independent histories. After a candidate reset, the new dwell and sample window begins at its first usable pair. For weak coverage, `alternative_reason` explains missing evidence or a failed threshold. Equal methods are necessary for comparison. An observed signal advantage is a receiver-side proxy with no guarantee of better downlink performance.

A return's dwell measures authorization on B to reauthorization on A. Packet loss and service interruption require separate evidence. Missing cross-AP error bounds leave a captured return unclassified even when its nominal time exceeds the slow limit. A bounded interval wholly beyond the limit is omitted. The existing `spontaneous` field counts qualifying returns without observed effective steering. Automatic steering capture can be incomplete.

Each cycle exposes two `btm` entries in movement order. Site, ESS, client, AP, boot, BSSID and interface select a source radio. The association interval uses that AP's monotonic clock. Request generation identifies a dialog. The separate `source_connection` identifies the observed association, and `dialog_id` links to dialog evidence when unique. Request and response matching uses the existing token rules, three-second response window and ten-second movement window. A unique link requires an eligible target event with the matching digest. A later arrival can revise the next read.

| State | Interpretation and effect |
|---|---|
| `none` | No matching request or orphan response observed. Other exclusion rules apply. |
| `linked` | Local acceptance, client acceptance and a unique authorization are linked in time. Excluded from the counter. Requested, reported and authorized BSSIDs may differ. Causation remains open. |
| `rejected` | The client declined the request. The independent movement may count. |
| `ambiguous` | Conflicting, incomplete or uncertain evidence. Excluded. |
| `failed` | The local request failed. Its effect remains uncertain. Excluded. |

The window counter `uncertain_steering_cycles` reports ambiguous or failed steering once per observed return, even if both movements are affected. Partial capture limits all of these statements.

The sticky window spans twice the sustained threshold plus recovery and gap (267 s by default). Return evidence covers the warning window, slow limit and continuity (425 s), one preceding connection and 25 s of extra BTM history for movement and token reuse. Apply the 1,024-row limit separately to each input in each scope and window. Overflow gives the affected detector `state=unknown`, `quality=incomplete_history` and `rule=analysis_limit`. Its zero counters are placeholders. Other results remain usable. The response includes at most 16 site/ESS pairs and flags further pairs with `scopes_truncated`. Select both site and ESS to inspect a specific pair. Retention and event delivery can still leave gaps below these limits.

Run `python3 -B -m unittest discover -s tests -p 'test_d3*.py'` for the focused regressions. The dashboard rendering test needs Node.js.

## Pilot configuration

Place optional `roam-diagnostics.json` in the monitor's mounted configuration directory. Settings take effect on the next diagnostics read. The file selects scope by enrolled site and ESS, which can distinguish networks using the same SSID. It accepts a partial set of thresholds and scheduled or known maintenance, DFS and manual intervention intervals. These intervals use UTC Unix seconds and can restrict an exclusion to one BSSID. Supply intervals from the responsible operator or automation with actual change records.

```json
{
  "scopes": [
    {
      "site": "site-a",
      "ess": "ess-a",
      "sticky": {"weak_rssi": -74, "advantage": 12},
      "ping_pong": {"warning_cycles": 3}
    }
  ],
  "exclusions": [
    {"site": "site-a", "ess": "ess-a", "start": 1800000000, "end": 1800000600, "reason": "maintenance"}
  ]
}
```

Run `python3 -m unittest discover -s tests -p test_roam_diagnostics.py` from the repository root. Start the pilot with defaults and replay or observe at least one week per SSID and ESS. Compare alert evidence against operator observations, pay particular attention to sleeping IoT devices, known moves, same AP band changes, DFS, and measured FT and non-FT cases. Review weak RSSI, pair density, clock uncertainty, overlap and activity separately. Adjust thresholds per configured ESS only after reviewing false positives and false negatives. Complete this calibration before enabling any subsequent notification feature.

For rollback, restore the previous monitor and station sender. The older monitor ignores the diagnostic sample table and extra station fields. A database restore is only necessary if returning to the exact earlier data state.

## Cached BTM responses in station details

The existing station query can return the last response cached by usteer. A record can outlive an association. The optional `btm_cache` field labels timing using milliseconds from a single usteer response. Missing or invalid status and nonpositive age are `unknown`. Ages over 24 hours are `expired`. Missing or nonpositive connected duration gives `timing_unknown`. A response within 1000 ms of the reported start is `boundary`, including both endpoints. Outside that band it is `older` or `compatible`. Only the latter also supplies the legacy `btm_response` field. The dashboard treats a legacy response without timing metadata as unverified.

The margin allows for whole seconds from the driver. It cannot bound the error from a missing connection timestamp. A timing match supplies no dialog token, association generation, target or roam outcome. Never use it to complete a dialog, count successful transitions or authorize a client action. Advertised capabilities remain independent of cached responses.

## Local usteer coverage

The topology API adds `usteer_reason` to active hostapd rows. The existing `usteer` value remains `managed` for a fresh local listing (`listed`) and `excluded` for an explicit SSID exclusion (`ssid_filter`). An exclusion uses only the SSID reported by hostapd and a nonempty filter from a fresh policy. An observer-derived SSID is for display only. When the AP lists a BSSID while its filter excludes that SSID, the reason is `conflict` and membership is null.

`no_policy`, `stale`, `no_inventory` and `not_listed` also yield null. The last two distinguish an unavailable BSSID list from a reported list without this BSSID when there is no explicit exclusion. An absent entry cannot establish a station count or the reason for its absence. The two inputs can arrive at different times. This display does not control any action or establish dialog coverage.

## Station capability and source attribution

The optional station detail field `btm_capability` contains three independent pieces of information.

| Field | Values | Interpretation |
|---|---|---|
| `hostapd` | `advertised`, `not_advertised` | A valid array has at least three octets. Bit 3 of octet 3 determines the advertised value for the associated station. |
| `hostapd` | `short`, `invalid`, `missing`, `not_associated` | No reliable yes/no decision. A short array can also be empty. |
| `usteer` | true, false, null | Value of the independently polled management flag, or unknown. |
| `comparison` | `agree`, `different`, `unknown` | Only two available values can agree or differ. These observations can have different ages. |

The observer supplies the optional legacy Boolean `btm` only for valid hostapd decisions. The new dashboard labels a legacy false value conservatively because older observers also emitted false for short arrays. Use the updated dashboard before updating observers. During rollback, restore the old observer first. No additional AP call, schema change, cached response or dialog inference is involved. The dashboard keeps the send action disabled on a reported short, invalid or unassociated result. The existing final AP authorization, BSSID and capability checks remain mandatory.

## Radio samples on a return

Receiver deduplication includes the radio interface. Measurement evidence carries `iface`. Each cycle includes four `measurement_states` in the same order as `measurements`. Match site, ESS, client, AP, boot, interface and BSSID. The entire bounded sample interval must fit both the observed association and the configured window before or after target authorization. Known association end times constrain both directions. The nearest eligible sample wins. Missing start, end or target error bounds prevent precise comparisons where the corresponding time is needed. The paired RSSI difference also requires matching methods.

| State | Interpretation |
|---|---|
| `matched` | A sample satisfies the identity and interval checks. |
| `no_sample` | No matching radio sample was observed on this side within the nominal window. |
| `unbounded_time` | Required timing bounds are missing. |
| `outside_bounds` | A nominally close sample cannot be assigned within the confirmed bounds. |
| `association_unknown` | The association or its end lacks usable evidence. |

The individual signal readings are optional context. A missing delta remains null. A cycle can still be counted when it independently satisfies the authorization, continuity and exclusion rules. These signal comparisons give no measurement of data-path interruption.

## Sticky measurement coverage

The station card and the read-only diagnostics API include `sticky.measurement_coverage`. This measures how often the selected receiver series supported a comparison during active weak service. A client with a weak signal and no measurable alternative can still have a real coverage problem.

| Field | Meaning |
|---|---|
| `method`, `freq` | Selected serving measurement class and frequency in MHz. The normal detector selects one series per client, site and ESS. |
| `phases` | Runs of consecutive evaluated windows that meet the weak fraction and have positive activity evidence. A run counts once, independent of the number of polls or alternative receivers. |
| `comparable_phases` | Runs with at least one window supporting a comparison to a single candidate. A reset on that candidate requires fresh evidence of weakness and activity. |
| `qualified_phases` | Subset of comparable runs where at least one candidate also meets both median RSSI thresholds. Unknown load can still reduce confidence. |
| `current` | Result at the latest evaluation. An earlier success can coexist with a current lack of evidence. |
| `best_pairs`, `span_us` | Evidence for one candidate in the current evaluation. Prefer qualified comparisons over other complete ones, then more pairs and longer span. Show partial evidence only if no comparison completed. |

The default denominator requires a 30-second serving window, at least four independent samples and at least 75% weak readings. A reading at or below −72 dBm or with verified SNR at or below 18 dB is weak. Positive activity is required. Inactive, healthy or indeterminate windows end a run. A new authorization, a serving receiver boundary, a serving exclusion or a gap can remove old evidence from the selected series. The default read looks back at most 267 seconds (twice the sustained period plus recovery and gap). Rolling detector windows use up to 120 seconds within that history. The read can show a phase already in progress at the left edge. Counts are recomputed from retained data and can decrease. Do not sum successive snapshots.

The detector uses the same method for both receivers, one use per candidate observation, a bounded time offset including both clock errors, candidate age, usability and load. By default one candidate needs three pairs spanning at least 20 seconds on both receivers. The larger of the two observation times may fall on either receiver. Comparison support by itself requires no signal advantage. Qualification adds at least 10 dB median advantage and a median candidate RSSI of at least −67 dBm. It establishes receiver-side evidence only. A successful roam requires separate events.

`available` gives a positive denominator, including runs with zero comparisons. `no_active_weak_phase` gives zero phases and no percentage. `unavailable` leaves counts null, for instance on missing authorization, insufficient data or analysis limits. An unknown activity state alone cannot establish an active phase. The current explanation describes a comparison stage, not every possible rejection for every receiver. Station-only data can lack foreign observations. Pairing an iw reading with a probe or data frame remains disallowed. The feature starts no new capture or probe.

### Offline pilot report

Use an independent, consistent SQLite backup of the monitor database taken with the SQLite backup API. Do not point the command at a live file or manually remove journal files. Use the timestamp of that snapshot in Unix microseconds. The current association projection makes arbitrary past timestamps unsuitable for point-in-time reconstruction. From the project root on a separate analysis machine run, with example identifiers:

```sh
python3 -I -B scripts/sticky-coverage.py \
    --database /private/monitor-backup.sqlite3 \
    --at-us 1800000030000000 --site site-a --ess ess-a
```

Supply the matching policy with `--policy /private/roam-diagnostics.json` if customized. Without it, the tool uses the built-in defaults and no maintenance exclusions. Optionally supply `--classes /private/classes.json` containing a local JSON object such as `{"02:00:00:00:00:21":"phone"}`. Use generic labels only. The tool does not infer a device class. Unmapped stations are grouped as unknown. Treat small groups as potentially identifying.

Each run selects a single site and ESS. The client roster includes recent samples and overlapping authenticated associations from the one-hour retention window. Each station still uses the shorter configured sticky window. The report groups by method, band, frequency and optional class and counts unavailable clients separately. Both ratios divide summed phase counts by all active weak phases, without averaging station percentages. An empty denominator gives null. Site, ESS, AP and client identifiers are omitted. Retain the scope separately with the report. The initial local limit is 128 clients. The script refuses larger scopes instead of returning a truncated ratio. No new database table, HTTP endpoint or privilege is required.

## Retrospective signal improvement

Each site and ESS in the station diagnostics response has a separate `sticky_history` result for up to one hour of retained evidence. It requires authenticated, sequenced AP events and matching observations from each serving radio. The station sender alone cannot establish a switch. This read-only hint leaves the current sticky classification and ping-pong counters unchanged. Client movement, receiver calibration and transmit power can explain the gain. Earlier availability of a stronger AP remains unknown.

* Compare adjacent authorizations on different APs in the same band. By default an explicit departure must precede or coincide with the new authorization by at most five seconds. Exclude stream gaps, MLO, conflicting station reports, configured interventions, observed source BTM attempts or responses in the last ten seconds, and stays ending within the larger of 30 seconds and the fast-return limit.
* Before departure, inspect up to twice the configured sticky dwell with a minimum lookback of 60 seconds. Defaults require four independent readings spanning at least 30 seconds. At least 75% and the last reading must be weak under the live RSSI or SNR rule. Require three readings in the first 30 seconds after joining, a median of at least −67 dBm and a median gain of at least 10 dB. Require activity and stable frequency on each side. The configured gap limit (12 seconds by default) includes the switch.
* Prefer bounded data-frame observations. The stock station path checks nominal AP times and monitor arrival order and labels timing as approximate. Each switch counts at most once. Two qualifying switches in the same AP and BSSID direction with matching method and band yield `repeated`. Examples show the largest such group, newest first, at most three. `single` allows isolated qualifying switches in different groups. `no_pattern` requires at least one assessed switch. Missing evidence or more than 1,024 rows in any of the three input sets yields `unknown` when no assessment is possible. Counts are recomputed on each read.
