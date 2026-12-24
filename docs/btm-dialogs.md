# 802.11v dialog history

Open **Live clients → Station details → 802.11v dialog history**. Select a manual or usteer request path, or **Unknown** for standalone queries and responses. The authenticated read-only endpoint is `GET /api/btm-dialogs?mac=02:00:00:00:00:21&initiator=manual`. Omit `initiator` to include all sources. The endpoint returns up to 50 entries and summary counts over the retained station evidence. The view requests fresh data on open and when the filter changes.

## Evidence and timing

- BTM version 1 enters storage through pinned mutual TLS under the AP's `secure_required` telemetry policy. Site, ESS, AP and source BSSID come from its inventory mapping. Tokens, status, reason and delay are integers. Optional RF targets and candidate bytes are retained as AP claims. Plain syslog and observer metadata keep their existing paths.
- The request identity includes site, AP boot, source BSSID, station, dialog token and generation. A local attempt and hostapd's local acceptance are separate records. The response window is 3 seconds, the authorization window is 10 seconds, and the monitor allows 5 seconds for arrival before treating the observation period as settled. The AP owns token allocation. The monitor flags competing observations and observed reuse of a token within 15 seconds.
- A response assignment needs compatible identity, same-boot monotonic timing, one observed request and no competing evidence for that token. A Query is independent evidence and can precede a Request. A same-token Query near a manual Request is a possible competing exchange. Unmatched and ambiguous responses remain visible. A unique observed match leaves open the possibility of unseen Requests. The optional r3 AP build also records existing usteer RPCs. Other callers and unobserved frames keep coverage partial.
- A cross-AP authorization needs a destination in the same site and ESS, an authenticated structured authorization and a bounded clock interval entirely inside the movement window. Competing dialogs or overlapping uncertainty between different destination BSSIDs make assignment ambiguous. A late move after rejection is shown independently. A later source authorization establishes source presence at the end of the window. An earlier source authorization alone leaves the result unknown.
- The raw BTM evidence, source-event references and reconstructed dialogs are retained in SQLite for up to seven days, subject to a 16,000-event total cap and a 512-event analysis limit per station. The monitor recomputes affected dialogs when delayed secure evidence arrives within the configured ingestion tolerance of 120 seconds. Dialog revisions increment when the stored result changes. A previously observed open window settles as time passes. If a contiguous observed stream brackets the response window without a match, the UI says **No response observed** with partial capture. With no such evidence the response remains unknown.

## Automatic requests in the optional r3 lab build

| Initiator filter | Evidence | Token |
|---|---|---|
| `usteer_policy` | Policy path using a target node | 1 in the pinned source |
| `usteer_query` | Request from the pending client Query path | Original Query argument |
| `usteer_band` | Band-steering path | 0 in the RPC, on-air token unverified |

These labels describe the observed call path. The sender records the exact RPC token and complete valid Neighbor Report elements when available. It omits the entire list if any element is malformed or the list exceeds 512 bytes. A preferred node might have been dropped while building the RPC. The candidate list reflects the actual arguments and no single target is invented. A successful RPC only establishes local acceptance. A failure includes unconfirmed outcomes such as timeouts. Neither record should trigger a retry.

The AP generates one request ID from the process seed, capture epoch and an independent request counter. The reserved `u-<request ID>` stream holds attempt 1 and outcome 2. Response matching requires the same capture seed and epoch on the `b-` stream, compatible site, ESS, AP, boot, BSSID, interface, client and token. The cycle analysis also checks the source association's `a-` stream. This ID identifies the invocation. It cannot authorize a station action or replace the association generation.

A single nonconflicting Query of the same epoch and token in the preceding three seconds is consistent with the Query path. Its independent event is retained. Another Query before the response, or an overlapping manual request, leaves competing evidence. Token 0 never establishes a response match and can prevent attribution to a concurrent nonzero token. The response metric keeps settled locally accepted requests with an unknown outcome in its denominator. Compare coverage separately by initiator.

## Counts

| Measure | Numerator | Denominator |
| --- | --- | --- |
| Observed responses | Requests with an assigned response | Settled locally accepted Requests, including unanswered or unknown cases. The result is a lower bound. |
| Acceptance | Assigned status 0 | Assigned responses with a recognized status. Unknown numeric codes have a separate count. |
| Candidate hits | Observed authorizations at a proposed BSSID | Accepted dialogs with observed movement and a known candidate list. |

An optional client-reported target and the actual authorized BSSID are displayed separately. A manual request supplies one target and usually has unknown preference. A Neighbor Report list can supply a preference for each candidate. An absent candidate list leaves the candidate comparison unknown.

The fixture suite uses disposable SQLite storage and synthetic evidence. Run `python3 -m unittest discover -s tests -p test_btm_dialogs.py`. The presentation test uses Node.js when available. Before field use, verify the concrete AP build and the complete telemetry path in an isolated lab. For a rollback, run the previous image pair with its matched configuration. This schema is additive and the earlier image can read its prior tables. Follow the normal backup procedure if the database itself must be restored.
