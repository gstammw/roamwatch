# Browser access and command audit

Place optional `web-access.json` in the private configuration directory mounted at `/config`. Restart the monitor after changing it. Observer and AP identity continue using their own channels and credentials.

| Profile | Authentication | Browser permissions |
| --- | --- | --- |
| `basic-read` (default when the file is absent) | Shared `WEB_USER` and `WEB_PASSWORD` | Read Dashboard, AP and live-client views, logs, statistics, roaming history and saved station details. The on-demand AP station query, steering and deployment POSTs are denied. |
| `legacy-actions` | Shared `WEB_USER` and `WEB_PASSWORD` | Retains the read profile and allows the existing station query, steering, and single-AP or bulk deployment operations when enabled on the Observer. Use HTTPS and configure the public origin. All commands are attributed to `shared-basic`. |
| `proxy` | Individual, short-lived, signed proxy assertion for each request | Grants come from monitor configuration. Basic credentials are rejected. Use the private proxy network and configure the exact proxy peer and public origin. |

In either action profile, the monitor checks the Origin against the configured HTTPS origin. It checks a CSRF token bound to the identity and proxy session, supplied by the existing APIs or `GET /api/session`. Old CSRF tokens expire when the monitor restarts. Basic Auth uses a shared token scoped to the current monitor process and has no individual attribution or logout tracking. Basic has neither a disconnect right nor an available disconnect endpoint. The only disconnect adapter in this release is a Python test helper that records an explicit no-effect outcome.

A minimal temporary migration configuration is `{"mode":"legacy-actions","origin":"https://monitor.example"}`. Keep the existing Observer capabilities set explicitly. Existing unaudited jobs are refused before delivery after upgrading. A station action already pending returns 409 to a second submission, avoiding a shared status ID. Already-issued operations can finish independently of upgrading. Check the real state before initiating any replacement.

## Permissions

- Global `view` allows the dashboard, inventory, AP health, and deployment overview. The overview endpoints combine all sites and therefore require a wildcard for both site and ESS. Without global `station.read`, `/api/status` suppresses individual clients, client IDs, and identity enrichment.
- Global `station.read` allows raw logs, events, statistics, BTM dialogs, roaming diagnostics, imported WLAN measurements and cross-site station histories. A scoped `station.read` can read only a live station on a fresh and uniquely associated enrolled radio, and can request station data for that scope when the Observer offers it. A scoped account gets neither unfiltered historical FT data nor other scopes' candidates.
- Station details include FRITZ!Box hostnames and IP addresses only with global `station.read`. The inventory matches by MAC and SSID, which can recur across sites and ESSes. Scoped readers receive an empty `identity` object even for a single inventory match. They retain access to radio data within their permitted scope.
- `steer` must cover both source and target radios within the same enrolled site and ESS. The overview counts only targets available for this account. Station details can still show readable neighbors as unavailable. Both views require a fresh eligible source, a recent candidate with a neighbor report and steering rights for the pair. The shared legacy profile lacks per-radio enrollment and keeps SSID-based matching. These display checks never authorize a command. The station action result requires the matching right, the original individual identity and the same configured scope. `GET /api/session` also supports clients that have action rights without dashboard rights.
- `deploy` targets a whole AP and requires `ess:"*"`. Bulk deployment requires `site:"*"` and `ess:"*"`. Each AP must still be enrolled and covered. A wildcard permission is explicit. Unknown APs and unknown or mismatched radio bindings fail closed.
- The independent `disconnect` permission is exercised only by automated tests. The monitor has no disconnect HTTP route or action transport.

## Configure an authenticated reverse proxy

Use a private monitor backend. Use the matching Compose proxy overlay to remove the published Web port, with the direct syslog overlay if required. Join only the trusted proxy and monitor to the Web backend network and use fixed proxy addressing. If the private hop crosses a trust boundary, protect it with mutually authenticated TLS termination or equivalent authenticated transport. Confirm directly from the LAN that the monitor Web port is inaccessible and that the proxy still reaches the monitor. The monitor independently checks the actual peer IP and assertion signature and ignores forwarded addressing for trust decisions.

Configure the proxy to authenticate individual identities with your IdP. Enforce an expiring server-side session and rotate the session identifier at login and reauthentication. Use a cookie with `Secure`, `HttpOnly`, host-only scope, and `SameSite=Lax` or stricter. Preserve the browser's real `Origin` header for writes. Drop client-supplied identity headers, including `X-RoamWatch-Assertion`, `Authorization`, and forwarded user identity headers. Never forward a browser's own cookie to the monitor. Generate a fresh assertion only after successful proxy authentication. Store the Ed25519 signing key at the trusted proxy only, and restrict access to its signing process.

Example monitor settings with documentation addresses and a public-key placeholder:

```json
{
  "mode": "proxy",
  "origin": "https://monitor.example",
  "issuer": "monitor-proxy",
  "audience": "roamwatch-instance",
  "require_mfa": true,
  "proxy_peers": ["192.0.2.5"],
  "keys": {"current": "REPLACE_WITH_BASE64URL_RAW_ED25519_PUBLIC_KEY"},
  "aps": {"192.0.2.10": "site-one"},
  "radios": {
    "192.0.2.10#hostapd.wlan0": {
      "bssid": "02:00:00:00:00:10",
      "ssid": "Example WLAN",
      "ess": "ess-one"
    }
  },
  "grants": {
    "operator-one": [
      {"action":"view","site":"*","ess":"*"},
      {"action":"station.read","site":"site-one","ess":"ess-one"},
      {"action":"steer","site":"site-one","ess":"ess-one"}
    ]
  }
}
```

Register each expected AP IPv4, hostapd object, BSSID and SSID under its operator-assigned ESS identifier. The observer hostname, a station MAC or the SSID alone cannot select an ESS grant. A moved or changed radio needs its binding updated before it can receive station commands.

### Proxy assertion format

Set exactly one `X-RoamWatch-Assertion` header containing `kid.payload.signature`. Use unpadded base64url for the UTF-8 JSON payload, raw 32-byte Ed25519 public key, and raw Ed25519 signature. Sign the ASCII bytes of `kid.payload` prefixed by `roamwatch.browser.v1` and a single NUL byte. The monitor accepts only the configured key identifiers and signed claims listed below.

| Claim | Binding |
| --- | --- |
| `iss`, `aud`, `origin` | Exact configured issuer, audience and public HTTPS origin |
| `sub` | Stable, non-reassigned IdP subject mapped to the configured monitor principal. Up to 128 ASCII letters, digits or `._:@-` |
| `sid`, `jti` | URL-safe session identifier and fresh random request identifier. Each 22–128 characters using letters, digits, underscore or hyphen |
| `iat`, `exp`, `session_exp` | Integer Unix times. Assertion validity is up to 30 seconds, never beyond its authenticated session. The monitor accepts at most 24 hours of remaining session validity |
| `mfa` | Boolean derived from verified IdP session assurance. Required by default |
| `method`, `target`, `sha256` | Forwarded HTTP method, exact origin-form path and query, and lowercase SHA-256 of the forwarded bytes (empty content on GET) |

Configure the proxy to preserve the same target and body bytes it signs. Origin checks use the forwarded browser Origin and are independent of the assertion's public origin claim. Assertion replay is blocked in the monitor process. Accepted command requests are also recorded by request ID in the durable audit. Use synchronized clocks. For key rotation, install the new trusted public key first, restart the monitor, change the proxy signer, and remove the previous key after the transition. A generic forward-auth header injector requires a signer implementing this contract. The repository provides verifier and synthetic test fixtures.

## Audit operation and recovery

The Compose profiles mount a dedicated `monitor-audit` volume at `/audit`. Preserve it on upgrades and backups. `COMMAND_AUDIT_MAX_MIB` defaults to 32. SQLite reserves roughly half that budget for the rollback journal and limits the primary database to the remainder. Allocate separate filesystem capacity and monitor actual usage. The monitor never silently evicts events.

Each authorized action writes its audit decision and scoped command in one SQLite transaction. Existing action queues live in the telemetry database. An Observer receives a command only after a second committed audit transaction marks it handed off. At handoff, the monitor checks the exact target scope, current grants and the approval deadline before committing the audit state. Proxy approvals cannot outlive the session's signed expiry. Logout handling belongs to the proxy and cannot retroactively revoke a committed handoff. A failed queue commit can leave an approved entry without a queued job. A failed handoff reply can leave a handed-off entry without a known outcome. Neither state triggers automatic resubmission. An existing Observer result may update the local action UI even when its audit update fails. Treat unresolved handed-off entries as possibly executed and verify the actual state before allowing any replacement command. Audit rows store fixed reason codes, bound targets, operator IDs and normalized outcomes. Restrict access to this data, which may contain a station's MAC. The audit contains no credentials, session tokens or raw SSH command output.

Export a bounded batch of NDJSON locally. Forward completed batches to a restricted receiver only under an independently authorized operator workflow. Persist the receiver's last accepted sequence number and pass it to the next export. A receiver can independently verify continuity and retain a signed digest. An operator with local database or volume access can modify or remove local rows. Sequence numbers and SQLite transactions alone cannot establish tamper resistance.

```sh
python3 monitor.py export-command-audit --after 0 --limit 500 > audit-batch.ndjson
```

Set `COMMAND_AUDIT_DB` when exporting from a test or backup path. Validate export on synthetic data before integrating a receiver. If the audit fills, writes stop while dashboard reads remain available. Export and retain the audit according to the site's retention policy, then recover with operator-approved storage extension or rotation. Preserve the old database and do not rotate while an action is pending or its outcome is uncertain. To return to read-only operation, remove the profile file or select `basic-read`, restart, and keep the audit volume. Proxy and production network verification are separate release steps.
