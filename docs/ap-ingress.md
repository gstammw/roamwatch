# Optional AP data ingress

The deployment unit remains one monitor with at most one observer on one
management segment. The two overlays are alternatives. Append exactly one,
using matching locally built images. Inspect the final configuration privately.
Do not start old prebuilt images with these overlays.

| Overlay | TCP receiver | Required environment input |
| --- | --- | --- |
| compose.ingress-direct.yaml | monitor interface, AP_TLS_PORT (15514) | AP_TLS_BIND (a concrete container IPv4), AP_TLS_ALLOWED_SOURCES |
| compose.ingress-relay.yaml after observer or Synology | observer management IPv4, OBSERVER_TLS_PORT (15514) | OBSERVER_IP, OBSERVER_TLS_ALLOWED_SOURCES |

Use comma-separated IPv4 hosts or aligned CIDRs, preferably one /32 per AP.
Only publish the intended management listener. No new host port is published
by the overlays. Keep the existing SYSLOG_ALLOWED_SOURCES for direct legacy
or OBSERVER_SYSLOG_ALLOWED_SOURCES for relayed legacy, never both for relay.
An empty legacy list can admit every reachable sender. Isolate that listener
and block its port at the network boundary when migration is complete.

Both overlays require ROAMWATCH_AP_TLS_DIR, an absolute private host directory
mounted read-only on the monitor at /run/roamwatch-ap-tls. Keep it outside the
source tree and separate from SSH, observer keys, configuration and backups
shared with other services. Example ownership root:10001, directory 0750,
files 0640 or 0440. Verify translated IDs, ACL and effective readability.
Do not put the CA private key or any AP private key here.

* server.crt contains the monitor leaf with serverAuth and DNS or IP SAN
  for the endpoint checked by the AP, plus any intermediate certificates.
* server.key is its unencrypted private key, never a symlink.
* ap-ca.crt anchors a dedicated AP client CA. A leaf must have CA=false,
  exactly clientAuth and one URI SAN such as urn:roamwatch:ap:ap-a.
  Each AP needs its own key. No CN, IP header or observer credential fallback.
* aps.json is a complete inventory. Use lowercase hostnames and BSSIDs.
  Use the SHA-256 of the DER leaf as 64 lowercase hex characters.
  An empty pin list blocks all secure sessions of this AP. The example
  starts with no usable certificate. Replace the test values before use.

```json
{
  "version": 1,
  "aps": {
    "ap-a": {
      "hostname": "fixture-a", "ip": "192.0.2.10", "site": "lab",
      "radios": {"wlan0": {"bssid": "02:00:00:00:00:01", "ssid": "Fixture", "ess": "lab-lan"}},
      "pins": [],
      "policies": {"syslog": "legacy", "telemetry": "shadow"}
    }
  }
}
```

With the overlay, every frame must carry the OpenWrt priority, time and a
registered AP hostname. Unknown senders are dropped even on the legacy port.
Include all participating APs first. Test exact telemetry and interface names.
The AP identity in the log source (mtls:ap-a) comes from the authenticated
session. The hostname and device-owned claims must match that identity.
An observer-relayed plaintext frame only has the source observer. An allowed
legacy sender could still impersonate other legacy devices. Never authorize
an action from these records. Earlier live state and history retain their
original quality. Allow old radio and station caches to expire before analysis.

| Per-stream policy | Production input | Comparison |
| --- | --- | --- |
| legacy | plaintext | TLS ignored |
| shadow | plaintext | TLS only contributes counts and hashes |
| secure_required | authenticated TLS | plaintext rejected |

The authenticated GET /api/ingress reports per-inventory counters since startup
or last inventory replacement. A match pairs opposite sides of an identical
frame within 30 seconds, at most 128 pending hashes per AP and stream. Repeated
identical messages, changed timestamps and evictions limit the comparison.
Counts indicate admission before downstream parsing and persistence. Compare
SQLite and application metrics as well. This is no delivery guarantee.

For rotation put the new fingerprint first, then the old one with integer
start and end (UTC epoch seconds, end exclusive, at most 86400 seconds).
Atomically rename a complete validated file into place on the same filesystem.
Remove the old pin after switching. Remove both to revoke. Every batch and
idle read checks expiry and pins again. A previously admitted batch may finish.
A missing or invalid file blocks new admissions. Server credentials and CA
changes require a monitor restart, including closing existing sessions.
Back up the data volume and inventory together before migration.

An initially disabled listener leaves legacy parsing unchanged. Once enabled,
the SQLite ingress_guard prevents starting this version without the overlay.
Restore the last valid secure configuration on failure. Only select legacy
for a specific stream by explicit, time-limited operator decision. Rollback
to a previous binary requires a coordinated stop and restoration of the
matching protected profile and data. Older software ignores the guard.

## Transport and testing

TLS 1.2 or newer terminates at the monitor. The observer copies opaque bytes
in both directions with 64 KiB per direction, 10 s write timeout and 900 s
idle timeout. One Unix stream per TCP session, separate from the action
channel and legacy socket. Directory 10001:10001 mode 0750, socket 0660,
observer mount read-only with supplementary group 10001. Both ends verify
Linux SO_PEERCRED. The monitor accepts at most 8 simultaneous handshakes
(5 seconds), 4 sessions per AP, 8 connections per source at TCP ingress and
TLS_MAX_CONNECTIONS (default 32) overall. Size this against the PID budget.
LF or NUL frames, at most 16384 bytes, 10 seconds for a partial frame.
This is a private framing protocol without RFC 5425 octet counting.

Python SSLContext.wrap_socket wraps the connected SOCK_STREAM file descriptor,
including AF_UNIX. Run python3 -m unittest discover -s tests -p test_ap_ingress.py
for a real TLS handshake over loopback, the production pump and a Unix socketpair.
The test substitutes the expected peer UID/GID with the runner identity.
It cannot validate container mounts. In an isolated Docker lab run
sh tests/check-compose-relay.sh for profile rendering and the legacy smoke test.
Then use disposable credentials and the relay overlay. Check the socket owner,
both peer IDs, no server mount on the observer, valid and revoked streams,
reconnect after monitor recreation and no extra listener on the backend IP.
Require a 24-hour shadow pilot per stream before the secure cutover.
