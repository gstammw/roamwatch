# OpenWrt TLS pilot, one device on one management segment

No change to the general setup script, the stock log service or existing
APs is automatic. Do not proceed to a device until the candidate images
and the isolated relay test have passed. Keep the two streams independent.

## Preconditions

* The [25.12.6 aarch64_cortex-a53 packages index](https://downloads.openwrt.org/releases/25.12.6/packages/aarch64_cortex-a53/packages/)
  listed stunnel 5.75-r1 (93.1 KB compressed on 2026-12-14).
  [OpenWrt packaging](https://github.com/openwrt/packages/blob/openwrt-25.12/net/stunnel/Makefile)
  depends on libopenssl, zlib and libpthread. Check the actual signed feed,
  device architecture, custom build and free overlay before any installation.
  On the isolated test device check `ubus call system board`, `apk --print-arch`,
  `apk policy stunnel`, `apk add --simulate stunnel`, `df -k /overlay` and
  `free`. Record the incremental installed dependency size separately from
  the download size. No estimate here substitutes for those measurements.
* Inspect `/usr/bin/stunnel -version` and the [stunnel manual](https://www.stunnel.org/manual.html).
  Do not activate a second package default service. Confirm the dedicated
  client can load its files before dropping UID/GID to 65534. Ensure no
  other service or untrusted local user can take or write to the loopback
  ports. TLS attests the AP. It cannot distinguish programs on that AP.
  The AP, local services and local root are in the same trust boundary.
* Use the [monitor inventory](ap-ingress.md) and verify the actual hostname
  and BSS assignments. Test with one AP before expanding. Inspect alternate
  remote log outputs, including other UCI system sections or custom daemons.
  The helper assumes exactly one stock system section and an empty log_prefix.
  Confirm the actual logread format against the ingress parser first.
* Update or revoke obsolete restricted deployment approvals before enrollment.
  Keep keys out of SSH deployment archives and the observer. See
  [telemetry transport](ap-telemetry-tls.md) for role separation and recovery.

## Offline preparation

Use a private working directory outside the source checkout. Dependencies
are Python 3.11+, cryptography and OpenSSL 3. Supply a dedicated offline
EC issuer (P-256 or stronger), a separate single-root server trust anchor
and the current monitor server leaf with an exact IP SAN. Keep the offline
issuer key in a controlled temporary private workspace, mode 0600. The
tool expects an unencrypted key there. Neither CA key belongs on the AP
or the monitor. Securely manage the offline copy of the AP private key
or discard it after verified transfer. Use a new empty output path each time.

```sh
umask 077
python3 "$SOURCE/scripts/prepare-ap-tls.py" --inventory "$PRIVATE/aps.json" \
  --issuer-cert "$PRIVATE/ap-ca.crt" --issuer-key "$PRIVATE/ap-ca.key" \
  --server-ca "$PRIVATE/server-ca.crt" --server-cert "$PRIVATE/server.crt" \
  --ap ap-a --destination 192.0.2.58 --server-ip 192.0.2.58 --port 15514 \
  --syslog --telemetry --days 60 --overlap 3600 --out "$PRIVATE/next"
```

The example values are documentation addresses. Destination is the TCP peer,
possibly a relay. Server IP is the expected monitor IP SAN, which may differ.
The management address used by the station agent is a third value. Omit
either stream switch to provision just the other listener. Use the same
selection on renewal unless deliberately changing stream coverage.

A successful command writes a fresh per-AP key, an authenticated client
certificate, a server trust anchor, validity limits and a stunnel configuration
inside a directory named by the leaf fingerprint. The separate active file
selects that directory. The inventory candidate preserves existing policies.
Only the fingerprint directory and active selector are AP material. The
inventory and checksum file stay private to the operator. Never reuse
partial results. Check the manifest inside the slot with sha256sum -c
against the separately transferred checksum list. This checks file integrity,
not provenance. Transfer over a verified administrative channel.

## Activation in the lab

1. Back up the current inventory, device service files and UCI configuration.
   Reject a stale edit if another administrator has changed the inventory.
   Review the exact per-AP diff, set the intended streams to shadow and
   publish the complete aps.next.json as aps.json by atomic rename on the
   monitor's filesystem with the required ownership. Counters reset on edit.
2. On the test AP stage openwrt/roamwatch-tls-run as /usr/sbin/roamwatch-tls-run
   and openwrt/roamwatch-tls.init as /etc/init.d/roamwatch-tls, root:root 0755.
   Create /etc/roamwatch-tls and its fingerprint subdirectory root:root 0700,
   all files root:root 0600. Publish the active selector by atomic rename
   after verifying every slot file. Use the provided service under procd.
   No automatic AP deployment permission is granted by preparing these files.
3. For **system log** use a single line shadow in syslog.mode while the
   original TCP remote remains active. A second logread follows logd into
   127.0.0.1:15515. Match log_hostname and log_trailer_null as in the
   [stock service](https://github.com/openwrt/openwrt/blob/v25.12.6/package/system/ubox/files/log.init).
   Without syslog.mode the second logread is absent. Keep the stunnel
   process out of the system log to avoid feeding connection errors back.
4. For **telemetry** provision telemetry.required and telemetry.mode as
   documented separately. Verify 127.0.0.1:15516. Run the TLS service before
   resuming the station agent. Check named procd instances, port owners and
   packet counters. Deploying a new station agent requires separate SSH approval.
5. On a wrong clock the launcher waits and rechecks every 30 seconds. Verify
   NTP independently and check for time jumps, including after boot. The
   validity interval is a startup bound, not a proof of synchronization.
   The monitor checks client expiry on live streams. Server validation occurs
   at handshake. Restart the tunnel for server certificate changes. An offline
   AP, invalid identity or missing tunnel must never trigger plaintext retry.

## 24-hour acceptance and reversal

On a disposable AP first test a wrong server IP SAN, wrong CA, network loss,
monitor restart, AP restart with incorrect time, expired slot, renewal and
removal of the active pin. In each case verify admissions at the monitor.
A local nc success only shows a loopback write. There is no remote ACK or
disk queue. Telemetry starts a TLS connection per payload. At 8 s nominal
period expect at most about 10800 scheduled connections per day per AP,
less with sample and transport delays. The log path is long lived.

Then compare both paths over 24 h. Store private snapshots of /api/ingress
before edits and restarts. Add numbered synthetic system-log markers at
known times. Check all markers, one production record each, zero wrong
bindings, no unexplained gaps and healthy agent age throughout. Compare
per-stream matched counts, decoded records and duplicates separately. A
hash match is approximate for repeated identical frames. Report coverage
as unknown when a source cannot be independently counted.

Measure a quiet baseline and each mode with openwrt/measure-ap-tls.sh
on the management interface. It samples 61 times over 600 seconds. Compare
process CPU tick deltas per PID divided by CLK_TCK and elapsed seconds,
peak RSS and interface byte deltas. Ignore spans across restarts or resets.
Use a quiet isolated network, as counters include unrelated traffic.
Also record wall time per sample, AP free memory, reconnects and missed
heartbeats. Agree device-specific limits before running the test.

For cutover stop the affected sender briefly. For syslog disable stock
remote forwarding in the approved configuration, apply it and verify that
no older plaintext publisher remains. Set syslog.mode to secure_required.
For telemetry atomically change its mode to secure_required. Set the same
stream policy on the monitor, restart the affected services and verify a
fresh secure marker. Block remaining plaintext traffic as soon as possible.
A short gap or replay from logd is possible. Count it explicitly.

Renew well before expiry using a fresh output directory and current pins.
The first pin is new, the previous pin is accepted for at most 24 h, default
1 h from issuance. Publish inventory first, switch active and restart the
tunnel. Verify both streams, remove the old pin, then retire the previous
slot. For a failed rotation revert the selector while the old pin is valid.
For compromise remove all affected pins and leave secure_required in force.
For a failed rollout restore the previous secure pair, or stop the affected
sender. Returning to legacy requires an explicit scoped operator exception
with a deadline and coordinated changes on both sides. Never remove the
telemetry marker as a recovery automation.
