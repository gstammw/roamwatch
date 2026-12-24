# Optional AP evidence for OpenWrt 25.12.6

**Private lab build.** This alternative package replaces the AP's usteer in a disposable
test image. Keep the existing daemon and the optional variant mutually exclusive.
No second subscriber, general bus monitor, hostapd patch, observer image change
or automatic AP installer is required. Existing shell-only installations can
continue reporting. They lack authenticated dialog evidence.

## Why this path

In [hostapd's callback](https://github.com/openwrt/openwrt/blob/v25.12.6/package/network/services/hostapd/src/src/ap/ubus.c#L1859-L1870)
each peer status replaces the previous status. A second subscriber returning
success after usteer can change a Query result from 1 to 0. Silently deferring a
reply can affect the 100 ms timeout. A global monitor would need bus-wide access.
Instead, prepare.py verifies the exact usteer source and init file in the SDK
build tree. It wraps the existing subscriber callback and the two existing BTM invocation sites in the pinned ubus.c.
The wrapper copies bounded evidence, preserves errno and returns the original
handler's return value verbatim. It never completes, defers or modifies a ubus
request. The existing SSID selection and hostapd object discovery determine coverage.

## Capability matrix

| Input | Evidence | Still to check |
| --- | --- | --- |
| OpenWrt v25.12.6, hostapd-full.config, full hostapd/wpad with mbedTLS | CONFIG_WNM and CONFIG_UBUS enabled in the full configuration. Upstream ubus exposes the BTM method under CONFIG_WNM_AP. | Check selected package, actual compiled flags and notifications on each device. |
| basic and mini configuration | CONFIG_UBUS set, CONFIG_WNM commented out in the reviewed templates | No BTM capability inferred. Verify the advertised method or keep it disabled. |
| OpenWrt 25.12 packages usteer 1d6524c6-r1 | Same archive SHA-256 as the local input. The public aarch64_cortex-a53 packages index includes the stock APK. | Standard package has no RoamWatch event output. No automatic substitution. |
| Optional usteer-roamwatch with matching event sender | Native Linux compilation of the modified local_node.c and sender. Synthetic callbacks, binary fields, restart and pressure tests. | Target SDK, procd, netlink BSSID availability, permissions, actual radio and timing tests. |
| Operator build r33311-981c978eff | Version supplied by the operator | Runtime identity and behavior unverified. No claim about its installed packages. |

[OpenWrt package recipe](https://github.com/openwrt/packages/blob/openwrt-25.12/net/usteer/Makefile) ·
[full](https://github.com/openwrt/openwrt/blob/v25.12.6/package/network/services/hostapd/files/hostapd-full.config) ·
[basic](https://github.com/openwrt/openwrt/blob/v25.12.6/package/network/services/hostapd/files/hostapd-basic.config) ·
[mini](https://github.com/openwrt/openwrt/blob/v25.12.6/package/network/services/hostapd/files/hostapd-mini.config) ·
[hostapd patch](https://github.com/openwrt/openwrt/blob/v25.12.6/package/network/services/hostapd/patches/600-ubus_support.patch)

## Data path

The hook reads only sta-authorized, departure notifications, bss-transition-query
and bss-transition-response. The three INT8 response fields use blobmsg_get_u8.
Neighbor bytes and target BSSID are optional. Malformed required fields or an
oversized event invalidate the continuity assumption. libubox aliases BOOL and
INT8, so the wire format cannot distinguish two producers using those aliases.
The method schema determines the interpretation. The automatic request mirror observes calls to hostapd independently of the callback. See [automatic request evidence](btm-dialogs.md) and [manual requests](manual-btm.md).

The callback only touches memory, clocks and a uloop timer. It retains up to 32
records and 128 current link bindings. A timer drains at most four records per
iteration via nonblocking Unix datagrams. The independent root-local receiver
owns /var/run/roamwatch-events (0700). It accepts the package-private native
record ABI and sends LF-framed records to 127.0.0.1:15516 only. The existing
[mutual TLS client](ap-tls-pilot.md) owns remote authentication. A loopback
write does not imply delivery. Require a trusted AP and local service boundary.
A local untrusted process able to impersonate the loopback service is outside
this design. Leave the feature off on such devices.

Every authorization creates a fresh link generation. A departure uses only a
currently tracked link. An object change, an SSID enablement change, a queue
overflow, invalid frame or failed local handoff discards local bindings and
advances the stream epoch. The next valid frame carries a preceding gap in the
association stream. The BTM stream identity changes too. This may invalidate
unaffected radios conservatively. Boot ID comes from the kernel. A process
restart uses fresh random stream IDs. procd restarts the optional variant on
bus loss with bounded attempts, runs configuration again and lets usteer
rediscover hostapd objects. After prolonged bus loss inspect procd and restart
in the lab. Downstream loss may only become visible at a later sequence jump.
An absence of messages gives no assurance of continued coverage. Historical
AP assertions never authorize control actions. No NTP error bound is supplied
by this helper, so cross-device timing can remain unknown.

## Private lab revision 3

Use the monitor with the additional initiator filters before enabling an r3 AP sender. Keep the sender and usteerd from the same package. The private local datagram ABI is now 2. The JSON envelope stays at version 1. An older receiver rejects the new local ABI. The stock AP and the r2 lab image supply no automatic request pairs. No schema migration is required. Roll back the two AP binaries together before reverting the monitor.

The pre-call hook reads the prepared argument buffer, snapshots the station and source, and enqueues the attempt. The original 100 ms ubus call still runs once with its original arguments, even if capture fails. A nested call can reset or remove the node. The outcome hook uses the copied record and discards an outcome if the epoch changed. The queue stays at 32 records. A capture loss resets the bindings and the next callback records a gap. There is no completeness signal for a silent process, an unobserved caller or downstream loss.

Run `sh tests/check-ap-auto.sh` for the extra native stub checks and `python3 -B -m unittest discover -s tests -p test_d24_auto.py` for the new integration cases. The stub compares the actual call arguments and result, including under nested calls, pressure and clock failures. Repeat against the selected firmware on isolated hardware before making latency or behavior claims.

## Reproduction and rollback

Run `sh tests/check-ap-events.sh` with a Linux compiler, Python, GNU tar and
zstd. The command checks archive hashes, modifies a temporary extracted copy,
compiles the actual translation unit and sender, and compares original and
wrapped handlers using synthetic blobmsg data. Policy, timers and station
lookups are stubs. The test does not run a real ubusd. Check query=1/1,
allowed=0/0 and denied=17/17 plus pressure and type checks.

For separate target validation copy openwrt/events to an empty SDK package
directory named usteer-roamwatch. Place the verified sources/usteer archive in
the SDK dl directory. Use the matching SDK and feeds, select the optional
variant alone, and build package/usteer-roamwatch/compile with verbose output.
Check installed files, linkage, package conflict, exact runtime hashes and
upstream license obligations before any use. Do not distribute this experimental
combined build without resolving license compatibility. Never install on a
production AP for validation.

On a disposable AP first compare usteer configuration, SSID coverage and
subscriber count before and after the change. Verify bus recovery, reload,
a changed object ID and a changed BSSID. Test allowed and rejected clients,
one Query and one non-enforcing manual Request, loss of the local receiver,
invalid AP time, high event rate and radio performance. Check p50/p95/p99 of
hostapd decisions with and without capture. Compare decisions, missing reports,
RSS, CPU and p95/p99 before accepting any additional delay. Approval needs
identical decisions and no additional control-path timeouts.

Provision telemetry in secure_required mode and the matching monitor first.
The event service requires a root-owned 0600 events.enabled file in the private
/etc/roamwatch-tls directory and an explicit start. Without this receiver the
optional binary discards queued evidence. For rollback stop event forwarding,
remove the enable marker and restore the original tested firmware/package,
configuration and dispatcher. Verify one usteer instance and no new subscriber.
Do not reactivate cleartext as a remedy for a TLS failure.
