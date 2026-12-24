# Manual BSS transition requests

The existing restricted SSH command takes the interface, station MAC, source
BSSID, target BSSID and neighbor report. The dispatcher checks the live source,
station authorization and association, and the station's advertised 802.11v
support. It also checks that the hostapd BSS advertises an integer
`dialog_token` argument. The request keeps the existing validity period and
sends with disassociation imminent and abridged both disabled.

The dispatcher allocates tokens on the source AP. It allows one outstanding
manual request per source BSSID and station, counting from the completion of
the local RPC. It uses whole seconds from `/proc/uptime` and waits for a
difference of 16 seconds to guarantee at least 15 elapsed seconds. It applies
the same interval after a failed or timed-out RPC because the AP may already
have processed the request. The sequence uses 2–255 and rotates on the next
request for a retained pair. OpenWrt's usteer normally uses 1 for policy-driven
requests and can echo a client-provided token in response to a query. Those
requests are outside this allocator's coordination.

`/var/run/roamwatch-btm` holds private AP-local state across SSH processes.
An atomic directory lock serializes the small state update and local RPC. The
ledger holds at most 256 pairs and 16 KiB, and can evict an expired pair to
admit a new one. State is replaced atomically. A busy lock, invalid state,
missing clock or no space for an active pair blocks the manual request. The
dispatcher also blocks requests in the first 16 uptime seconds after reboot.
The AP needs `stat -c`, `awk`, `ubus`, `sed` and `jsonfilter` for this path.

If installed, `/usr/sbin/roamwatch-event` gets one `attempt` before the RPC and
one `accepted` or `failed` afterward, both with the same random request ID.
`accepted` records a successful local hostapd RPC. `failed` records an RPC
without confirmed local acceptance. Radio delivery, station response and
association each require their own evidence. The product's legacy SSH
`sent` result denotes local acceptance. Helper output is suppressed, and
helper errors cause no retries. An AP without the helper can still issue
manual requests.

Re-enroll the AP with the updated dispatcher through the usual administrator
procedure. If the dispatcher is interrupted during submission or cannot save
the completion record, it keeps the lock in place. To recover in a maintenance
window, suspend manual requests, confirm all previous dispatcher and ubus
processes are finished, and wait at least 15 seconds. Inspect the private
state and remove the abandoned lock directory and its `next` file. Replace a
damaged ledger only after the same wait. To roll back the dispatcher, re-enroll
from the previous version and treat its manual request results according to
that version's token and evidence behavior.

The local tests use a synthetic hostapd command and AP uptime. Verify the
method signature and AP command availability on the exact OpenWrt package
build, and confirm the generated token in a controlled radio capture before
deployment.
