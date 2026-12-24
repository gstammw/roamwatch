# OpenWrt telemetry transport

The station agent and the OpenWrt system log have separate migration policies.
This page covers the station agent, including its one-shot `--inventory-only`
operation. The AP hostname comes from `system.@system[0].log_hostname` or the
kernel hostname. Register it with the AP ID and management IPv4 in the [monitor
inventory](ap-ingress.md). TLS proves the AP ID through its per-AP certificate.

The restricted deploy command keeps its three approved arguments and exact
archive SHA-256. Its target and port are still the legacy collector. The
installer only updates the agent, its service and `wifi_monitor` settings.
No TLS configuration or credentials are installed through the observer.
After this upgrade, re-enroll each AP with restricted deployment from the
candidate revision before provisioning TLS, even if an administrator already
installed the new agent directly. Alternatively remove the old restricted
deployment approval. It could otherwise still authorize an older agent that
ignores the TLS policy. Changing the approved payload or collector arguments
requires SSH re-enrollment. TLS policy and certificate changes alone do not.

## Select the transport on the AP

Prepare the AP TLS client and its loopback telemetry listener on
`127.0.0.1:15516` according to the [AP enrollment procedure](ap-tls-pilot.md). Keep the directory
`/etc/roamwatch-tls` a regular directory owned by root:root with mode 0700.
As root stop `/etc/init.d/wifi-monitor-telemetry` before first provisioning or
changing the transport. Create the empty `telemetry.required` marker first.
Prepare a separate file on the same filesystem and atomically rename it to
`telemetry.mode`. Both files must be regular root:root files with one link
and mode 0600 or 0400. Use exactly one line terminated by LF.

| Policy file example | Destinations |
| --- | --- |
| `shadow 192.0.2.10` | Legacy collector and local TLS listener, with identical sampled bytes |
| `secure_required 192.0.2.10` | Local TLS listener only |

Use the management IPv4 from the monitor inventory. The agent checks at each
sample that the address is assigned exactly once to a non-loopback local
interface. Multiple interfaces and addresses are supported when the configured
address is unambiguous. The agent does not infer a management address from
the route to its loopback listener. A missing address, duplicate address,
invalid policy or missing policy after the marker was created pauses all
station-agent traffic. Check `logread` for the diagnostic.

Start the service and check the reported running version, per-stream
`/api/ingress` counters and recent monitor records. An installer or local
TCP success only confirms the corresponding local operation. It does not
confirm TLS authentication or monitor ingestion. Set the corresponding policy
in the monitor inventory separately. During a coordinated change, in-flight
frames and samples taken during downtime may be missed. The agent keeps one
sample at a time and sends the next fresh sample after a failure.

Keep the marker during any restore to a valid TLS client generation and
configuration. If the mode file disappears while the marker remains, the
agent stays closed. Deleting both transport files intentionally restores the
pre-enrollment legacy sender on the next sample. Treat this as an explicit,
time-limited administrator rollback with the monitor policy and network
boundary coordinated first. A backup or sysupgrade that removes both files
has the same effect. Preserve the enrollment state with appropriate private
backup controls and enforce secure ingress independently on the monitor.

## Verify on an isolated AP

Run `python3 -m unittest discover -s tests -p test_ap_telemetry_transport.py`
for station, inventory, byte comparison and failure cases with synthetic
interfaces and destinations. This test invokes the agent shell with
OpenWrt command fixtures. Use a disposable OpenWrt 25.12.6 AP to verify the
actual `nc`, `stat`, procd and TLS client.

For CPU, network and memory measurements, run the same fixed radio and
station workload for five minutes in each of legacy, shadow and
`secure_required` at the intended polling interval. Record the AP model,
firmware and TLS package version, report counts, per-process CPU ticks from
`/proc/PID/stat` and sampled RSS from `/proc/PID/status` for the TLS client
and agent, plus management-device `tx_bytes` before and after each run.
Capture TCP connections and TLS ClientHellos on the management path with
disposable credentials and no live clients. Keep the same system-log policy
in every run and identify its packets separately. A nonempty sample opens
one local TCP connection in each TLS-enabled mode and normally starts one
TLS handshake. At the default 8-second interval this is at most about 450
attempts per hour per AP. The sample and send time reduce that rate. Use the
measured connection and handshake counts to check the assumption. Test a
TLS listener outage and reconnect. Verify that legacy continues in shadow
and that `secure_required` sends zero packets to the legacy collector.

Perform the 24-hour shadow pilot and certificate checks before production
cutover. [AP enrollment and pilot procedure](ap-tls-pilot.md)
