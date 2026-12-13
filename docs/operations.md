# Operations

## Upgrade and rollback

Keep the existing Compose project name, SQLite volume, private environment file, configuration and deployment SSH directory. Do not copy the repository's example environment file over local settings. Use a source checkout at the exact candidate revision. Run `docker compose ... config --quiet` with the usual profile flags to validate the effective configuration without displaying credentials.

New installs default to the project name `roamwatch`. When upgrading an existing stack named `openwrt-wifi-monitor`, keep passing `-p openwrt-wifi-monitor` to Compose, or set `COMPOSE_PROJECT_NAME=openwrt-wifi-monitor` in the local `.env` when you run Compose without `-p`. In Synology Container Manager, keep the existing project name. Compose uses the project name to select containers, networks and default volume names. Starting with a different name creates a separate project. If you choose to rename an existing project, use the backup and restore procedure below and stop the old stack before starting the new one.

Before upgrading, keep the old Compose files and local image tags. Stop the observer and monitor for a consistent volume copy. Run the backup command on the Docker host with the volume mounted at `/data` in your monitor container and a private output directory. The default volume for the `roamwatch` project is shown below. Container Manager installations can use the same commands via SSH.

```sh
umask 077
docker run --rm --network none \
  -v roamwatch_monitor-data:/data:ro \
  alpine tar -C /data -czf - . > roamwatch-volume.tar.gz
sha256sum roamwatch-volume.tar.gz > roamwatch-volume.tar.gz.sha256
```

Keep the archive and the local settings in protected storage. Restore first into a fresh volume using a trusted backup. Check that the restored SQLite file belongs to UID 10001 and test it with the original profile against the fresh volume. To roll back, stop the candidate and point the old Compose profile to the restored pre-upgrade volume. Retain the candidate volume for inspection. Logs received after the backup remain in the candidate volume. Keep the receiver address and port available on just one running observer when switching versions.

```sh
sha256sum -c roamwatch-volume.tar.gz.sha256
docker volume create roamwatch-restore-test
docker run --rm --network none -i -v roamwatch-restore-test:/data \
  alpine tar -C /data -xzf - < roamwatch-volume.tar.gz
```

Recreate both monitor and observer together when upgrading from the old TCP relay. Use the base and optional Compose files from the same revision as the images, with the existing project name and your private overrides. The new relay uses a shared Unix socket. The monitor must run in relay mode and both containers must mount the same relay volume at `/run/roamwatch-relay`. If the observer logs `No such file or directory` while forwarding syslog, check these settings. A fresh usteer snapshot uses a separate HTTP connection and can still appear in the dashboard.

The dashboard reports the observer heartbeat and syslog relay separately. **Syslog relay: Reachable** means the observer could connect to the Unix socket. Verify a fresh AP heartbeat or syslog marker to check the full route from an AP. An older observer may report the relay as **Unknown**. The Compose regression test starts the two containers with the relay volume absent, checks the warning, then restores the matching Compose configuration and verifies TCP syslog delivery.

In relay mode move any AP allowlist to `OBSERVER_SYSLOG_ALLOWED_SOURCES` and clear `SYSLOG_ALLOWED_SOURCES`. The external collector IP and port can stay the same. Check the dashboard and one AP's syslog before changing any AP configuration. For a source release, run `build` followed by `up -d --no-build` using the matching Compose files.

## Storage and privacy

Logs expire by received time after `RETENTION_DAYS` (30 by default). `SYSLOG_MAX_ROWS` caps the number retained. To make room near the SQLite page limit, new batches can remove older rows early. The database reserves up to roughly 9 MiB of page capacity for snapshots and other state at normal budgets. If space recovery fails, the monitor records dropped records and keeps processing subsequent connections. Dashboard storage counters cover the current monitor process. They reset at restart.

SQLite's page limit excludes the write-ahead log, other files and backups. Long-running reads can delay WAL checkpoints. Monitor the volume filesystem's free space. Keep a practical margin above the database cap and avoid slow external mounts. When a smaller limit is configured for an existing larger file, SQLite can reuse pages in that file. To shrink the file, plan maintenance with storage for a verified copy.

Older and imported log rows can have an unknown SSID. New live events use previously received, recent BSS telemetry when its timestamp is consistent with the event. They retain the recorded BSSID, frequency, SSID and FT setting. The live topology can change without rewriting that history.

Station requests and their detailed results expire after about five minutes plus the cleanup interval. The last observer snapshot expires after at least an hour of silence or the configured stale threshold if longer. Inactive agent and radio observations are pruned on the log retention schedule. The last deployed version and last per-AP deployment status stay until deprovisioning or database removal. Recent command results keep AP, action, time and coarse outcome for `ACTION_HISTORY_DAYS`, capped at 500. The UI shows the last 20. A sent steering request records the action outcome. The client can still decline a move. Online station details show an observed move when available.

Keep web credentials, observer token, router credentials and SSH material separate. If an old web password or observer token could have been disclosed, generate replacements locally and recreate both Compose services. Keep the deployment key outside the web monitor. Protect and retire backups on a schedule appropriate for local network data. When decommissioning, remove the data volume, stopped containers, private configuration, keys and backups according to your local retention requirements.

## Remove an AP or rotate its key

1. Switch off the AP entry in your local enrollment inventory. Remove the matching administration entry in `deploy-targets.json` to stop new actions. Stop the observer if immediate revocation is needed during any pending action.
2. Open a separate verified administrator session to that AP. Remove the RoamWatch restricted public-key entry from its `authorized_keys`, checking the exact key fingerprint before editing. Keep the independent administrator key and test an additional administrator login before closing the session.
3. Disable and remove the telemetry service if the AP leaves monitoring. Remove its telemetry collector setting and adjust its own syslog forwarding as needed. For an AP dedicated to the old instance, remove `/etc/roamwatch-ssh` and its preservation entry from `/etc/sysupgrade.conf` after removing the restricted key. The server history ages out on its configured schedule.
4. For rotation, stage a separate observer key directory, enroll with the existing administrator identity, verify the host key and a restricted action, and revoke the previous key. Update the observer bind mount using your regular private Compose flags. Recheck a read-only station query on a test AP before rollout.

`ROAM_TARGET_BSSIDS` optionally restricts observed target radios using a comma-separated BSSID list. The default accepts valid, fresh reports from radios on the same SSID. Target radios need no SSH key because the request is sent on the enrolled source AP. Neither this option nor discovery authorizes new SSH targets. Keep the management segment restricted to trusted peers. Intentional steering should use a single unambiguous source and 802.11v-capable client.

## Verify the restricted SSH path on an OpenWrt AP

1. In **AP telemetry**, confirm that the deployment worker is ready and the test AP has a recent report.
2. Connect a test device to that AP. In **Live clients**, filter by the AP and open **Station details** for the test device. Keep it associated while the dialog reads the result.
3. Check that the dialog shows **Hostapd station details** or **Hostapd ubus (limited details)**. Either result exercises the observer's restricted SSH key and the AP's station command. This is a read-only check.

If the dialog asks for re-enrollment, run the documented enrollment helper with the administrator key and the source revision of the running observer before retrying. Record the AP model, OpenWrt version, candidate revision and result. Use synthetic or redacted client identifiers in a shared report.
