# Private monitor and observer channel

This development pair supports one observer on the same Linux Docker host. The monitor-only profile needs no channel. Both observer profiles select `OBSERVER_CHANNEL=unix`. No web route accepts snapshots. Caddy and Traefik exclusions stay in place. The separate one-way syslog relay, AP TCP ingress and IP filters retain their existing behavior.

## Snapshot freshness

The monitor stores the sample's monotonic timestamp from the local channel alongside its wall-clock timestamp. The two processes must share the same monotonic clock. For each read the monitor uses the larger of the two elapsed times. A clock reading before the sample or a missing monotonic timestamp makes the snapshot unavailable. In particular, a wall-clock rollback cannot extend eligibility. A forward jump can temporarily make a report stale.

The dashboard uses `OBSERVER_STALE_SECONDS` (default 90). Scoped station reads, station actions and deployments require the stricter `OBSERVER_ACTION_MAX_AGE_SECONDS` (default 15). The exact limit is inclusive. A radio sighting also ages by the elapsed sample time. The monitor adds the nullable `observer.sampled_ns` column during database initialization. Old rows are ineligible. Starting the listener clears the cached snapshot even if the Observer ID is unchanged. Wait for a new authenticated sample after restart.

## Provision the pair

Use a clean checkout and a disposable Docker host for the first test. Build both images from the same revision. The following example provisions a fresh key volume for a test installation. Choose a unique volume for each pair. The helper uses the matching monitor image, runs as its normal UID and never prints key bytes. Only this helper mounts the key volume read-write.

```sh
docker build -t roamwatch-channel-monitor:lab -f Dockerfile .
monitor_id=$(docker image inspect -f '{{.Id}}' roamwatch-channel-monitor:lab)
keys=roamwatch-local-keys
docker volume create "$keys"
channel_key() {
    docker run --rm --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges -v "$keys:/run/roamwatch-keys" \
        --entrypoint python "$monitor_id" /app/observer_channel.py "$@"
}
channel_key init
```

The example is for a **new** volume. Check the name before provisioning. Init refuses an existing file. Select the same volume and a stable observer identity in the installation environment. Keep the actual secret out of environment variables, Compose, source control, build contexts and support bundles.

```dotenv
OBSERVER_ID=local
ROAMWATCH_CHANNEL_KEYS=roamwatch-local-keys
OBSERVER_INTERVAL=3
```

The ID is 1–63 ASCII letters, digits, dots, underscores or hyphens, beginning with a letter or digit. The default is `local`. Both peers bind the name to the per-installation key. Reusing the same key on another instance defeats this separation. Never mount either private volume in a proxy, AP ingress service or unrelated container.

| Volume | Monitor | Observer | Contents |
| --- | --- | --- | --- |
| observer-channel | RW | RO | `/run/roamwatch-channel/exchange.sock`, 0660 |
| observer-keys, external | RO | RO | `/run/roamwatch-keys/channel.json`, 0440 |
| syslog-relay | RW | RO | `/run/roamwatch-relay/syslog.sock` when relay mode is active |

The channel directories are owned by 10001:10001 with mode 0750 inside both containers. The key file and socket have the same owner. The observer uses primary UID/GID 10003 and supplementary GID 10001. The kernel supplies the peer UID and primary GID on both ends. PID values can differ across namespaces. Validate with the exact daemon, UID mappings, filesystem and DSM ACLs. If volume initialization does not preserve metadata, stop and investigate in the lab. Keep capabilities dropped. A host-specific ID mapping must produce the expected IDs inside both containers.

## Exchange and reliability

A single monitor locks the socket directory and replaces only its stale socket. The monitor accepts at most four concurrent handlers with a listen backlog of four. One authenticated stream owns the writer slot. A second session cannot evict it. Each direction checks Linux SO_PEERCRED before exchanging application data. Both ends must see the same host monotonic clock.

Each session uses a 32-byte key ID, a random 32-byte nonce from each side, the configured ID and a versioned protocol label. HMAC-SHA256 derives a session secret and distinct request and reply keys. The peers authenticate separate monitor, observer and admission proofs. An ordered frame uses an unsigned sequence, monotonic sample timestamp, bounded byte length, 32-byte MAC and JSON body. Replies also authenticate the request MAC. Sequence starts at one per fresh handshake. A new connection requires a new sample. The receiver rejects earlier samples and checks the collection age again inside the database transaction.

The local channel authenticates both peers and protects integrity. **Payloads are not encrypted.** This implementation relies on Linux socket isolation and a trusted Docker host. A process with both the authorized identity and a stolen shared key can impersonate its peer. This protocol is specific to RoamWatch and requires independent review before release. Never bridge the socket over a network. Use a separately designed mutually authenticated encrypted transport for remote observers.

| Limit | Value |
| --- | --- |
| Snapshot / reply JSON | 4 MiB / 64 KiB |
| Handshake, active frame I/O, client request plus reply | 4 seconds each |
| Idle wait for next frame | 45 seconds |
| Collection interval | 1–30 seconds, default 3 plus processing |
| Maximum sample age | Smaller of 15 seconds and the configured action freshness |
| Failed exchanges | Close stream, fresh handshake and collection. Retry delay grows to 16 seconds or the longer configured interval. No immediate replay. |

The monitor removes the cached snapshot at channel startup. First migration or a changed ID closes pending work with an error. For the same ID, restart preserves SQLite claims. Results, snapshot and new job claims commit in a single transaction before the monitor responds. If the reply is lost, the observer retains completed results in memory until a verified reply. Repeated results do not repeat the action log. The worker remembers the last 128 IDs per slot during its lifetime. Durable protection comes from the monitor's claimed/running state. No issued job is automatically sent again.

A crash between commit and delivery can lose a job. An observer restart can lose a completed result. Station jobs expire after 25 seconds, running deployments after 90 seconds and unclaimed deployments after 30 minutes. Treat an absent result as unknown and check the AP before a new manual request. Restoring an old database can also restore pending work. Isolate the observer and reconcile queues before reconnecting after restore.

## AP action policy

Without the deployment overlay the pair exchanges observations only. The overlay opts into SSH actions on both ends using `TELEMETRY_DEPLOY=1`. Set `OBSERVER_ACTIONS` to an explicit comma-separated list. An empty value disables all actions. With the overlay and no setting, all three existing actions are enabled for compatibility. Unknown or repeated entries stop startup. The monitor checks its policy and current worker capabilities again at dispatch. The observer checks local policy before starting SSH.

| Right | Requirements |
| --- | --- |
| `station.read` | Fresh association, enrolled AP and valid SSH runtime. Works with relay port 0. |
| `steer` | Separate permission for an eligible observed target, fresh candidate, AP enrollment and AP checks. Works with relay port 0. |
| `deploy` | Valid SSH runtime and an approved collector. Use `TELEMETRY_COLLECTOR_IP` and `TELEMETRY_COLLECTOR_PORT` for direct delivery. Empty values inherit the observer IP and relay port. |

For a read-only pilot start with `OBSERVER_ACTIONS=station.read`. Use the [SSH staging procedure](observer-ssh.md). The optional enrollment flag `--station-only` skips collector configuration and replaces the AP dispatcher to deny deployments. **That dispatcher still supports both station reads and steering.** The observer and monitor enforce the narrower list. A stolen SSH key may retain the AP dispatcher's wider permissions. Re-enroll with approved collector settings before enabling deployment later. The same applies after changing the collector or interval. The channel does not implement disconnect. These service-wide limits do not provide individual browser-user roles.

## Rotation and revocation

Use the helper above with the existing verified volume and matching local image. Keep the same observer ID. Verify host time first. The default overlap is 300 seconds, bounded to 1–86400 seconds. The helper uses a directory lock and atomically replaces the file. A second rotation during an active overlap is refused.

```sh
channel_key rotate --overlap 300
# Confirm fresh reports from the newly connected observer.
channel_key revoke-old
```

The observer re-reads the active key before each sample and opens a new stream on change. The receiver re-checks valid keys for every authenticated request, including existing sessions. The client also checks before accepting a reply. The previous key expires by wall time. Remove its bytes with `revoke-old` after verification. A clock rollback might otherwise reopen the old interval. Revocation does not undo an already accepted operation. For suspected compromise isolate the affected services, replace the trust material from a clean environment and reconcile outstanding work before resuming.

## Migration, checks and rollback

1. Drain actions and keep a verified SQLite backup, the old image IDs, Compose selection, private settings and original project name. Preserve the old token securely for the old pair only. A coordinated transition can interrupt observation briefly.
2. Provision the private volume, select the candidate pair, and remove legacy token and URL injection from overrides. The new processes reject nonempty legacy settings. Check the final Compose model privately for late image overrides, unintended mounts, IDs and action rights. Never run two writers against the same database.
3. In the isolated lab run `sh tests/check-compose-relay.sh`. The test uses fresh synthetic credentials and fixtures. It covers both Compose variants, proxy selections, denied HTTP submissions, channel key rotation, monitor restart, numeric credentials and independent relay recovery. Run `sh scripts/test-synology-isolated.sh` separately on the target DSM test system.
4. Verify a new observer timestamp and real node count in the intended environment, a new syslog marker exactly once and HTTP 404 on POST to `/api/observer` directly and through every proxy. Confirm each permitted action independently with an authorized fixture. Missing keys or a peer mismatch must never trigger HTTP fallback.
5. For rollback stop both new services, reconcile in-flight operations, and restore the old matched pair and configuration with the existing data volume. The additional binding table is ignored by the former version. Test any database restore separately. Keep the external key volume private. Never remove the data volume as part of this transition.
