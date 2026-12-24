# Stage observer SSH access

Use this procedure for the optional deployment profile on a Linux Docker host. It covers the standard and Synology Compose files. Monitoring alone requires neither an SSH mount nor the deployment overlay.

| Setting | Purpose |
|---|---|
| `ROAMWATCH_DEPLOY_SSH_DIR` | Administrative source used by the enrollment helper. Defaults to `./deploy-ssh`. Keep the original in place for upgrades. |
| `ROAMWATCH_OBSERVER_SSH_DIR` | Absolute host path of one published generation. Required with `compose.deploy.yaml`, mounted read-only at `/run/deploy-ssh`. |

On upgrade, keep the old project, Compose file order, image pair, private settings and data volumes. Preserve the existing restricted key, verified host pins, dispatcher and approved archive. Staging copies two files locally. It never contacts an AP. Do not run enrollment to change ownership. New installations can explicitly create their first key during [initial enrollment](../README.md#3-enroll-aps-for-telemetry-and-roaming-requests). Restore missing keys in existing installations.

## Select the observer identity

The default image uses 10003 for both UID and GID. The monitor retains 10001, including the shared group. Both images must be updated together because the monitor checks the Unix peer credentials for the channel and TLS ingress. The separate OBSERVER_ID still identifies the logical observer. Do not mix the previous image pair with this configuration.

Run the following on the daemon host using the PID of a verified process in the intended container user namespace. The plan reads its UID and GID maps independently and checks mapped numbers against host users and groups. No configuration is written by default.

```sh
pid=$(docker inspect -f '{{.State.Pid}}' roamwatch-observer-1)
python3 -I scripts/setup-observer.py --pid "$pid"
```

For installation, use a dedicated operator-owned directory (0700) outside the checkout. The next example assumes an existing empty directory. Include the same parent on every subsequent check.

```sh
parent=/srv/roamwatch-instance/observer-ssh
python3 -I scripts/setup-observer.py --pid "$pid" --parent "$parent" --apply
```

The generated compose.identity.local.yaml (0600) is an additional final -f layer. It requires Compose with !override support. Never overwrite the tracked Compose files or an existing deployment override. The saved ID and namespace mapping must remain valid. A different owner, altered file, new collision or changed mapping requires a separate migration. A plan without the parent is a fresh allocation proposal. Check the effective model before starting. The helper does not reserve a system account, discover all numeric file owners, check all other containers or replace DSM ACL review. Coordinate the allocation in host administration and repeat the check before upgrades. Check the monitor identity 10001 separately.

The range is 10003 through 19999. With a non-default choice, the override selects a local observer image and passes RW_OBSERVER_ID as a build argument. Build that exact variant locally and repeat image checks and scans before use. The standard prebuilt image and its scan do not cover another ID. The observer account in the image is required by ubus and SSH. An unrelated account with the same numeric ID must not be used. Do not change only the Compose user.

To stage SSH files as well, add --source /srv/roamwatch-instance/deploy-ssh --generation gen-01 to the setup command. The source must be a separate private folder. The deployment overlay still needs ROAMWATCH_OBSERVER_SSH_DIR pointing to the new generation. The generation is never activated automatically. A repeated --apply without SSH inputs reuses the existing override. Rotation requires a new generation name. On a staging error, an already-published identity file can be reused. No existing generation is replaced. Do not roll back to an identity colliding with an unrelated host account.

## Prepare a generation

Run the trusted helper on the daemon host, in its host user namespace. Use a disposable test instance first. The example uses an existing administrator-owned source with mode 0700, private files with mode 0400 or 0600, and a separate, pre-created, empty parent directory with mode 0700. Use absolute paths without symlinks. Keep both trees outside the source checkout for new deployments. Check that the mapped account belongs only to the intended service. Pause changes to the enrollment files while staging.

Use the host PID of a verified running observer with the same user namespace configuration as the candidate. A monitoring-only test instance can provide the PID before enabling deployment. Confirm its identity and effective user namespace again after a restart. The standalone helper defaults to 10003. For a custom selection add --observer-id with the selected container number. It resolves UID and GID independently through the process maps. If using trusted captured mappings instead, replace `--pid` with `--uid-map /absolute/uid_map --gid-map /absolute/gid_map`. Do not reuse another host's mappings.

```sh
observer_pid=$(docker inspect -f '{{.State.Pid}}' roamwatch-observer-1)
stage_observer_ssh() {
    python3 scripts/stage-observer-ssh.py \
        --source /srv/roamwatch-instance/deploy-ssh \
        --parent /srv/roamwatch-instance/observer-ssh \
        --generation gen-01 --pid "$observer_pid" "$@"
}
stage_observer_ssh
```

The default checks paths, metadata, mapping and the host library and kernel rename interface without copying keys. Check both resulting IDs against the intended device. The check cannot guarantee chown rights, filesystem support or successful SSH authentication. Confirm the mapped ownership and the selected generation before running `stage_observer_ssh --apply` in the same shell. Applying usually requires a host administrator. Never grant ownership-changing capabilities to the observer.

The Linux helper writes a temporary directory, synchronizes its files and publishes the whole generation with `renameat2(RENAME_NOREPLACE)`. Only `id_ed25519` and `known_hosts` are copied. The generation is 0700, each file is 0400 and ownership follows the mapped UID/GID. Existing generations cannot be replaced. On failure check the reported cause. If publication succeeded but directory synchronization failed, inspect the generation before proceeding. No in-place fallback is provided.

## Activate, verify and roll back

1. Set `ROAMWATCH_OBSERVER_SSH_DIR=/srv/roamwatch-instance/observer-ssh/gen-01` in the private instance environment. Keep the enrollment variable unchanged. Never use a symlink to switch generations.
2. Use the actual project and full overlay order. The standard test profile uses `-f compose.yaml -f compose.observer.yaml -f compose.deploy.yaml`. On DSM use `-f compose.synology.yaml -f compose.deploy.yaml`. Retain any required LAN, release and private overlays in their correct positions. Check `config --quiet` and `config --images` and verify the actual bind source, destination and read-only flag. Missing source settings intentionally stop Compose validation. A missing directory must not be automatically created.
3. Recreate the test observer with the selected generation. On first activation also update the monitor's deployment setting with the matching candidate image. A simple restart retains the old mount. Confirm the running image IDs, selected UID/GID (default 10003), supplementary group 10001, zero capabilities, fresh snapshots and a fresh relay marker. Check the worker status on **AP telemetry**. A local `ready` means the runtime files passed checks. Confirm an authenticated station query on an approved test AP before validating deployment.
4. For rotation, approve a replacement identity and pins separately, stage another generation, change the runtime variable and recreate the observer. Test the new path before revoking the old identity. Restrict retention of obsolete copies. If a key has been exposed, revoke it on the APs immediately and exclude it from rollback.
5. For a failed generation, reselect the previous trusted directory and recreate the observer. Verify a fresh station query and relay event. To undo the entire upgrade restore the previous Compose files, image pair and private environment together using the [existing project and volumes](operations.md#upgrade-and-rollback). The administrative source is unchanged by staging.

When runtime checks fail in a running observer, SSH-backed requests stop. Monitoring continues. Check owner, mode, readability, directory contents and read-only mount flags. Investigate host-key mismatches on the affected AP. Never accept a replacement key automatically. After an ambiguous deployment timeout, inspect the AP before retrying.

## Synology DSM

Check Container Manager's effective read-only bind, UID/GID mapping, parent traversal and inherited shared-folder ACLs. Verify that only the administrator can change the source or generation parent. Check Linux rename support and Python on the NAS. Some DSM libraries or filesystems may lack the required operation. On an unsupported host leave the deployment overlay disabled for the candidate. Retain the previous deployment pending validation. Verify both generation selection and rollback on a private test share before migrating. Avoid recursive permission changes on the share.

## Isolated tests

- Run `python3 -m unittest discover -s tests`. The legacy root-owned migration test requires a disposable Linux host with root privileges and the ability to switch to UID 10003.
- Run `python3 tests/check-ssh-loopback.py` as a non-root Linux user with matching numeric UID/GID, OpenSSH client, ssh-keygen and sshd. It creates temporary identities and uses one-shot localhost connections to a restricted dispatcher. The AP commands are fixture programs, the installer is a sink, and the bind and container identity are simulated.
- On a disposable local Docker test host as root, run `python3 tests/check-ssh-mapping.py IMAGE` against an already built trusted observer image. It uses synthetic root-owned files, a real PID map and isolated containers without networking. It checks rejection before staging, two generations, rollback and preservation of the original. It never uses the enrolled installation keys.
