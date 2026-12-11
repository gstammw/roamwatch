# Keep installation files local

The Git repository holds source, generic Compose files, blank settings and sample AP records. Keep receiver addresses, site inventories, the web password, the observer token, SSH keys, host keys, FRITZ!Box credentials, databases, logs and deployment backups in your installation directory.

## Separate the source checkout from the installation

The existing setup with a local `.env`, `config/` and `deploy-ssh/` still works. For stronger separation, use an instance directory outside the checkout. The paths below are examples.

```dotenv
ROAMWATCH_CONFIG_DIR=/srv/roamwatch-instance/config
ROAMWATCH_DEPLOY_SSH_DIR=/srv/roamwatch-instance/deploy-ssh
```

Put these settings and your Compose variables in the local instance `.env`. Copy the example config files to the instance config directory under their live names as needed. The monitor requires read access as UID 10001. Keep the instance environment file and private SSH key at mode 600. Restrict access to the SSH key directory and SQLite backups.

Use the same environment file for Compose and AP enrollment. The `config --quiet` check validates the Compose model without printing resolved secrets.

```sh
docker compose --env-file /srv/roamwatch-instance/.env -p openwrt-wifi-monitor \
  -f compose.synology.yaml -f compose.deploy.yaml config --quiet
python3 prepare-ap-telemetry-deploy.py --env-file /srv/roamwatch-instance/.env --site main
```

Omit `compose.deploy.yaml` for monitoring without SSH actions. Leave SQLite in the existing Compose volume. The collector reads any local vendor index from `config/ieee-vendors.json.gz`. Generate that file with `python3 update-vendors.py --output /srv/roamwatch-instance/config/ieee-vendors.json.gz`.

## Check commits before they leave the machine

Activate the repository hooks in each development clone:

```sh
git config --local core.hooksPath .githooks
```

The commit hook checks the Git index. The push hook checks the outgoing commit history, including an earlier commit whose file was deleted in a later commit. Run either check manually with:

```sh
python3 scripts/check-source.py
python3 scripts/check-source.py --history HEAD
```

The checks report file paths and the type of finding. They examine the Git objects, so untracked installation files are neither read nor sent by the check. The checks cover known local filenames, bundled artifacts and common credential patterns. Continue to review the staged diff for any site-specific data.

The Docker build has a separate input allowlist in `.dockerignore`. When updating bundled OpenWrt or OpenSSH code, update both its checked source list and that allowlist.
