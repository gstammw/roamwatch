# Install the rebuilt amd64 images on Synology

This candidate was reconstructed from a Synology source snapshot and the documented security changes. Back up your current configuration and SQLite volume first. Keep your existing project name so Compose reuses that volume. Keep the existing observer IP and collector port in your private `.env`.

Import the image archive into the Docker daemon on your NAS. Then copy the updated Compose files into the project directory.

```sh
docker load -i /path/to/roamwatch-images-amd64-2026-12-11.tar.gz
cd /volume1/docker/openwrt-wifi-monitor
dc() { docker compose -p openwrt-wifi-monitor -f compose.synology.yaml -f compose.images.yaml "$@"; }
dc config --quiet
dc up -d --no-build
dc ps
dc logs --tail 30 observer
dc exec -T observer ubus call usteer remote_info
```

Replace `openwrt-wifi-monitor` with your actual Compose project name if different. On versions providing `docker-compose` rather than `docker compose`, adapt the command accordingly.

The base Synology profile mounts no AP key. Add `-f compose.deploy.yaml` before `-f compose.images.yaml` for web deployment and station actions. Re-enroll each AP with the administrator key and the updated `prepare-ap-telemetry-deploy.py`. The legacy observer key is replaced on that AP with a restricted entry. The current agent package and target settings are approved during enrollment. A later agent build or collector change requires enrollment again.

Check `SYSLOG_MAX_ROWS` before the first start. The next log batch applies that cap to the existing log history. The SQLite page limit does not include WAL files or backups. Check inbound syslog at the observer and configure `OBSERVER_SYSLOG_ALLOWED_SOURCES` with your AP addresses when enabling the allowlist. See [HTTPS](https.md) for a reverse proxy.

If your old installation has a vendor index in `data/ieee-vendors.json.gz`, copy it to `config/ieee-vendors.json.gz` to keep vendor names in the imported monitor image. The source archive includes a generator for fresh installations.
