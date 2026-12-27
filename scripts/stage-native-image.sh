#!/bin/sh
# Run only on a disposable native CI runner. Stage one runtime image locally.
set -eu
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
: "${ARCH:?}" "${MACHINE:?}" "${SERVICE:?}" "${DOCKERFILE:?}" "${GITHUB_ENV:?}" "${RUNNER_TEMP:?}" "${SOURCE_COMMIT:?}" "${EVIDENCE_DIR:?}"
test "$(git rev-parse HEAD)" = "$SOURCE_COMMIT"
case "$ARCH:$MACHINE" in amd64:x86_64|arm64:aarch64) ;; *) exit 2 ;; esac
case "$SERVICE:$DOCKERFILE" in monitor:Dockerfile|observer:Dockerfile.observer) ;; *) exit 2 ;; esac
test "$(uname -m)" = "$MACHINE"
test "$(docker info --format '{{.Architecture}}')" = "$MACHINE"
case "$EVIDENCE_DIR" in "$root"/native-evidence/"$SERVICE") ;; *) exit 2 ;; esac
mkdir "$EVIDENCE_DIR"
work=$(mktemp -d "$RUNNER_TEMP/roamwatch-stage.XXXXXXXX")
registry=
builder=
retain_registry=0
cleanup() {
    status=$?
    if [ -n "$builder" ]; then docker buildx rm "$builder" >/dev/null 2>&1 || true; fi
    if [ -n "$registry" ] && { [ "$status" -ne 0 ] || [ "$retain_registry" -ne 1 ]; }; then
        docker rm -f "$registry" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
    return "$status"
}
trap cleanup EXIT
docker pull registry:3
registry=$(docker run -d --rm -p 127.0.0.1::5000 registry:3)
address=$(docker port "$registry" 5000/tcp)
case "$address" in 127.0.0.1:*) ;; *) exit 1 ;; esac
for attempt in $(seq 1 30); do
    if curl --noproxy '*' -fsS "http://$address/v2/" >/dev/null 2>&1; then break; fi
    sleep 1
done
curl --noproxy '*' -fsS "http://$address/v2/" >/dev/null
builder="roamwatch-stage-$$"
printf '[registry."%s"]\n  http = true\n' "$address" > "$work/buildkit.toml"
docker buildx create --name "$builder" --driver docker-container \
    --driver-opt network=host --buildkitd-config "$work/buildkit.toml"
repository="$address/roamwatch-$SERVICE"
docker buildx build --builder "$builder" --pull --no-cache --platform "linux/$ARCH" \
    --file "$DOCKERFILE" --provenance=false --sbom=false \
    --metadata-file "$work/build.json" --output type=registry,oci-mediatypes=true \
    --tag "$repository:staged" .
cd "$EVIDENCE_DIR"
base="http://$address/v2/roamwatch-$SERVICE"
digest=$(python3 - "$work/build.json" <<'PY'
import json, re, sys
digest = json.load(open(sys.argv[1]))["containerimage.digest"]
assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
print(digest)
PY
)
curl --noproxy '*' -fsS -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
    "$base/manifests/$digest" > staged-manifest.json
test "sha256:$(sha256sum staged-manifest.json | cut -d ' ' -f1)" = "$digest"
config=$(python3 - <<'PY'
import json, re
manifest = json.load(open("staged-manifest.json"))
assert manifest["schemaVersion"] == 2
assert manifest["mediaType"] == "application/vnd.oci.image.manifest.v1+json"
assert manifest["config"]["mediaType"] == "application/vnd.oci.image.config.v1+json"
digest = manifest["config"]["digest"]
assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
print(digest)
PY
)
curl --noproxy '*' -fsS "$base/blobs/$config" > staged-config.json
test "sha256:$(sha256sum staged-config.json | cut -d ' ' -f1)" = "$config"
python3 - "$ARCH" <<'PY'
import json, sys
config = json.load(open("staged-config.json"))
assert (config["os"], config["architecture"]) == ("linux", sys.argv[1])
PY
image="$repository@$digest"
docker pull --platform "linux/$ARCH" "$image"
test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")" = "linux/$ARCH"
test "$(docker image inspect --format '{{.Id}}' "$image")" = "$config"
test "$(docker run --rm --network none --entrypoint python "$image" -c 'import platform; print(platform.machine())')" = "$MACHINE"
sh "$root/scripts/check-runtime-packages.sh" "$image" "$SERVICE" > package-versions.txt
printf '%s\n' "$digest" > manifest-digest.txt
printf '%s\n' "$config" > image-id.txt
printf '%s\n' "$image" > image-ref.txt
printf '%s\n' "linux/$ARCH" > platform.txt
printf '%s\n' "$SOURCE_COMMIT" > source-commit.txt
# Retain the loopback registry until the same job has finished scanning and exporting.
# The workflow always removes it, including on a failed severity gate.
prefix=$(printf '%s' "$SERVICE" | tr '[:lower:]' '[:upper:]')
printf '%s_STAGED_IMAGE=%s\n%s_STAGED_REGISTRY_ID=%s\n' "$prefix" "$image" "$prefix" "$registry" >> "$GITHUB_ENV"
retain_registry=1
