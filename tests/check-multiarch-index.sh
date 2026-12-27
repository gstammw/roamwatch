#!/bin/sh
# Disposable CI registry, synthetic scratch images only. No external publication.
set -eu
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d)
registry=
builder=
cleanup() {
    status=$?
    if [ -n "$builder" ]; then docker buildx rm "$builder" >/dev/null 2>&1 || true; fi
    if [ -n "$registry" ]; then
        if [ "$status" -ne 0 ]; then docker logs "$registry" >&2 || true; fi
        docker rm -f "$registry" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT
mkdir "$work/context"
mkdir -p multiarch-evidence
docker pull registry:3
docker image inspect --format '{{json .RepoDigests}}' registry:3 > multiarch-evidence/fixture-registry.txt
registry=$(docker run -d --rm -p 127.0.0.1::5000 registry:3)
address=$(docker port "$registry" 5000/tcp)
case "$address" in 127.0.0.1:*) ;; *) exit 1 ;; esac
for attempt in $(seq 1 30); do
    if curl --noproxy '*' -fsS "http://$address/v2/" >/dev/null 2>&1; then break; fi
    sleep 1
done
curl --noproxy '*' -fsS "http://$address/v2/" >/dev/null

# The classic Docker driver exports via the daemon and may convert OCI to
# Docker schema 2. Use the standard containerized BuildKit registry exporter.
# HTTP is enabled only for the disposable loopback fixture registry.
builder="roamwatch-index-$$"
printf '[registry."%s"]\n  http = true\n' "$address" > "$work/buildkit.toml"
docker buildx create --name "$builder" --driver docker-container \
    --driver-opt network=host --buildkitd-config "$work/buildkit.toml"
docker buildx inspect --builder "$builder" --bootstrap
repo="$address/roamwatch-index-fixture"
printf 'FROM scratch\nCOPY fixture /fixture\n' > "$work/context/Dockerfile"
for arch in amd64 arm64; do
    printf '%s\n' "$arch" > "$work/context/fixture"
    # No RUN instructions: the foreign-platform synthetic image needs no emulation.
    docker buildx build --builder "$builder" --platform "linux/$arch" --provenance=false --sbom=false \
        --output type=registry,oci-mediatypes=true --tag "$repo:$arch" "$work/context"
    curl --noproxy '*' -fsS -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
        "http://$address/v2/roamwatch-index-fixture/manifests/$arch" > "$work/$arch.json"
    digest="sha256:$(sha256sum "$work/$arch.json" | cut -d ' ' -f1)"
    printf '%s\n' "$digest" > "$work/$arch.digest"
    config=$(python3 - "$work/$arch.json" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1]))
assert manifest["mediaType"] == "application/vnd.oci.image.manifest.v1+json", manifest["mediaType"]
print(manifest["config"]["digest"])
PY
    )
    curl --noproxy '*' -fsS "http://$address/v2/roamwatch-index-fixture/blobs/$config" > "$work/$arch.config"
    test "sha256:$(sha256sum "$work/$arch.config" | cut -d ' ' -f1)" = "$config"
    python3 - "$work/$arch.config" "$arch" <<'PY'
import json, sys
config = json.load(open(sys.argv[1]))
assert (config["os"], config["architecture"]) == ("linux", sys.argv[2])
PY
done

# Exercise digest-preserving transfer through an OCI archive before indexing.
# Only synthetic images and the disposable loopback registry are involved.
destination="$address/roamwatch-transfer-fixture"
skopeo --version > multiarch-evidence/fixture-skopeo.txt
for arch in amd64 arm64; do
    digest=$(cat "$work/$arch.digest")
    archive="oci-archive:$work/$arch.tar:staged"
    sh scripts/export-staged-oci.sh "$repo@$digest" "$arch" "$work/$arch.json" "$work/$arch.tar"
    config="sha256:$(sha256sum "$work/$arch.config" | cut -d ' ' -f1)"
    python3 scripts/check-oci-archive.py "$work/$arch.tar" "$digest" "$config" "$arch"
    skopeo --override-os linux --override-arch "$arch" copy --preserve-digests \
        --dest-tls-verify=false "$archive" "docker://$destination:$arch"
    curl --noproxy '*' -fsS -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
        "http://$address/v2/roamwatch-transfer-fixture/manifests/$arch" > "$work/$arch.transferred.json"
    cmp "$work/$arch.json" "$work/$arch.transferred.json"
    test "sha256:$(sha256sum "$work/$arch.transferred.json" | cut -d ' ' -f1)" = "$digest"
    printf 'PASS: OCI archive transfer preserved linux/%s %s\n' "$arch" "$digest"
done
# Verify tampering on a real fixture archive without unpacking it to the filesystem.
python3 - "$work/amd64.tar" "$work/corrupt.tar" "$work/amd64.json" <<'PY'
import io, json, sys, tarfile
manifest = json.load(open(sys.argv[3]))
layer = "blobs/sha256/" + manifest["layers"][0]["digest"][7:]
changed = False
with tarfile.open(sys.argv[1], "r:") as source, tarfile.open(sys.argv[2], "w:") as target:
    for member in source:
        if not member.isfile():
            target.addfile(member)
            continue
        with source.extractfile(member) as stream:
            content = stream.read()
        if member.name.removeprefix("./") == layer:
            content = bytes([content[0] ^ 1]) + content[1:]
            changed = True
        target.addfile(member, io.BytesIO(content))
assert changed
PY
config="sha256:$(sha256sum "$work/amd64.config" | cut -d ' ' -f1)"
if python3 scripts/check-oci-archive.py "$work/corrupt.tar" "$(cat "$work/amd64.digest")" "$config" amd64; then
    echo "Corrupted layer accepted" >&2
    exit 1
fi
if python3 scripts/check-oci-archive.py "$work/amd64.tar" "$(cat "$work/amd64.digest")" "$config" arm64; then
    echo "Wrong archive platform accepted" >&2
    exit 1
fi
if python3 scripts/check-oci-archive.py "$work/arm64.tar" "$(cat "$work/amd64.digest")" "$config" amd64; then
    echo "Wrong archive manifest accepted" >&2
    exit 1
fi
printf 'PASS: corrupted layer and wrong archive identities rejected\n'

# A mismatched digest and a non-loopback source must fail before copying.
if sh scripts/export-staged-oci.sh "$repo@$(cat "$work/amd64.digest")" amd64 "$work/arm64.json" "$work/rejected.tar"; then
    echo "Mismatched archive source accepted" >&2
    exit 1
fi
if sh scripts/export-staged-oci.sh "example.invalid/fixture@$(cat "$work/amd64.digest")" amd64 "$work/amd64.json" "$work/rejected.tar"; then
    echo "Non-loopback archive source accepted" >&2
    exit 1
fi
test ! -e "$work/rejected.tar"
printf 'PASS: invalid archive sources rejected\n'
repo="$destination"
amd64=$(cat "$work/amd64.digest")
arm64=$(cat "$work/arm64.digest")
docker buildx imagetools create --dry-run --tag "$repo:fixture" \
    "$repo@$amd64" "$repo@$arm64" > "$work/preview.json"
python3 scripts/check-multiarch-index.py "$work/preview.json" "$amd64" "$arm64"
docker buildx imagetools create --tag "$repo:fixture" "$repo@$amd64" "$repo@$arm64"
curl --noproxy '*' -fsS -H 'Accept: application/vnd.oci.image.index.v1+json' \
    "http://$address/v2/roamwatch-transfer-fixture/manifests/fixture" > multiarch-evidence/index.json
python3 scripts/check-multiarch-index.py multiarch-evidence/index.json "$amd64" "$arm64"
index="sha256:$(sha256sum multiarch-evidence/index.json | cut -d ' ' -f1)"
printf '%s\n' "$index" > multiarch-evidence/index-digest.txt
printf 'amd64 %s\narm64 %s\n' "$amd64" "$arm64" > multiarch-evidence/manifest-digests.txt
# Pull both explicit variants from the same immutable index, checking config identity.
for arch in amd64 arm64; do
    docker pull --platform "linux/$arch" "$repo@$index"
    expected=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["config"]["digest"])' "$work/$arch.json")
    test "$(docker image inspect --format '{{.Id}}' "$repo@$index")" = "$expected"
    test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$repo@$index")" = "linux/$arch"
    container=$(docker create --platform "linux/$arch" "$repo@$index" /not-executed)
    docker cp "$container:/fixture" "$work/selected"
    docker rm "$container" >/dev/null
    test "$(cat "$work/selected")" = "$arch"
    rm "$work/selected"
    docker image rm "$repo@$index" >/dev/null
    printf 'PASS: selected linux/%s from immutable index\n' "$arch"
done
# A reversed digest mapping must fail; missing or duplicate descriptors must fail too.
if python3 scripts/check-multiarch-index.py multiarch-evidence/index.json "$arm64" "$amd64"; then
    echo 'Reversed platform mapping accepted' >&2
    exit 1
fi
python3 - multiarch-evidence/index.json "$work" <<'PY'
import copy, json, pathlib, sys
index = json.load(open(sys.argv[1]))
for label, descriptors in (("missing", index["manifests"][:1]),
                           ("duplicate", index["manifests"][:1] * 2),
                           ("extra", index["manifests"] + index["manifests"][:1])):
    modified = copy.deepcopy(index)
    modified["manifests"] = descriptors
    pathlib.Path(sys.argv[2], label + ".json").write_text(json.dumps(modified))
PY
for label in missing duplicate extra; do
    if python3 scripts/check-multiarch-index.py "$work/$label.json" "$amd64" "$arm64"; then
        echo "Invalid $label index accepted" >&2
        exit 1
    fi
done
printf 'PASS: invalid index mappings rejected\n'
