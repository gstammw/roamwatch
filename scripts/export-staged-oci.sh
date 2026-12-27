#!/bin/sh
# Export one immutable image from a disposable loopback registry. No external writes.
set -eu
umask 077
test "$#" -eq 4
source_ref=$1
arch=$2
manifest=$3
destination=$4
case "$arch" in amd64|arm64) ;; *) exit 2 ;; esac
python3 - "$source_ref" "$manifest" <<'PY'
import hashlib, json, re, sys
from pathlib import Path
ref = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})/[a-z0-9][a-z0-9-]*@(sha256:[0-9a-f]{64})", sys.argv[1])
if not ref or int(ref[1]) > 65535:
    raise SystemExit("Expected an immutable loopback registry reference")
raw = Path(sys.argv[2]).read_bytes()
if "sha256:" + hashlib.sha256(raw).hexdigest() != ref[2]:
    raise SystemExit("Source manifest digest mismatch")
data = json.loads(raw)
if data.get("schemaVersion") != 2 or data.get("mediaType") != "application/vnd.oci.image.manifest.v1+json":
    raise SystemExit("Expected an OCI image manifest")
PY
test ! -e "$destination"
test ! -L "$destination"
work=$(mktemp -d "$(dirname "$destination")/.roamwatch-archive.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
archive="oci-archive:$work/image.tar:staged"
skopeo --override-os linux --override-arch "$arch" copy --preserve-digests \
    --src-tls-verify=false "docker://$source_ref" "$archive"
skopeo --override-os linux --override-arch "$arch" inspect --raw "$archive" > "$work/manifest.json"
cmp "$manifest" "$work/manifest.json"
# The destination must be a new file, never silently replace an earlier archive.
ln "$work/image.tar" "$destination"
printf 'PASS: local OCI archive preserved linux/%s %s\n' "$arch" "${source_ref##*@}"
