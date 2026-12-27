#!/usr/bin/env python3
"""Verify an OCI index against two explicitly approved platform manifest digests."""
import argparse
import json
import re
from pathlib import Path

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def verify(index, amd64, arm64):
    expected = {"amd64": amd64, "arm64": arm64}
    if not all(DIGEST.fullmatch(value) for value in expected.values()) or amd64 == arm64:
        raise ValueError("two different immutable SHA-256 manifest digests required")
    if index.get("schemaVersion") != 2 or index.get("mediaType") != INDEX:
        raise ValueError("expected an OCI image index")
    descriptors = index.get("manifests")
    if not isinstance(descriptors, list) or len(descriptors) != 2:
        raise ValueError("expected exactly two runtime manifests")
    actual = {}
    for item in descriptors:
        platform = item.get("platform", {})
        arch = platform.get("architecture")
        variant = platform.get("variant", "")
        if (platform.get("os") != "linux" or arch not in expected or arch in actual
                or variant not in (("", "v8") if arch == "arm64" else ("",))
                or item.get("mediaType") != MANIFEST or type(item.get("size")) is not int
                or item["size"] <= 0):
            raise ValueError("unexpected, duplicate or unsupported platform descriptor")
        actual[arch] = item.get("digest")
    if actual != expected:
        raise ValueError("manifest digest mismatch")
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=Path)
    parser.add_argument("amd64")
    parser.add_argument("arm64")
    args = parser.parse_args()
    try:
        actual = verify(json.loads(args.index.read_text()), args.amd64, args.arm64)
    except (OSError, ValueError, TypeError, AttributeError) as error:
        parser.exit(1, f"Index verification failed: {error}\n")
    for arch, digest in sorted(actual.items()):
        print(f"PASS: linux/{arch} {digest}")


if __name__ == "__main__":
    main()
