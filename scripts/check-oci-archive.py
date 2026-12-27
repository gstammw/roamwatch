#!/usr/bin/env python3
"""Verify one Skopeo OCI archive against qualified manifest/config evidence.

Read tar members without extracting files; check all referenced compressed blobs.
"""
import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
BLOB = re.compile(r"blobs/sha256/[0-9a-f]{64}")
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"


def verify(path, expected_manifest, expected_config, arch):
    if (not DIGEST.fullmatch(expected_manifest) or not DIGEST.fullmatch(expected_config)
            or arch not in ("amd64", "arm64")):
        raise ValueError("Invalid expected OCI identity")
    with tarfile.open(path, "r:") as archive:
        files = {}
        names = set()
        for member in archive:
            name = member.name.removeprefix("./").rstrip("/")
            if name in ("", ".") and member.isdir():
                continue
            if name in names:
                raise ValueError("Duplicate archive path")
            names.add(name)
            if member.isdir() and name in ("blobs", "blobs/sha256"):
                continue
            if not member.isfile() or not (name in ("index.json", "oci-layout") or BLOB.fullmatch(name)):
                raise ValueError("Unexpected OCI archive member")
            files[name] = member

        def read_json(name):
            member = files[name]
            if member.size > 4 * 1024 * 1024:
                raise ValueError("Oversized OCI JSON metadata")
            with archive.extractfile(member) as stream:
                return json.load(stream)

        used = set()

        def verify_blob(descriptor):
            digest = descriptor["digest"]
            if not DIGEST.fullmatch(digest) or type(descriptor["size"]) is not int:
                raise ValueError("Invalid blob descriptor")
            name = "blobs/sha256/" + digest[7:]
            member = files[name]
            if member.size != descriptor["size"]:
                raise ValueError("OCI blob size mismatch")
            with archive.extractfile(member) as stream:
                actual = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
            if actual != digest:
                raise ValueError("OCI blob digest mismatch")
            used.add(name)
            return name

        if read_json("oci-layout").get("imageLayoutVersion") != "1.0.0":
            raise ValueError("Unexpected OCI layout version")
        index = read_json("index.json")
        descriptors = index["manifests"]
        if index.get("schemaVersion") != 2 or not isinstance(descriptors, list) or len(descriptors) != 1:
            raise ValueError("Expected exactly one platform manifest")
        descriptor = descriptors[0]
        if descriptor.get("mediaType") != MANIFEST or descriptor["digest"] != expected_manifest:
            raise ValueError("Archive manifest does not match the qualified image")
        manifest = read_json(verify_blob(descriptor))
        config = manifest["config"]
        if (manifest.get("schemaVersion") != 2 or manifest.get("mediaType") != MANIFEST
                or config.get("mediaType") != CONFIG or config["digest"] != expected_config):
            raise ValueError("Archive config does not match the qualified image")
        config_data = read_json(verify_blob(config))
        if (config_data.get("os"), config_data.get("architecture")) != ("linux", arch):
            raise ValueError("Archive platform mismatch")
        if not isinstance(manifest["layers"], list):
            raise ValueError("Invalid OCI layers")
        for layer in manifest["layers"]:
            verify_blob(layer)
        if used != {name for name in files if BLOB.fullmatch(name)}:
            raise ValueError("Unexpected unreferenced OCI blob")
    return len(manifest["layers"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("manifest")
    parser.add_argument("config")
    parser.add_argument("arch")
    args = parser.parse_args()
    try:
        count = verify(args.archive, args.manifest, args.config, args.arch)
    except (OSError, EOFError, ValueError, TypeError, KeyError, AttributeError, tarfile.TarError) as error:
        parser.exit(1, f"OCI archive rejected: {error}\n")
    print(f"PASS: complete OCI archive linux/{args.arch}, {count} layer(s), {args.manifest}")


if __name__ == "__main__":
    main()
