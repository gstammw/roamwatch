#!/usr/bin/env python3
"""Read-only preflight of local evidence for a separately approved GHCR transfer."""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

GATE = Path(__file__).with_name("check-image-severity.py").resolve()


def read(folder, name):
    return (folder / name).read_text().strip()


def plan(root, commit, run, attempt, archives=None):
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or not all(
            re.fullmatch(r"[1-9][0-9]{0,19}", x) for x in (run, attempt)):
        raise ValueError("Full source commit, numeric run ID and attempt required")
    entries, errors = [], []
    with tempfile.TemporaryDirectory(prefix="roamwatch-plan-") as work:
        for arch in ("amd64", "arm64"):
            pair = root / arch
            refs = (pair / "relay-pair.txt").read_text().splitlines()
            if len(refs) != 2:
                raise ValueError("Exactly two relay references required")
            for service, relay_ref in zip(("monitor", "observer"), refs):
                directory = pair / service
                digest = read(directory, "manifest-digest.txt")
                image = read(directory, "image-ref.txt")
                match = re.fullmatch(rf"127\.0\.0\.1:([1-9][0-9]{{0,4}})/roamwatch-{service}@{re.escape(digest)}", image)
                if (not re.fullmatch(r"sha256:[0-9a-f]{64}", digest) or not match
                        or int(match[1]) > 65535 or image != relay_ref
                        or read(directory, "source-commit.txt") != commit
                        or read(directory, "platform.txt") != f"linux/{arch}"):
                    raise ValueError(f"{service}/{arch}: source, platform or relay evidence mismatch")
                manifest = json.loads((directory / "staged-manifest.json").read_bytes())
                if (manifest.get("schemaVersion") != 2 or
                        manifest.get("mediaType") != "application/vnd.oci.image.manifest.v1+json"):
                    raise ValueError(f"{service}/{arch}: expected OCI image manifest")
                gate = subprocess.run(
                    [sys.executable, str(GATE)], cwd=directory,
                    env={**os.environ, "GITHUB_STEP_SUMMARY": str(Path(work) / "summary.md")},
                    stdout=sys.stderr, check=False,
                )
                if gate.returncode:
                    errors.append(f"{service}/{arch}")
                entries.append({"service": service, "platform": f"linux/{arch}",
                                "manifest_digest": digest, "config_digest": read(directory, "image-id.txt"),
                                "candidate_ref": f"ghcr.io/gstammw/roamwatch-{service}:candidate-{commit}-{run}-{attempt}-{arch}"})
    if errors:
        raise ValueError("Security preflight rejected: " + ", ".join(errors))
    if len({item["manifest_digest"] for item in entries}) != 4:
        raise ValueError("Expected four distinct service/platform manifests")
    if archives is not None:
        for entry in entries:
            arch = entry["platform"].split("/")[1]
            archive = archives / f"{entry['service']}-{arch}.tar"
            subprocess.run([sys.executable, str(GATE.with_name("check-oci-archive.py")),
                            str(archive), entry["manifest_digest"], entry["config_digest"], arch],
                           stdout=sys.stderr, check=True)
    return {"source_commit": commit, "run_id": run, "run_attempt": attempt,
            "archives_verified": archives is not None,
            "publication_authorized": False, "images": entries}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    parser.add_argument("--archives", type=Path, help="verify all four complete OCI archives")
    args = parser.parse_args()
    try:
        result = plan(args.evidence.resolve(), args.commit, args.run_id, args.run_attempt, args.archives)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Transfer preflight rejected: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
