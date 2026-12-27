#!/usr/bin/env python3
"""Synthetic metadata only; no registry, images or credentials."""
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/plan-ghcr-transfer.py"
COMMIT = "a" * 40


def write_json(path, value):
    data = json.dumps(value, sort_keys=True).encode()
    path.write_bytes(data)
    return "sha256:" + hashlib.sha256(data).hexdigest()


with tempfile.TemporaryDirectory(prefix="roamwatch-plan-test-") as work:
    root = Path(work)
    for arch in ("amd64", "arm64"):
        refs = []
        for service in ("monitor", "observer"):
            folder = root / arch / service
            folder.mkdir(parents=True)
            config = write_json(folder / "staged-config.json",
                                {"os": "linux", "architecture": arch, "fixture": service})
            manifest = write_json(folder / "staged-manifest.json",
                                  {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                                   "config": {"digest": config}})
            image = f"127.0.0.1:5000/roamwatch-{service}@{manifest}"
            refs.append(image)
            for name, value in (("image-id.txt", config), ("manifest-digest.txt", manifest),
                                ("image-ref.txt", image), ("source-commit.txt", COMMIT),
                                ("platform.txt", f"linux/{arch}")):
                (folder / name).write_text(value + "\n")
            write_json(folder / "grype-results.json", {"source": {"target": {
                "imageID": config, "manifestDigest": manifest}}, "matches": [],
                "distro": {"name": "alpine", "version": "3.25"}})
        (root / arch / "relay-pair.txt").write_text("\n".join(refs) + "\n")

    command = [sys.executable, str(SCRIPT), str(root), "--commit", COMMIT,
               "--run-id", "123", "--run-attempt", "1"]

    def invoke():
        return subprocess.run(command, capture_output=True, text=True, check=False)

    def rejected(label):
        result = invoke()
        assert result.returncode != 0 and not result.stdout, (label, result)
        print(f"PASS: {label} rejected without a transfer plan")

    result = invoke()
    assert result.returncode == 0, result.stderr
    plan = json.loads(result.stdout)
    assert plan["publication_authorized"] is False
    assert len(plan["images"]) == 4
    for image in plan["images"]:
        assert image["candidate_ref"] == (
            f"ghcr.io/gstammw/roamwatch-{image['service']}:candidate-{COMMIT}-123-1-"
            + image["platform"].split("/")[1])
    print("PASS: synthetic four-image candidate plan; publication not authorized")

    target = root / "arm64/observer/grype-results.json"
    original = target.read_bytes()
    report = json.loads(original)
    report["matches"] = [{"vulnerability": {"id": "CVE-fixture", "severity": "High",
                                             "namespace": "nvd:cpe"},
                          "artifact": {"name": "sqlite-libs", "version": "fixture", "type": "apk"}}]
    write_json(target, report)
    rejected("one blocking High finding")
    target.write_bytes(original)

    target = root / "amd64/relay-pair.txt"
    original = target.read_bytes()
    target.write_text("\n".join(reversed(original.decode().splitlines())) + "\n")
    rejected("swapped relay pair")
    target.write_bytes(original)

    target = root / "amd64/monitor/source-commit.txt"
    original = target.read_bytes()
    target.write_text("b" * 40)
    rejected("different source revision")
    target.write_bytes(original)

    target = root / "arm64/observer/staged-config.json"
    original = target.read_bytes()
    target.write_bytes(original + b" ")
    rejected("changed config bytes")
    target.write_bytes(original)

    (root / "arm64/observer/grype-results.json").unlink()
    rejected("missing fourth scan")
