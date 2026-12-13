#!/usr/bin/env python3
"""Verify scoped approval and the actual staged images before attaching release assets."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


REVIEWED = {
    ("CVE-2026-119586", "sqlite-libs", "3.54.1-r0"),
    *(("CVE-2026-38754", name, "1.38.0-r9") for name in ("busybox", "busybox-binsh", "ssl_client")),
}
SERVICES = ("monitor", "observer")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def blockers(report):
    blocked = set()
    distro = report["distro"]
    alpine = distro["name"] == "alpine" and distro["version"].split(".")[:2] == ["3", "25"]
    for match in report["matches"]:
        vulnerability, package = match["vulnerability"], match["artifact"]
        severity = vulnerability["severity"].lower()
        if severity not in ("high", "critical"):
            continue
        key = (vulnerability["id"], package["name"], package["version"])
        origin = (severity, package["type"], vulnerability["namespace"])
        if alpine and origin == ("high", "apk", "nvd:cpe") and key in REVIEWED:
            continue
        blocked.add(key + origin)
    return blocked


def verify(approval, root, source, now):
    require(source == approval["source_commit"], "Tag does not point to the approved source commit")
    require(approval["owner"].strip(), "Missing approval owner")
    require(now < datetime.fromisoformat(approval["expires_at"]), "The image exception has expired")
    entries = []
    for service in SERVICES:
        image = approval["images"][service]
        filename = f"roamwatch-{service}-{approval['tag'].removeprefix('v')}-linux-amd64.tar.gz"
        require(image["archive"] == filename, f"Unexpected archive name for {service}")
        require(digest(root / filename) == image["archive_sha256"], f"Archive digest mismatch for {service}")
        folder = root / f"grype-{service}"
        require((folder / "source-commit.txt").read_text().strip() == source, f"Unapproved scan source for {service}")
        require((folder / "image-id.txt").read_text().strip() == image["image_digest"], f"Image ID mismatch for {service}")
        report_file = folder / "grype-results.json"
        require(digest(report_file) == image["scan_sha256"], f"Unapproved scan report for {service}")
        report = json.loads(report_file.read_bytes())
        target = report["source"]["target"]
        ids = {target["imageID"], target.get("manifestDigest")}
        ids.update(ref.rsplit("@", 1)[-1] for ref in target.get("repoDigests", []))
        require(image["config_digest"] == target["imageID"] and image["image_digest"] in ids,
                f"The scan does not identify the approved image for {service}")
        accepted = {tuple(row) for row in image["blockers"]}
        require(all(row[3] == "high" for row in accepted), f"Approval includes a non-High finding for {service}")
        observed = blockers(report)
        require(observed == accepted, f"Scan contains unapproved or different High/Critical findings for {service}")
        entries.append(f"{image['archive_sha256']}  {filename}")
        print(f"{service}: exact archive and scan verified; {len(observed)} accepted High matches remain open")
    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("approval", type=Path)
    parser.add_argument("staging", type=Path)
    parser.add_argument("source_commit")
    args = parser.parse_args()
    try:
        approval = json.loads(args.approval.read_bytes())
        entries = verify(approval, args.staging, args.source_commit, datetime.now(timezone.utc))
        (args.staging / "SHA256SUMS-linux-amd64.txt").write_text("\n".join(entries) + "\n")
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"Image release blocked: {error}\n")


if __name__ == "__main__":
    main()
