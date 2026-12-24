#!/usr/bin/env python3
"""Check staged or outgoing Git content without reading ignored instance files."""
import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import PurePosixPath

CONFIG_EXAMPLES = {
    "config/access-points.example.json",
    "config/fritzboxes.example.json",
    "config/sites.example.json",
}
SCREENSHOTS = {
    "docs/screenshots/access-points.png",
    "docs/screenshots/ap-telemetry.png",
    "docs/screenshots/live-clients.png",
    "docs/screenshots/roaming-and-logs.png",
    "docs/screenshots/station-details.png",
    "docs/screenshots/statistics.png",
}
LOCAL_DIRS = {".ssh", "deploy-ssh", "secrets", "backups", "instance"}
LOCAL_FILES = re.compile(
    r"^(?:channel\.json|\.env(?:\..*)?|\.envrc|.+\.env|id_(?:dsa|ecdsa|ed25519|rsa).*|known_hosts.*|authorized_keys.*|\.htpasswd|"
    r"(?:docker-)?compose\.override\.ya?ml|.*(?:\.local\.ya?ml|\.key|\.pem|\.pub|\.p12|\.pfx|"
    r"\.password|\.sqlite[^/]*|\.db(?:-wal|-shm|-journal)?|\.log(?:\..*)?|~))$",
    re.IGNORECASE,
)
# Keep the exact former OpenSSH archive valid when checking older commits.
SOURCE_ARCHIVE = re.compile(r"sources/(?:libubox-|ubus-|usteer-)[^/]+\.tar\.zst|sources/openssh-10\.6p2\.tar\.gz")
ARCHIVE = re.compile(r"\.(?:tar(?:\.gz|\.zst)?|tgz|gz|zst|zip|bundle|7z|xz|bz2)$", re.IGNORECASE)
KEY_OR_TOKEN = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|PuTTY-User-Key-File-\d+:|"
    rb"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{15,}|AKIA[A-Z0-9]{16})\b"
)
CREDENTIAL = re.compile(
    rb"""(?im)^[ \t]*(?:(?:export[ \t]+)?["']?(?:WEB_PASSWORD|OBSERVER_TOKEN|FRITZBOX_PASSWORD)["']?[ \t]*[:=]"""
    rb"""|["'](?:password|private_key)["'][ \t]*:)[ \t]*([^\r\n]*)"""
)


def git(*args):
    return subprocess.check_output(["git", *args])


def entries(ref):
    listing = git("ls-tree", "-r", "-z", ref) if ref else git("ls-files", "--stage", "-z")
    for row in listing.split(b"\0"):
        if not row:
            continue
        meta, name = row.split(b"\t", 1)
        if ref:
            mode, _, oid = meta.decode().split()
        else:
            mode, oid, stage = meta.decode().split()
            if stage != "0":
                raise ValueError("Resolve the unmerged index before checking sources.")
        yield name.decode(errors="surrogateescape"), mode, oid


def file_problem(name, mode, oid, manifest):
    path = PurePosixPath(name)
    if path.parts[0] == "config" and name not in CONFIG_EXAMPLES:
        return "local installation configuration"
    if LOCAL_DIRS.intersection(path.parts) or (name != ".env.example" and LOCAL_FILES.fullmatch(path.name)):
        return "local file or credential path"
    if mode not in ("100644", "100755"):
        return "non-regular file in the source tree"
    if ARCHIVE.search(name):
        if not SOURCE_ARCHIVE.fullmatch(name):
            return "local archive or generated data"
        digest = hashlib.sha256(git("cat-file", "blob", oid)).hexdigest().encode()
        if digest + b"  /" + name.encode() not in manifest.splitlines():
            return "upstream source archive without the matching recorded checksum"
        return None

    data = git("cat-file", "blob", oid)
    if name in SCREENSHOTS and data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    if b"\0" in data:
        return "binary file outside the approved source archives or screenshots"
    if re.search(rb'"(?:current|old)"\s*:\s*"[a-f0-9]{64}"', data):
        return "observer channel key pattern"
    if KEY_OR_TOKEN.search(data):
        return "private key or access token pattern"
    for match in CREDENTIAL.finditer(data):
        value = match[1].split(b"#", 1)[0].strip().rstrip(b",").strip(b"\"'")
        if value and not re.fullmatch(rb"\$\{[A-Z_][A-Z_0-9]*(?::[^}]+)?\}", value):
            return "literal credential setting"
    return None


def check(refs):
    seen = set()
    errors = 0
    for ref in dict.fromkeys(refs):
        files = list(entries(ref))
        checksum = next((oid for name, _, oid in files if name == "sources/SHA256SUMS"), None)
        manifest = git("cat-file", "blob", checksum) if checksum else b""
        for name, mode, oid in files:
            entry = (name, mode, oid, checksum if ARCHIVE.search(name) else None)
            if entry in seen:
                continue
            seen.add(entry)
            if problem := file_problem(name, mode, oid, manifest):
                print(f"{ref or 'index'}: {name!a}: {problem}", file=sys.stderr)
                errors += 1
    if errors:
        print("Source check failed. Keep instance files outside Git.", file=sys.stderr)
    else:
        print(f"Source check passed for {len(seen)} Git entries.")
    return int(errors != 0)


def outgoing():
    for line in sys.stdin:
        _, local, _, remote = line.split()
        if not local.strip("0"):
            continue
        tip = git("rev-parse", "--verify", local + "^{commit}").decode().strip()
        known_remote = remote.strip("0") and subprocess.run(
            ["git", "cat-file", "-e", remote + "^{commit}"], stderr=subprocess.DEVNULL,
        ).returncode == 0
        yield from git("rev-list", tip, *(["--not", remote] if known_remote else [])).decode().splitlines()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--history", metavar="REF", help="check the history reachable from a commit or branch")
    mode.add_argument("--pre-push", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.pre_push:
            return check(list(outgoing()))
        if args.history:
            tip = git("rev-parse", "--verify", args.history + "^{commit}").decode().strip()
            return check(git("rev-list", tip).decode().splitlines())
        return check([None])
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Source check could not complete: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
