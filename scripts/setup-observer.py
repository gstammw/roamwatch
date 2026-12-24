#!/usr/bin/env python3
"""Plan or publish a per-instance Observer Compose override. Never starts Docker."""
import argparse
import fcntl
import grp
import importlib.util
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import sys
from contextlib import ExitStack

spec = importlib.util.spec_from_file_location("staging", Path(__file__).with_name("stage-observer-ssh.py"))
staging = importlib.util.module_from_spec(spec)
spec.loader.exec_module(staging)
Error = staging.StagingError
NAME = "compose.identity.local.yaml"
FIRST, LAST = 10003, 19999


def taken(number, lookup):
    try:
        lookup(number)
        return True
    except KeyError:
        return False


def choose(maps, pinned=None):
    for number in ([pinned] if pinned is not None else range(FIRST, LAST + 1)):
        if not FIRST <= number <= LAST:
            raise Error("Invalid saved ID.")
        try:
            uid = staging.mapped_id(maps[0], "UID", number)
            gid = staging.mapped_id(maps[1], "GID", number)
        except staging.MissingMapping:
            continue
        if min(uid, gid) < 10003 or 65534 in (uid, gid):
            continue
        if not taken(uid, pwd.getpwuid) and not taken(gid, grp.getgrgid):
            return number, uid, gid
    raise Error("Saved ID unavailable or no free mapped UID/GID pair. No automatic migration.")


def render(number, uid, gid):
    text = f"""# RoamWatch Observer v1 {number} {uid} {gid}
services:
  monitor:
    environment:
      RW_OBSERVER_ID: "{number}"
  observer:
    build:
      args:
        RW_OBSERVER_ID: "{number}"
    user: "{number}:{number}"
    environment:
      RW_OBSERVER_ID: "{number}"
    tmpfs: !override
"""
    for path in ("/run/ubus", "/home/observer", "/tmp"):
        text += f"      - {path}:rw,nosuid,nodev,noexec,size=1m,uid={number},gid={number},mode=0700\n"
    if number != FIRST:
        text += f"    image: roamwatch-observer-uid{number}:local\n    pull_policy: never\n"
    return text.encode()


def saved(parent):
    try:
        info = os.stat(NAME, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not staging.regular_file(info) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise Error("Unsafe local override.")
    with ExitStack() as stack:
        fd = staging.owned_fd(stack, NAME, staging.READ_FILE, dir_fd=parent)
        if staging.file_snapshot(os.fstat(fd)) != staging.file_snapshot(info):
            raise Error("Override changed while opening.")
        raw = os.read(fd, 4096)
    match = re.match(rb"# RoamWatch Observer v1 ([0-9]{5}) ([0-9]{1,10}) ([0-9]{1,10})\n", raw)
    if not match or raw != render(*map(int, match.groups())):
        raise Error("Changed or unknown local override. Refusing to overwrite.")
    return tuple(map(int, match.groups()))


def publish(parent, data):
    tmp = ".identity-" + secrets.token_hex(16)
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), 0o600)
            os.fsync(stream.fileno())
        os.link(tmp, NAME, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
    finally:
        os.unlink(tmp, dir_fd=parent)
    os.fsync(parent)


def setup(args):
    with ExitStack() as stack:
        maps = staging.read_maps(stack, args)
        if args.parent:
            parent, _ = staging.protected_directory(stack, staging.path_parts(args.parent), "Instance directory")
            info = os.fstat(parent)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise Error("Use a dedicated private directory owned by the operator with mode 0700.")
            fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
            previous = saved(parent)
        else:
            previous = None
        ids = choose(maps, previous[0] if previous else None)
        number, uid, gid = ids
        if previous and ids != previous:
            raise Error("Host mapping changed. No automatic migration.")
        print(f"Observer {number}:{number} -> host {uid}:{gid}")
        if number != FIRST:
            print("Custom observer image required. Rebuild and scan this variant before use.")
        if args.source:
            args.observer_id = number
            staging.stage(argparse.Namespace(**(vars(args) | {"apply": False})), expected_ids=(uid, gid))
        if not args.apply:
            print("Plan only. No configuration or SSH files written.")
            return
        if choose(staging.read_maps(stack, args), number) != ids:
            raise Error("Identity changed before publication.")
        if not previous:
            publish(parent, render(*ids))
        print(f"{NAME}: " + ("unchanged" if previous else "created"))
        if args.source:
            # A staging failure leaves a valid, reusable identity file but no SSH activation.
            staging.stage(args, expected_ids=(uid, gid))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--pid", type=int, required=True, help="host PID of a verified observer namespace")
    parser.add_argument("--parent", help="absolute dedicated private directory, mode 0700")
    parser.add_argument("--source", help="optional absolute SSH enrollment directory")
    parser.add_argument("--generation", help="new runtime SSH directory name")
    parser.add_argument("--apply", action="store_true", help="publish, otherwise plan only")
    args = parser.parse_args()
    if args.pid <= 0 or ((args.apply or args.source is not None) and not args.parent):
        parser.error("Use a positive PID and --parent for publication or SSH staging.")
    if (args.source is None) != (args.generation is None) or (args.source is not None and
            (not args.source or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", args.generation))):
        parser.error("Use --source with a new, simple --generation name.")
    os.umask(0o077)
    try:
        setup(args)
    except (Error, OSError) as exc:
        print("Observer setup stopped. " + (str(exc) if isinstance(exc, Error) else
              os.strerror(exc.errno) if exc.errno else "Host lookup failed."), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
