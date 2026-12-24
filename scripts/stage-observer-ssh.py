#!/usr/bin/env python3
"""Check or stage enrolled SSH files for the observer on the Docker host."""

import argparse
import ctypes
import errno
import os
import re
import secrets
import stat
import sys
from contextlib import ExitStack


OBSERVER_ID = 10003
SSH_FILES = ("id_ed25519", "known_hosts")
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
RENAME_NOREPLACE = 1
ID_LIMIT = 2**32 - 1


class StagingError(Exception):
    pass


class MissingMapping(StagingError):
    pass


def owned_fd(stack, *args, **kwargs):
    fd = os.open(*args, **kwargs)
    stack.callback(os.close, fd)
    return fd


def path_parts(path):
    parts = path.split("/")[1:]
    if not path.startswith("/") or any(part in ("", ".", "..") for part in parts):
        raise StagingError("Use absolute paths with no empty, '.' or '..' components.")
    return parts


def protected_directory(stack, parts, description):
    directory = owned_fd(stack, "/", DIRECTORY)
    ancestors = set()
    for part in (None, *parts):
        if part is not None:
            directory = owned_fd(stack, part, DIRECTORY, dir_fd=directory)
        info = os.fstat(directory)
        mode = stat.S_IMODE(info.st_mode)
        sticky_root = info.st_uid == 0 and bool(mode & stat.S_ISVTX)
        if info.st_uid not in (0, os.geteuid()) or (mode & 0o022 and not sticky_root):
            raise StagingError(f"{description} has an untrusted owner or writable path component.")
        ancestors.add((info.st_dev, info.st_ino))
    return directory, ancestors


def regular_file(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def file_snapshot(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def source_file(stack, source, source_info, name):
    info = os.stat(name, dir_fd=source, follow_symlinks=False)
    if (not regular_file(info) or info.st_uid != source_info.st_uid
            or stat.S_IMODE(info.st_mode) not in (0o400, 0o600) or info.st_size == 0):
        raise StagingError(f"{name} must be a nonempty private file owned by the source directory owner.")
    fd = owned_fd(stack, name, READ_FILE | os.O_NOATIME, dir_fd=source)
    if file_snapshot(os.fstat(fd)) != file_snapshot(info):
        raise StagingError(f"{name} changed while opening the source.")
    return fd, info


def mapping_data(stack, directory, name, *, proc=False):
    flags = READ_FILE
    if not proc:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (not regular_file(info) or info.st_uid not in (0, os.geteuid())
                or stat.S_IMODE(info.st_mode) & 0o022):
            raise StagingError("Mapping files must be trusted regular files without other writers.")
        if os.geteuid() in (0, info.st_uid):
            flags |= os.O_NOATIME
    fd = owned_fd(stack, name, flags, dir_fd=directory)
    if not proc and file_snapshot(os.fstat(fd)) != file_snapshot(info):
        raise StagingError("A mapping file changed while opening it.")
    with os.fdopen(os.dup(fd), "rb") as mapping:
        data = mapping.read(128 * 1024 + 1)
    if len(data) > 128 * 1024 or (not proc and file_snapshot(os.fstat(fd)) != file_snapshot(info)):
        raise StagingError("A mapping file is oversized or changed while reading it.")
    return data


def mapped_id(data, label, observer_id=OBSERVER_ID):
    ranges = []
    for line in data.splitlines():
        match = re.fullmatch(rb"[ \t]*([0-9]{1,10})[ \t]+([0-9]{1,10})[ \t]+([0-9]{1,10})[ \t]*", line)
        if not match:
            raise StagingError(f"Invalid {label} mapping.")
        inside, outside, length = map(int, match.groups())
        if not length or max(inside, outside) + length > ID_LIMIT:
            raise StagingError(f"Invalid {label} mapping range.")
        ranges.append((inside, outside, length))
    for column in (0, 1):
        end = 0
        for row in sorted(ranges, key=lambda value: value[column]):
            if row[column] < end:
                raise StagingError(f"Overlapping {label} mapping ranges.")
            end = row[column] + row[2]
    for inside, outside, length in ranges:
        if inside <= observer_id < inside + length:
            result = outside + observer_id - inside
            if result == 0:
                raise StagingError(f"Observer {label} {observer_id} must not map to host {label} 0.")
            return result
    raise MissingMapping(f"No mapping for observer {label} {observer_id}.")


def read_maps(stack, args):
    if args.pid is not None:
        proc = owned_fd(stack, "/proc", DIRECTORY)
        process = owned_fd(stack, str(args.pid), DIRECTORY, dir_fd=proc)
        uid_map = mapping_data(stack, process, "uid_map", proc=True)
        gid_map = mapping_data(stack, process, "gid_map", proc=True)
    else:
        uid_path = path_parts(args.uid_map)
        gid_path = path_parts(args.gid_map)
        uid_dir, _ = protected_directory(stack, uid_path[:-1], "UID map")
        gid_dir, _ = protected_directory(stack, gid_path[:-1], "GID map")
        uid_map = mapping_data(stack, uid_dir, uid_path[-1])
        gid_map = mapping_data(stack, gid_dir, gid_path[-1])
    return uid_map, gid_map


def observer_ids(stack, args):
    uid_map, gid_map = read_maps(stack, args)
    value = getattr(args, "observer_id", OBSERVER_ID)
    return mapped_id(uid_map, "UID", value), mapped_id(gid_map, "GID", value)


def require_new_generation(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise StagingError("The selected generation already exists.")


def rename_noreplace():
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as error:
        raise StagingError("The host C library does not support renameat2 for safe publication.") from error
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    # Relative names with invalid descriptors cannot rename anything, including in check mode.
    if rename(-1, b"source", -1, b"destination", RENAME_NOREPLACE) != -1 or ctypes.get_errno() != errno.EBADF:
        raise StagingError("The host does not allow renameat2 for safe publication.")
    return rename


def publish(rename, parent, generation, source, source_info, files, uid, gid):
    temp = f".stage-{secrets.token_hex(16)}"
    os.mkdir(temp, 0o700, dir_fd=parent)
    staged = None
    published = False
    try:
        staged = os.open(temp, DIRECTORY, dir_fd=parent)
        for name, fd, _ in files:
            target = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400, dir_fd=staged)
            with os.fdopen(target, "wb") as copy:
                while data := os.read(fd, 1024 * 1024):
                    copy.write(data)
                copy.flush()
                os.fchown(copy.fileno(), uid, gid)
                os.fchmod(copy.fileno(), 0o400)
                os.fsync(copy.fileno())
        for name, fd, info in files:
            if (file_snapshot(os.fstat(fd)) != file_snapshot(info)
                    or file_snapshot(os.stat(name, dir_fd=source, follow_symlinks=False)) != file_snapshot(info)):
                raise StagingError(f"{name} changed during staging. Retry after enrollment has finished.")
        if file_snapshot(os.fstat(source)) != file_snapshot(source_info):
            raise StagingError("The source directory changed during staging. Retry after enrollment has finished.")
        os.fchown(staged, uid, gid)
        os.fchmod(staged, 0o700)
        os.fsync(staged)
        if rename(parent, os.fsencode(temp), parent, os.fsencode(generation), RENAME_NOREPLACE):
            raise OSError(ctypes.get_errno(), "could not publish generation")
        published = True
        try:
            os.fsync(parent)
        except OSError as error:
            raise StagingError("The generation was published, but its parent could not be synced.") from error
    finally:
        if staged is not None:
            try:
                if not published:
                    for name in SSH_FILES:
                        try:
                            os.unlink(name, dir_fd=staged)
                        except FileNotFoundError:
                            pass
            finally:
                os.close(staged)
        if not published:
            os.rmdir(temp, dir_fd=parent)


def stage(args, *, expected_ids=None):
    with ExitStack() as stack:
        source, source_ancestors = protected_directory(stack, path_parts(args.source), "SSH source")
        parent, parent_ancestors = protected_directory(stack, path_parts(args.parent), "Staging parent")
        source_info = os.fstat(source)
        parent_info = os.fstat(parent)
        if ((source_info.st_dev, source_info.st_ino) in parent_ancestors
                or (parent_info.st_dev, parent_info.st_ino) in source_ancestors):
            raise StagingError("The SSH source and staging parent must be disjoint directories.")
        if stat.S_IMODE(source_info.st_mode) != 0o700:
            raise StagingError("The SSH source directory must have mode 0700.")
        if stat.S_IMODE(parent_info.st_mode) != 0o700:
            raise StagingError("The staging parent directory must have mode 0700.")
        require_new_generation(parent, args.generation)
        uid, gid = observer_ids(stack, args)
        if expected_ids is not None and (uid, gid) != expected_ids:
            raise StagingError("Host mapping changed before staging.")
        files = [(name, *source_file(stack, source, source_info, name)) for name in SSH_FILES]
        rename = rename_noreplace()
        if args.apply:
            publish(rename, parent, args.generation, source, source_info, files, uid, gid)
            print(f"Published SSH generation for host UID {uid}, GID {gid}.")
        else:
            print(f"SSH inputs verified for host UID {uid}, GID {gid}. No generation created.")
            if os.geteuid() != 0 and (uid != os.geteuid() or gid not in (os.getegid(), *os.getgroups())):
                print("Applying may require additional privilege to set the mapped ownership.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--observer-id", type=int, default=OBSERVER_ID)
    parser.add_argument("--source", required=True, help="absolute path to the existing enrollment directory")
    parser.add_argument("--parent", required=True, help="absolute path to an existing private staging parent")
    parser.add_argument("--generation", required=True, help="new generation name under the staging parent")
    mapping = parser.add_mutually_exclusive_group(required=True)
    mapping.add_argument("--pid", type=int, help="host PID of a process in the observer user namespace")
    mapping.add_argument("--uid-map", help="absolute path to the captured uid_map")
    parser.add_argument("--gid-map", help="absolute path to the corresponding captured gid_map")
    parser.add_argument("--apply", action="store_true", help="publish the generation (default: check only)")
    args = parser.parse_args()
    if not 10003 <= args.observer_id <= 19999:
        parser.error("Observer ID outside 10003..19999.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", args.generation):
        parser.error("--generation must be a single name of 1–64 letters, digits, dots, underscores or hyphens.")
    if args.pid is not None and (args.pid <= 0 or args.gid_map is not None):
        parser.error("Use a positive --pid without map files.")
    if args.uid_map is not None and args.gid_map is None:
        parser.error("--uid-map requires --gid-map.")
    os.umask(0o077)
    try:
        stage(args)
    except StagingError as error:
        print(f"SSH staging failed: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"SSH staging failed: {os.strerror(error.errno)}.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
