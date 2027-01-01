#!/usr/bin/env python3
"""Check an approved OpenWrt AP for a newer patch in its Stable series."""

import argparse
import ipaddress
import json
import re
import subprocess


STABLE = r"(?:0|[1-9][0-9]{0,2})\.[0-9]{2}\.(?:0|[1-9][0-9]{0,2})"
REVISION = r"r[0-9]{1,10}-[0-9a-f]{7,40}"
RELEASE = re.compile(rf"({STABLE}) ({REVISION})")
NATIVE_RELEASE = re.compile(rf"({STABLE}) ({REVISION}) \(kernel [^()\s]+\)")
NATIVE_OK = "It is safe to proceed with an upgrade"
NATIVE_UNCHANGED = "There are no changes, upgrade not necessary"

# Keep the AP-side Stable check in sync with STABLE above. The series passed to
# owut comes from native system evidence, never from an operator-supplied argument.
AP_PROBE = r"""
set -eu
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
board=$(ubus call system board)
distribution=$(jsonfilter -s "$board" -e '@.release.distribution')
version=$(jsonfilter -s "$board" -e '@.release.version')
revision=$(jsonfilter -s "$board" -e '@.release.revision')
[ "$distribution" = OpenWrt ] && [ -n "$version" ] && [ -n "$revision" ] || exit 1
printf 'OpenWrt %s %s\n' "$version" "$revision"
if ! printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]{0,2})\.[0-9]{2}\.(0|[1-9][0-9]{0,2})$'; then
    printf '%s\n' unsupported_release
    exit 0
fi
if ! command -v owut >/dev/null 2>&1; then
    printf '%s\n' owut_unavailable
    exit 0
fi
owut_version=$(owut --version)
printf '%s\n' "$owut_version"
exec owut check --verbose --version-to "${version%.*}"
"""


def native_release(lines, label):
    values = [line.split(maxsplit=1) for line in lines if line.split()[:1] == [label]]
    if len(values) != 1 or len(values[0]) != 2:
        return None
    match = NATIVE_RELEASE.fullmatch(values[0][1])
    return match.groups() if match else None


def classify_check(returncode, stdout, stderr):
    if returncode:
        return {"status": "check_failed", "reason": "ssh_or_native_exit", "exit_status": returncode}
    lines = stdout.rstrip("\r\n").splitlines()
    if len(lines) < 2 or not lines[0].startswith("OpenWrt "):
        return {"status": "check_failed", "reason": "missing_system_release"}
    installed, _, revision = lines[0].removeprefix("OpenWrt ").partition(" ")
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,40}", installed) or not re.fullmatch(REVISION, revision):
        return {"status": "check_failed", "reason": "invalid_system_release"}
    result = {"installed_version": installed, "installed_revision": revision}
    if not RELEASE.fullmatch(f"{installed} {revision}"):
        if lines[1:] == ["unsupported_release"]:
            return dict(result, status="unsupported_release")
        return dict(result, status="check_failed", reason="invalid_probe_output")
    if lines[1:] == ["owut_unavailable"]:
        return dict(result, status="owut_unavailable")
    version = re.fullmatch(r"owut - OpenWrt Upgrade Tool ([^\s]{1,96}) \([^()\s]+\)", lines[1])
    if not version:
        return dict(result, status="check_failed", reason="missing_native_tool_version")
    result["owut_version"] = version[1]
    source = native_release(lines[2:], "Version-from")
    target = native_release(lines[2:], "Version-to")
    if source != (installed, revision) or target is None:
        return dict(result, status="check_failed", reason="inconsistent_native_release")
    diagnostics = "\n".join(lines[2:]) + "\n" + stderr
    if re.search(r"(?im)^\s*(?:ERROR|BUG|Reference error):|\(downgrade\)|package downgrades", diagnostics):
        return dict(result, status="check_failed", reason="native_errors_or_downgrades")
    target_version, target_revision = target
    series, patch = installed.rsplit(".", 1)
    target_series, target_patch = target_version.rsplit(".", 1)
    if target_series != series or int(target_patch) < int(patch):
        return dict(result, status="check_failed", reason="target_outside_stable_patch_path")
    verdicts = [line for line in lines[2:] if line in (NATIVE_OK, NATIVE_UNCHANGED)]
    if verdicts != lines[-1:]:
        return dict(result, status="check_failed", reason="missing_or_ambiguous_native_verdict")
    if target == source:
        return dict(result, status="up_to_date")
    if target_version == installed or verdicts != [NATIVE_OK]:
        return dict(result, status="check_failed", reason="inconsistent_native_verdict")
    return dict(result, status="update_available", target_version=target_version, target_revision=target_revision)


def check_ap(address, show_native=False):
    try:
        completed = subprocess.run(
            [
                "ssh", "-4", "-F", "/dev/null", "-T",
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes",
                "-o", "ConnectTimeout=5", f"root@{address}", "sh -s",
            ],
            input=AP_PROBE, capture_output=True, encoding="utf-8", errors="replace", timeout=90,
        )
    except subprocess.TimeoutExpired:
        return {"status": "check_failed", "reason": "check_timeout"}
    except OSError:
        return {"status": "check_failed", "reason": "ssh_unavailable"}

    result = classify_check(completed.returncode, completed.stdout, completed.stderr)
    if show_native:
        result.update(native_stdout=completed.stdout, native_stderr=completed.stderr)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ap_ipv4", type=ipaddress.IPv4Address, help="approved AP with a verified SSH host key")
    parser.add_argument("--show-native", action="store_true", help="include native output for private review")
    args = parser.parse_args()
    result = check_ap(args.ap_ipv4, args.show_native)
    print(json.dumps(result, indent=2))
    return int(result["status"] not in ("update_available", "up_to_date"))


if __name__ == "__main__":
    raise SystemExit(main())
