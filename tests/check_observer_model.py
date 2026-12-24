"""Validate a rendered test profile without printing environment values."""
import json
import sys


def check_model(model, monitor_image, observer_image, deploy, expected_id=10003):
    if not 10003 <= expected_id <= 19999:
        raise ValueError("invalid observer ID")
    monitor = model["services"]["monitor"]
    observer = model["services"]["observer"]
    if monitor.get("image") != monitor_image or observer.get("image") != observer_image:
        raise ValueError("unexpected image selection")
    if (observer.get("user") != f"{expected_id}:{expected_id}" or not observer.get("read_only")
            or not observer.get("init") or observer.get("privileged")
            or observer.get("cap_add") or observer.get("cap_drop") != ["ALL"]
            or list(map(str, observer.get("group_add", []))) != ["10001"]
            or "no-new-privileges:true" not in observer.get("security_opt", [])
            or int(observer.get("pids_limit", 0)) != 176 or not observer.get("mem_limit")):
        raise ValueError("unsafe observer privileges or missing limits")
    for service in (monitor, observer):
        if str(service.get("environment", {}).get("RW_OBSERVER_ID", "10003")) != str(expected_id):
            raise ValueError("inconsistent observer peer settings")
    if str(observer.get("build", {}).get("args", {}).get("RW_OBSERVER_ID", "10003")) != str(expected_id):
        raise ValueError("inconsistent observer build ID")
    mounts = {m["target"]: m for m in observer.get("volumes", [])}
    relay = mounts.get("/run/roamwatch-relay", {})
    if not relay.get("read_only") or relay.get("type") != "volume":
        raise ValueError("observer needs a read-only relay volume")
    channel = "/run/roamwatch-channel"
    keys = "/run/roamwatch-keys"
    expected = {"/run/roamwatch-relay", channel, keys}
    volumes = set()
    for service in (monitor, observer):
        env = service.get("environment", {})
        if (env.get("OBSERVER_CHANNEL") != "unix" or env.get("OBSERVER_ID") != "fixture"
                or "OBSERVER_TOKEN" in env or "OBSERVER_URL" in env):
            raise ValueError("unexpected channel identity or transport")
        paths = {m["target"]: m for m in service.get("volumes", [])}
        for path in (channel, keys):
            mount = paths.get(path, {})
            if (mount.get("type") != "volume" or not mount.get("source")
                    or mount["source"] != mounts.get(path, {}).get("source")
                    or bool(mount.get("read_only")) != (service is observer or path == keys)):
                raise ValueError("invalid private channel volume")
            volumes.add(mount["source"])
    if len(volumes) != 2 or relay.get("source") in volumes:
        raise ValueError("shared relay, key or channel directory")
    mode = monitor.get("environment", {}).get("AP_TLS_MODE", "off")
    if mode in ("relay", "direct"):
        private = {m["target"]: m for m in monitor["volumes"]}
        tls = private.get("/run/roamwatch-ap-tls", {})
        if (tls.get("type") != "bind" or not tls.get("source") or not tls.get("read_only")
                or tls.get("bind", {}).get("create_host_path") or any(
                    m.get("source") == tls["source"] for name, s in model["services"].items()
                    if name != "monitor" for m in s.get("volumes", []))):
            raise ValueError("server material must be private to the monitor")
        if mode == "relay":
            path = "/run/roamwatch-ingress"
            expected.add(path)
            target, peer = private.get(path, {}), mounts.get(path, {})
            if (not target.get("source") or peer.get("source") != target["source"]
                    or target["source"] in volumes | {relay["source"]}
                    or target.get("type") != "volume" or peer.get("type") != "volume"
                    or target.get("read_only") or not peer.get("read_only")):
                raise ValueError("invalid ingress socket volume")
            volumes.add(target["source"])
    for name, service in model["services"].items():
        if name not in ("monitor", "observer") and any(
                m.get("source") in volumes for m in service.get("volumes", [])):
            raise ValueError("unrelated service can access private channel")
    if deploy:
        expected.add("/run/deploy-ssh")
        ssh = mounts.get("/run/deploy-ssh", {})
        if (ssh.get("type") != "bind" or not ssh.get("read_only")
                or ssh.get("bind", {}).get("create_host_path") or not ssh.get("source", "").endswith("/empty-ssh")):
            raise ValueError("unexpected SSH fixture mount")
    if set(mounts) != expected:
        raise ValueError("unexpected observer mount")
    if (observer.get("environment", {}).get("TELEMETRY_DEPLOY") == "1") != deploy:
        raise ValueError("unexpected deployment selection")
    targets = set()
    for entry in observer.get("tmpfs", []):
        target, _, options = entry.partition(":")
        if not {"noexec", "nosuid", "nodev", "mode=0700", f"uid={expected_id}", f"gid={expected_id}"} <= set(options.split(",")):
            raise ValueError("unprotected observer tmpfs")
        targets.add(target)
    if len(observer.get("tmpfs", [])) != 3 or targets != {"/run/ubus", "/home/observer", "/tmp"}:
        raise ValueError("unexpected observer tmpfs layout")


if __name__ == "__main__":
    try:
        check_model(json.load(sys.stdin), sys.argv[1], sys.argv[2], sys.argv[3] == "deploy")
    except ValueError as exc:
        raise SystemExit(str(exc))
