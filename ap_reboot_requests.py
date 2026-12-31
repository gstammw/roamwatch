"""Monitor-side reboot previews, audit handoff and result binding."""
import hashlib
import json
import threading
import time
import uuid

from ap_maintenance import (ACTION, CONFIRM_TIMEOUT, PROBE_TIMEOUT, PROTOCOL, RECONNECT_TIMEOUT,
                            Enrollment, valid_result)
from browser_security import Principal
from deployments import connected_nodes


MAX_PREVIEWS = 32


def session_key(principal):
    return hashlib.sha256(principal.session.encode()).hexdigest()


def result_status(command):
    now = time.time()
    if command["state"] == "approved" and now >= command["expires"]:
        return "expired"
    if command["state"] == "handed_off" and (
            command["effect"] == "unknown" or now >= command["expires"] + RECONNECT_TIMEOUT + 15):
        return "unknown"
    return command["state"]


class RebootRequests:
    def __init__(self, channel_enabled, observer, audit, policy):
        self.enrollment = Enrollment(channel_enabled)
        self.observer = observer
        self.audit = audit
        self.policy = policy
        self.lock = threading.Lock()
        self.previews = {}

    def target(self, ap, snapshot, targets):
        peer = snapshot.get("maintenance_targets")
        entry = targets.get(ap)
        if (snapshot.get(PROTOCOL) is True and isinstance(peer, dict)
                and entry is not None and peer.get(ap) == entry):
            return entry
        return None

    def available(self, principal, snapshot):
        targets = self.enrollment.read()
        return [ap for ap in targets if self.policy.reboot_scope(principal, ap) is not None
                and self.target(ap, snapshot, targets) is not None]

    def prune(self, now):
        monotonic = time.monotonic_ns()
        self.previews = {key: value for key, value in self.previews.items()
                         if value["expires"] > now and value["wire"]["expires_ns"] > monotonic}

    def prepare(self, principal, scope, snapshot):
        now = time.time()
        target = self.target(scope["ap"], snapshot, self.enrollment.read())
        if target is None:
            return 409, {"error": "AP reboot enrollment or fresh Observer capability unavailable."}
        with self.lock:
            self.prune(now)
            if (len(self.previews) >= MAX_PREVIEWS or any(
                    entry["wire"]["ap"] == scope["ap"] for entry in self.previews.values())):
                return 409, {"error": "A confirmation is already pending for this AP or the queue is full."}
            request_id = uuid.uuid4().hex
            wire = {"id": request_id, "op": "probe", "ap": scope["ap"], "observer": self.observer,
                    "expires_ns": time.monotonic_ns() + PROBE_TIMEOUT * 10**9, **target}
            self.previews[request_id] = {"wire": wire, "scope": scope, "actor": principal.actor,
                                         "session": session_key(principal), "state": "queued_probe",
                                         "expires": int(now) + PROBE_TIMEOUT}
        return 202, {"id": request_id, "state": "probing"}

    def owns_preview(self, preview, principal, scope):
        return (preview is not None and preview["scope"] == scope and preview["actor"] == principal.actor
                and preview["session"] == session_key(principal))

    def status(self, principal, scope, request_id, snapshot):
        with self.lock:
            self.prune(time.time())
            preview = self.previews.get(request_id)
            if self.owns_preview(preview, principal, scope) and preview["state"] != "queued_reboot":
                state = preview["state"]
                result = {"id": request_id, "state": "probing" if state == "queued_probe" else state}
                if state == "ready":
                    ap = scope["ap"]
                    result.update(scope, expires=preview["expires"], active_clients=None)
                    if any(node.startswith(ap + "#") for node in snapshot.get("remote_info", {})):
                        result["active_clients"] = len({
                            mac.lower() for mac in snapshot["get_clients"]
                            if any(node.startswith(ap + "#") for node in connected_nodes(snapshot, mac))})
                return 200, result
            command = self.audit.get(request_id)
            if command is not None and command["action"] == ACTION and command["actor"] == principal.actor:
                saved = json.loads(command["target"])
                if all(saved.get(key) == value for key, value in scope.items()) and saved["session"] == session_key(principal):
                    return 200, {"id": request_id, "state": result_status(command), "effect": command["effect"]}
        return 404, {"error": "Confirmation or reboot request unavailable."}

    def confirm(self, principal, scope, request_id, snapshot, request_key):
        with self.lock:
            self.prune(time.time())
            preview = self.previews.get(request_id)
            if not self.owns_preview(preview, principal, scope) or preview["state"] != "ready":
                return 409, {"error": "The AP confirmation is unavailable, expired or already used."}
            wire = preview["wire"]
            binding = {key: wire[key] for key in ("generation", "pin")}
            if self.target(scope["ap"], snapshot, self.enrollment.read()) != binding:
                return 409, {"error": "The AP enrollment or fresh Observer capability changed."}
            job = {**wire, "op": "reboot", "boot_id": preview["boot_id"]}
            target = {**scope, "job": job, "session": preview["session"]}
            self.audit.approve(principal, ACTION, [(request_id, target, "operator_confirmed_reboot")], request_key)
            preview.update(wire=job, state="queued_reboot", expires=min(
                int(time.time()) + CONFIRM_TIMEOUT, principal.expires))
        return 202, {"id": request_id, "state": "approved"}

    def record_result(self, result, targets, now):
        if not valid_result(result):
            return
        job = result["job"]
        binding = {key: job[key] for key in ("pin", "generation")}
        if job["observer"] != self.observer or targets.get(job["ap"]) != binding:
            return
        if job["op"] == "probe":
            preview = self.previews.get(job["id"])
            if (preview is not None and preview["state"] == "probing"
                    and job == {**preview["wire"], "expires": preview["expires"]}):
                elapsed = (time.monotonic_ns() - result["sampled_ns"]) / 1e9
                if result["outcome"] == "probe" and 0 <= elapsed < CONFIRM_TIMEOUT:
                    preview.update(state="ready", boot_id=result["boot_id"],
                                   expires=int(now - elapsed) + CONFIRM_TIMEOUT)
                    preview["wire"]["expires_ns"] = result["sampled_ns"] + CONFIRM_TIMEOUT * 10**9
                else:
                    preview["state"] = "probe_failed"
            return
        command = self.audit.get(job["id"])
        if command is None or command["action"] != ACTION or command["state"] != "handed_off":
            return
        saved = json.loads(command["target"])
        if job != {**saved["job"], "expires": command["expires"]}:
            return
        outcome, dispatch = result["outcome"], result["dispatch"]
        if outcome == "observed":
            self.audit.transition(job["id"], "handed_off", "success", f"reboot_{dispatch}_boot_changed", "boot_changed")
        elif outcome == "not_sent":
            self.audit.transition(job["id"], "handed_off", "error", f"reboot_{dispatch}_not_started", "not_started")
        else:
            self.audit.transition(job["id"], "handed_off", "handed_off", f"reboot_{dispatch}_unconfirmed", "unknown")

    def exchange(self, snapshot, now):
        targets = self.enrollment.read()
        with self.lock:
            self.prune(now)
            if self.audit is not None and snapshot.get("maintenance_result") is not None:
                self.record_result(snapshot["maintenance_result"], targets, now)
            if not targets or snapshot.get("maintenance_idle") is not True:
                return None
            for request_id, preview in list(self.previews.items()):
                wire = preview["wire"]
                if self.target(wire["ap"], snapshot, targets) != {key: wire[key] for key in ("pin", "generation")}:
                    continue
                if preview["state"] == "queued_probe":
                    preview["state"] = "probing"
                    return {**wire, "expires": preview["expires"]}
                if preview["state"] != "queued_reboot":
                    continue
                command = self.audit.get(request_id)
                self.previews.pop(request_id)
                if command is None or command["action"] != ACTION or command["state"] != "approved":
                    continue
                principal = Principal(command["actor"], "", command["profile"])
                saved = json.loads(command["target"])
                if (saved != {**preview["scope"], "job": wire, "session": preview["session"]}
                        or self.policy.reboot_scope(principal, wire["ap"]) != preview["scope"]):
                    self.audit.transition(request_id, "approved", "blocked", "target_or_permission_changed")
                    continue
                if self.audit.transition(request_id, "approved", "handed_off", "observer_handoff"):
                    return {**wire, "expires": command["expires"]}
        return None
