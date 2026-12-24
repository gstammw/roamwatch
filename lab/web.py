"""Loopback test handler only. No listener is created at import or production startup."""
import re
from pathlib import Path

from command_audit import AuditUnavailable
from lab.disconnect import Refusal, STATUS
from monitor import WebHandler, dashboard_policy

BASE = "/api/v2/disconnect-intents"


class LabHandler(WebHandler):
    def send_data(self, status, *args, **kwargs):
        self.retry_after = getattr(self, "retry", None)
        super().send_data(status, *args, **kwargs)

    def end_headers(self):
        if getattr(self, "retry_after", None):
            self.send_header("Retry-After", str(self.retry_after))
        super().end_headers()

    def do_GET(self):
        self.dispatch(False)

    def do_POST(self):
        self.dispatch(True)

    def dispatch(self, write):
        self.close_connection = True
        if self.client_address[0] != "127.0.0.1" or not self.authorize():
            return
        sim = self.server.simulation
        if self.principal.profile != "proxy" or self.policy is not sim.policy:
            return self.denied("disconnect", command=write)
        if write and not self.check_origin_and_csrf("disconnect"):
            return
        try:
            if not write:
                if self.path == "/" and self.can("view"):
                    document = Path(__file__).with_name("simulation.html").read_text()
                    return self.send_data(200, "text/html; charset=utf-8", document.encode(),
                                          policy=dashboard_policy(document))
                if self.path == "/api/session":
                    return self.send_json(200, {"csrf": self.policy.csrf(self.principal)})
                if match := re.fullmatch(STATUS + "([0-9a-f]{32})", self.path):
                    return self.send_json(200, sim.status(self.principal, match[1]))
                if self.path == BASE and sim.enabled:
                    choices = []
                    with sim.wake:
                        for _, target in sim.snapshots.values():
                            try:
                                item, _ = sim.current(self.principal, target["association"])
                            except (KeyError, Refusal):
                                continue
                            choices.append({"id": item["association"], "label": item["client"] + " • " + item["ssid"]})
                    return self.send_json(200, {"choices": choices})
            else:
                body = self.command_payload()
                if not isinstance(body, dict):
                    raise ValueError()
                if self.path == BASE and set(body) == {"association", "reason"}:
                    return self.send_json(201, sim.preview(self.principal, body["association"], body["reason"]))
                if match := re.fullmatch(BASE + "/([0-9a-f]{32})/confirm", self.path):
                    keys = self.headers.get_all("Idempotency-Key", [])
                    if set(body) != {"digest"} or len(keys) != 1:
                        raise ValueError()
                    result = sim.confirm(self.principal, match[1], body["digest"], keys[0])
                    return self.send_json(202, result)
                if self.path == BASE + "/stop" and not body:
                    sim.stop(self.principal)
                    return self.send_json(200, {"enabled": False})
                raise ValueError()
            self.send_json(404, {"error": "disabled"})
        except Refusal as error:
            self.retry = error.retry
            self.send_json(error.status, {"error": error.code})
        except (PermissionError, ValueError, RecursionError):
            self.audit.deny(self.principal, "disconnect.simulated", "invalid_input")
            self.send_json(400, {"error": "invalid_input"})
        except AuditUnavailable:
            self.send_json(503, {"error": "audit_unavailable"})
