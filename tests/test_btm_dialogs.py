"""Deterministic BTM replay fixtures with disposable storage."""
from dataclasses import replace
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import ap_ingress
import btm_dialogs as btm
import monitor
import roam_events as roam

US = roam.SECOND
NOW = 1_800_000_000 * US
STA = "02:00:00:00:00:21"
AP_A = roam.Endpoint("ap-a", "site-a", "ess-a", "02:00:00:00:00:01", "wlan0", "mtls")
AP_B = replace(AP_A, ap="ap-b", bssid="02:00:00:00:00:02")
AP_C = replace(AP_A, ap="ap-c", bssid="02:00:00:00:00:03")
FOREIGN = replace(AP_C, ap="ap-d", site="site-b", bssid="02:00:00:00:00:04")


class DialogTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(monitor, "DB", str(self.root / "fixture.sqlite3")))
        monitor.initialize()

    def envelope(self, kind, when, *, ep=AP_A, **extra):
        return dict(version=1, kind="btm_event", bss=ep.iface, bssid=ep.bssid, mac=STA,
                    boot_id="boot-1", stream_id="capture", seq=1, token=17, sent_us=NOW + when * US,
                    monotonic_us=(when + 10) * US, uncertainty_us=1000, event_type=kind) | extra

    def frame(self, envelope, ep=AP_A):
        stamp = time.strftime("%b %d %H:%M:%S", time.gmtime(NOW / US))
        line = f"<30>{stamp} {ep.ap} wifi-monitor-telemetry: " + json.dumps(envelope)
        return line.encode()

    def feed(self, *envelopes, ep=AP_A, at=None):
        rows = []
        for envelope in envelopes:
            received = at if at is not None else envelope["sent_us"]
            row = monitor.parse_log(self.frame(envelope, ep).decode(), "fixture", received / US)
            rows.append((row, ep))
        monitor.store_received(rows, with_context=True)

    def send(self, when=0, token=17, generation="g1", state="accepted", ep=AP_A, boot="boot-1", target=AP_B):
        meta = {"token": token, "generation": generation, "initiator": "manual",
                "stream_id": "manual-" + generation, "boot_id": boot}
        if target:
            meta["target_bssid"] = target.bssid
        self.feed(self.envelope("attempt", when, seq=1, ep=ep, **meta),
                  self.envelope(state, when, seq=2, ep=ep, **meta), ep=ep)

    def respond(self, status, when=1, *, seq=1, target=AP_B, **extra):
        if target:
            extra["target_bssid"] = target.bssid
        self.feed(self.envelope("response", when, seq=seq, status=status, **extra))

    def associate(self, ep, when, *, boot="boot-b", seq=1, uncertainty=1000, at=None):
        envelope = dict(version=1, kind="roam_event", bss=ep.iface, bssid=ep.bssid, mac=STA,
                        boot_id=boot, stream_id="assoc", seq=seq, sent_us=NOW + when * US,
                        monotonic_us=(when + 10) * US, event_type="associated", generation=f"a{seq}",
                        authorized=True)
        if uncertainty is not None:
            envelope["uncertainty_us"] = uncertainty
        self.feed(envelope, ep=ep, at=at)

    def report(self, when=20, filter=None):
        with monitor.database() as conn:
            return btm.read(conn, STA, NOW + when * US, filter)

    def manual(self, when=20):
        rows = self.report(when, "manual")["dialogs"]
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_accept_and_move_to_reported_candidate(self):
        self.send()
        self.respond(0)
        self.associate(AP_B, 2)
        dialog = self.manual()
        self.assertEqual((dialog["send"], dialog["response"], dialog["movement"]), ("accepted", "accepted", "moved"))
        self.assertEqual((dialog["reported_target"], dialog["authorized_target"]), (AP_B.bssid, AP_B.bssid))
        self.assertTrue(dialog["candidate_hit"])
        self.assertTrue(dialog["reported_target_match"])
        self.assertEqual((dialog["response_us"], dialog["movement_us"], dialog["movement_uncertainty_us"]),
                         (US, 2 * US, 2000))
        self.assertEqual([event["kind"] for event in dialog["sources"]], ["attempt", "accepted", "response", "associated"])
        self.assertEqual(self.report()["metrics"]["response"], {"observed": 1, "total": 1, "unknown": 0})

    def test_accept_and_source_seen_at_window_end(self):
        self.send()
        self.respond(0)
        self.associate(AP_A, 11, boot="boot-1")
        dialog = self.manual()
        self.assertEqual(dialog["movement"], "source_observed")
        self.assertEqual(dialog["authorized_target"], AP_A.bssid)
        self.assertIsNone(dialog["candidate_hit"])

    def test_accept_report_b_and_move_to_c(self):
        self.send()
        self.respond(0)
        self.associate(FOREIGN, 2)
        self.associate(AP_C, 3)
        dialog = self.manual()
        self.assertEqual(dialog["authorized_target"], AP_C.bssid)
        self.assertFalse(dialog["candidate_hit"])
        self.assertFalse(dialog["reported_target_match"])

    def test_rejection_and_independent_move(self):
        self.send()
        self.respond(7, target=None)
        self.associate(AP_B, 3)
        dialog = self.manual()
        self.assertEqual((dialog["response"], dialog["response_status"], dialog["movement"]), ("rejected", 7, "independent"))
        self.assertEqual(dialog["authorized_target"], AP_B.bssid)
        self.assertIsNone(dialog["candidate_hit"])

    def test_query_before_request_is_evidence_of_a_possible_competitor(self):
        self.feed(self.envelope("query", -1, reason=7))
        self.send()
        self.respond(0, seq=2)
        dialog = self.manual()
        self.assertEqual(dialog["quality"], "ambiguous_response")
        self.assertTrue(any(event.get("possible_competitor") for event in dialog["sources"]))
        self.assertEqual({row["response"] for row in self.report(filter="unknown")["dialogs"]},
                         {"query", "ambiguous_response"})

    def test_reused_token_never_assigns_response_by_proximity(self):
        self.send()
        self.send(2, generation="g2")
        self.respond(0, when=3)
        self.assertEqual({d["quality"] for d in self.report(filter="manual")["dialogs"]}, {"ambiguous_response"})
        self.assertEqual(self.report(filter="unknown")["dialogs"][0]["response"], "ambiguous_response")

    def test_competing_move_remains_ambiguous_across_tokens(self):
        self.send()
        self.send(1, token=18, generation="g2")
        self.associate(AP_B, 2)
        self.assertEqual({d["movement"] for d in self.report(filter="manual")["dialogs"]}, {"ambiguous"})

    def test_boot_change_orphans_responses_and_cannot_prove_source_stay(self):
        self.send()
        self.respond(0, boot_id="boot-2")
        self.associate(AP_A, 11, boot="boot-2")
        self.assertEqual(self.report(filter="unknown")["dialogs"][0]["response"], "orphan_response")
        self.assertEqual(self.manual()["movement"], "unknown")

    def test_late_response_revises_stable_dialog_and_duplicate_does_not(self):
        self.send()
        first = self.manual()
        envelope = self.envelope("response", 2, status=0)
        self.feed(envelope, at=NOW + 19 * US)
        corrected = self.manual()
        self.assertEqual(corrected["id"], first["id"])
        self.assertGreater(corrected["revision"], first["revision"])
        self.assertEqual(corrected["response"], "accepted")
        self.feed(envelope, at=NOW + 20 * US)
        self.assertEqual(self.manual()["revision"], corrected["revision"])

    def test_unknown_coverage_and_partial_clock(self):
        self.send(target=None)
        self.assertTrue(self.manual(3)["pending"])
        self.assertEqual(self.manual()["response"], "unknown")
        self.respond(255)
        self.associate(AP_B, 3, uncertainty=None)
        dialog = self.manual()
        self.assertEqual((dialog["response"], dialog["response_status"]), ("unknown_status", 255))
        self.assertEqual(dialog["movement"], "ambiguous")
        self.assertIsNone(dialog["candidate_hit"])
        self.assertEqual(self.report()["metrics"]["acceptance"], {"accepted": 0, "total": 0, "unknown": 1})

    def test_status_1_and_missing_candidate_list_remain_explicit(self):
        self.send(target=None)
        self.respond(1, target=None)
        self.assertEqual(self.manual()["response"], "rejected")
        self.assertEqual(self.manual()["candidates"], [])
        self.assertIsNone(self.manual()["candidate_hit"])

    def test_lack_of_reply_within_bracketed_stream_is_an_observation(self):
        self.feed(self.envelope("query", -1, token=30))
        self.send()
        self.respond(7, when=4, seq=2, token=30)
        self.assertEqual(self.manual(5)["response"], "unknown")
        self.assertEqual(self.manual()["response"], "no_response_observed")
        self.assertEqual(self.manual()["coverage"], "partial")
        self.assertEqual(self.report()["metrics"]["response"]["unknown"], 1)

    def test_failed_local_request_and_orphan_response_are_separate(self):
        self.send(state="failed")
        self.respond(0)
        self.assertEqual(self.manual()["response"], "not_expected")
        self.assertEqual(self.report(filter="unknown")["dialogs"][0]["response"], "orphan_response")

    def test_neighbor_report_priority_and_malformed_tail(self):
        report = "3410" + AP_B.bssid.replace(":", "") + "00000000512409" + "0301ff"
        self.assertEqual(btm.neighbors(report), [{"bssid": AP_B.bssid, "preference": 255}])
        self.assertEqual(btm.neighbors(report + "ff"), [])

    def test_ingress_restricts_to_pinned_secure_ap_and_numeric_types(self):
        peer_hash = "d" * 64
        ap = dict(hostname=AP_A.ap, ip="192.0.2.10", site=AP_A.site,
                  radios={AP_A.iface: dict(bssid=AP_A.bssid, ssid="Synthetic", ess=AP_A.ess)},
                  policies=dict(syslog="legacy", telemetry="secure_required"), pins=[{"sha256": peer_hash}])
        inventory = self.root / "aps.json"
        inventory.write_text(json.dumps({"version": 1, "aps": {AP_A.ap: ap}}))
        registry = ap_ingress.Registry(inventory)
        envelope = self.envelope("response", 0, status=0, token=0)
        frame = self.frame(envelope)
        with patch.object(ap_ingress.time, "time", return_value=NOW / US):
            peer = ap_ingress.Peer(AP_A.ap, peer_hash, 0, NOW / US + 60)
            monitor.consume_frames([frame], ap["ip"], None, None)
            monitor.consume_frames([frame], ap["ip"], registry, None)
            ap["policies"]["telemetry"] = "shadow"
            inventory.write_text(json.dumps({"version": 1, "aps": {AP_A.ap: ap}}))
            monitor.consume_frames([frame], "fixture", registry, peer)
            self.assertEqual(self.report()["dialog_count"], 0)
            ap["policies"]["telemetry"] = "secure_required"
            inventory.write_text(json.dumps({"version": 1, "aps": {AP_A.ap: ap}}))
            invalid = [envelope | changes for changes in ({"token": True}, {"status": False}, {"bss": "wlan9"},
                                                           {"bssid": AP_B.bssid}, {"version": True}, {"generation": "x"})]
            monitor.consume_frames([frame, *(self.frame(item) for item in invalid)], "fixture", registry, peer)
        dialogs = self.report()["dialogs"]
        self.assertEqual([(row["response_status"], row["token"]) for row in dialogs], [(0, 0)])

    @unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
    def test_dashboard_renders_targets_evidence_and_denominators(self):
        self.send()
        self.respond(0)
        self.associate(AP_C, 3)
        dashboard = Path(__file__).resolve().parents[1] / "dashboard.html"
        html = dashboard.read_text()
        render = html.split("function renderBtmHistory", 1)[1].split("function stationBtmHistory", 1)[0]
        script = """
            const formatDate = value => String(value);
            const node = () => ({children: [], replaceChildren() { this.children = []; }});
            const addText = (parent, tag, text) => {
                const child = {...node(), tag, text};
                parent.children.push(child);
                return child;
            };
        """ + "function renderBtmHistory" + render + """
            const metrics = node(), dialogs = node();
            renderBtmHistory(JSON.parse(require('node:fs').readFileSync(0, 'utf8')), metrics, dialogs);
            process.stdout.write(JSON.stringify([metrics, dialogs]));
        """
        run = subprocess.run(["node", "-e", script], input=json.dumps(self.report()), text=True,
                             capture_output=True, check=True, timeout=5)
        for expected in ("Token 17", "Client accepted", AP_B.bssid, AP_C.bssid, "Outside candidate list",
                         "Differs from authorization", "cross-AP clocks", "Source events (4)", "0/1 (0%)", "1/1 (100%)"):
            self.assertIn(expected, run.stdout)
