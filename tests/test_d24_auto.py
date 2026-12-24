"""Automatic requests are local RPC evidence, never proof of a transmitted frame."""
from dataclasses import replace
import json
from pathlib import Path
import shutil
import subprocess
import time
import unittest

import btm_dialogs as btm
import monitor
import test_ap_ingress as ingress
import test_btm_dialogs as fixtures
import test_d33_transitions as transitions
from test_btm_dialogs import AP_A, AP_B, AP_C, NOW, STA, US

EPOCH = "1234567890abcdef-2"
CAPTURE = "b-" + EPOCH
GEN = EPOCH + "-1"
NR = "340d" + AP_B.bssid.replace(":", "") + "00000000512409"


class AutomaticTests(unittest.TestCase):
    setUp = fixtures.DialogTests.setUp
    envelope = fixtures.DialogTests.envelope
    feed = fixtures.DialogTests.feed
    report = fixtures.DialogTests.report
    frame = fixtures.DialogTests.frame
    respond = fixtures.DialogTests.respond
    send = fixtures.DialogTests.send
    associate = fixtures.DialogTests.associate

    def request(self, via="usteer_policy", token=1, gen=GEN, when=0):
        meta = dict(initiator=via, token=token, stream_id="u-" + gen, generation=gen, candidate_hex=NR)
        return (self.envelope("attempt", when, **meta), self.envelope("accepted", when, seq=2, **meta))

    def dialog(self, via="usteer_policy"):
        d, = self.report(filter=via)["dialogs"]
        return d

    def test_numeric_claims_and_profile(self):
        start, _ = self.request()
        self.assertIsNotNone(btm.structured(start, AP_A, NOW))
        for change in (dict(initiator="automatic"), dict(initiator=[]), dict(initiator="manual"),
                       dict(token=0), dict(token=True), dict(token=2), dict(initiator="usteer_band"),
                       dict(target_bssid=AP_B.bssid), dict(generation="abc"), dict(status=0),
                       dict(stream_id="u-wrong"), dict(seq=2), dict(version=2)):
            with self.subTest(change=change):
                self.assertIsNone(btm.structured(start | change, AP_A, NOW))
        self.assertIsNone(btm.structured(start, replace(AP_A, trust="inventory"), NOW))
        self.assertIsNone(btm.structured(self.envelope("query", 0, stream_id="u-"+GEN), AP_A, NOW))

    def test_out_of_order_with_candidate_deviation(self):
        start, end = self.request()
        self.feed(end)
        self.respond(0, token=1, stream_id=CAPTURE)
        self.assertEqual(self.dialog()["response"], "unknown")
        self.feed(start, start)
        self.associate(AP_C, 2)
        d = self.dialog()
        self.assertEqual((d["quality"], d["response"], d["movement"]), ("unique_observed", "accepted", "moved"))
        self.assertFalse(d["candidate_hit"])
        self.assertFalse(d["reported_target_match"])
        self.assertEqual(self.report(filter="manual")["dialog_count"], 0)

    def test_query_reply_has_one_consistent_query(self):
        self.feed(self.envelope("query", -1, reason=7, stream_id=CAPTURE),
                  *self.request("usteer_query", 17))
        self.respond(7, seq=2, stream_id=CAPTURE)
        d = self.dialog("usteer_query")
        self.assertEqual((d["response"], d["response_status"]), ("rejected", 7))
        self.assertTrue(any(x.get("consistent_query") for x in d["sources"]))
        self.assertEqual(self.report(filter="unknown")["dialogs"][0]["response"], "query")

    def test_policy_query_competitor(self):
        self.feed(self.envelope("query", -1, reason=1, stream_id=CAPTURE, token=1), *self.request())
        self.respond(0, seq=2, token=1, stream_id=CAPTURE)
        self.assertEqual(self.dialog()["quality"], "ambiguous_response")

    def test_multiple_queries_compete(self):
        self.feed(self.envelope("query", -2, seq=1, stream_id=CAPTURE),
                  self.envelope("query", -1, seq=2, stream_id=CAPTURE), *self.request("usteer_query", 17))
        self.respond(0, seq=3, stream_id=CAPTURE)
        self.assertEqual(self.dialog("usteer_query")["quality"], "ambiguous_response")

    def test_overlapping_manual_and_automatic_requests(self):
        self.send(token=1)
        self.feed(*self.request())
        self.respond(0, token=1, stream_id=CAPTURE)
        for via in ("manual", "usteer_policy"):
            self.assertEqual(self.dialog(via)["quality"], "ambiguous_response")
        self.assertEqual(self.report()["metrics"]["acceptance"]["total"], 0)

    def test_band_zero_is_not_an_on_air_identity(self):
        self.feed(*self.request("usteer_band", 0))
        self.respond(0, token=0, stream_id=CAPTURE)
        d = self.dialog("usteer_band")
        self.assertEqual((d["send"], d["quality"], d["response"]), ("accepted", "rpc_token_zero", "unknown"))
        self.assertEqual(self.report()["metrics"]["acceptance"]["total"], 0)

    def test_overlapping_zero_rpc_token_blocks_apparent_unique_match(self):
        self.feed(*self.request(), *self.request("usteer_band", 0, EPOCH + "-2"))
        self.respond(0, token=1, stream_id=CAPTURE)
        self.assertIsNone(self.dialog()["response_status"])
        self.assertEqual(self.report()["metrics"]["acceptance"]["total"], 0)

    def test_later_zero_token_does_not_invalidate_earlier_response(self):
        self.feed(*self.request())
        self.respond(0, token=1, stream_id=CAPTURE)
        self.feed(*self.request("usteer_band", 0, EPOCH + "-2", when=2))
        self.assertEqual(self.dialog()["response"], "accepted")

    def test_remapped_radio_cannot_supply_a_response(self):
        self.feed(*self.request())
        for seq, other in enumerate((replace(AP_A, ess="different"), replace(AP_A, iface="wlan9")), 1):
            self.feed(self.envelope("response", 1, ep=other, token=1, status=0,
                                    stream_id=CAPTURE, seq=seq), ep=other)
            self.assertEqual(self.dialog()["response"], "unknown")
        self.assertEqual(self.report()["metrics"]["orphan_responses"], 2)

    def test_new_epoch_prevents_attribution(self):
        self.feed(*self.request())
        self.respond(0, token=1, stream_id="b-1234567890abcdef-3")
        self.assertEqual(self.dialog()["quality"], "ambiguous_response")
        self.assertIsNone(self.dialog()["response_status"])

    def test_other_epoch_does_not_prove_a_timeout(self):
        self.feed(*self.request(), self.envelope("query", -1, stream_id="other"))
        self.respond(1, when=4, seq=2, stream_id="other")
        self.assertEqual(self.dialog()["response"], "unknown")

    def test_mixed_request_evidence_never_pairs(self):
        start, end = self.request()
        self.feed(start, end | {"token": 7, "initiator": "usteer_query"})
        self.respond(0, token=1, stream_id=CAPTURE)
        self.assertEqual(self.dialog()["quality"], "conflict")
        self.assertEqual(self.dialog("usteer_query")["quality"], "conflict")
        self.assertIsNone(self.dialog()["response_status"])

    def test_rpc_failure_cannot_prove_success(self):
        start, end = self.request()
        self.feed(start, end | {"event_type": "failed"})
        self.respond(0, token=1, stream_id=CAPTURE)
        self.assertEqual(self.dialog()["send"], "failed")
        self.assertEqual(self.report()["metrics"]["response"]["total"], 0)

    @unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
    def test_dashboard_filter_and_zero(self):
        self.feed(*self.request("usteer_band", 0))
        html = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text()
        for via in btm.USTEER:
            self.assertIn(f'<option value="{via}">', html)
        fn = html[html.index("function renderBtmHistory"):html.index("function stationBtmHistory")]
        js = """const formatDate=String, addText=(p,t,v)=>{console.log(v);return {}};
        """ + fn + """
        renderBtmHistory(JSON.parse(require('node:fs').readFileSync(0,'utf8')),
            {replaceChildren(){}}, {replaceChildren(){}});
        """
        run = subprocess.run(["node", "-e", js], input=json.dumps(self.report()), text=True,
                             capture_output=True, check=True, timeout=5)
        self.assertIn("usteer band steering", run.stdout)
        self.assertIn("On-air token unverified", run.stdout)


class SteeringCycleTests(unittest.TestCase):
    setUp = transitions.TransitionTests.setUp
    read = transitions.TransitionTests.read
    result = transitions.TransitionTests.result
    store_btm = transitions.TransitionTests.store_btm
    cycle = transitions.TransitionTests.cycle

    def event(self, when, ap, generation, kind="associated", boot="boot"):
        from test_roam_diagnostics import CLIENT
        import roam_events as roam

        key = ap.ap, boot
        self.seqs[key] = self.seqs.get(key, 0) + 1
        at = self.now + when * US
        event = roam.Event(ap, "ap-event", kind, CLIENT, at, at, boot, self.source_stream,
                           self.seqs[key], (when + 1) * US, generation=generation,
                           authorized=True, uncertainty_us=0, ft=False)
        with monitor.database() as conn:
            roam.store(conn, [event], [])

    def observed_cycle(self, stream):
        self.source_stream = stream
        self.cycle()
        for seq, outcome in enumerate(("attempt", "accepted"), 1):
            self.store_btm(outcome, 7, transitions.A, "boot", "u-"+GEN, seq, 1, 8*US,
                           generation=GEN, initiator="usteer_policy", candidate_hex=NR)
        self.store_btm("response", 8, transitions.A, "boot", CAPTURE, 1, 1, 9*US,
                       status=0, target_bssid=transitions.B.bssid)
        return self.result(fast=0)

    def test_auto_steered_leg_not_counted_as_spontaneous(self):
        cycle = self.observed_cycle("a-" + EPOCH)
        self.assertEqual(cycle["btm"][0]["state"], "linked")
        self.assertEqual(cycle["btm"][0]["initiator"], "usteer_policy")
        self.assertEqual(cycle["exclusions"], ["btm_observed"])

    def test_link_from_other_epoch_remains_uncertain(self):
        cycle = self.observed_cycle("a-1234567890abcdef-1")
        self.assertEqual(cycle["btm"][0]["state"], "ambiguous")
        self.assertNotEqual(cycle["exclusions"], ["btm_observed"])


@unittest.skipUnless(all(shutil.which(exe) for exe in ("cc", "zstd", "tar")), "C toolchain and zstd required")
class AutomaticChain(unittest.TestCase):
    def test_native_ingress(self):
        fixture = ingress.IngressTests("test_direct_and_revoked_open_session")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        sender = Path(__file__).with_name("check-ap-auto.sh")
        frames = subprocess.run(["sh", str(sender)], capture_output=True, timeout=60)
        self.assertEqual(frames.returncode, 0, frames.stderr)
        self.assertEqual(len(frames.stdout.splitlines()), 6)
        with fixture.direct() as address, fixture.connect(address) as client:
            client.sendall(frames.stdout)
            ingress.eventually(lambda: fixture.count("btm_event") == 6)
            with monitor.database() as db:
                result = btm.read(db, "02:00:00:00:aa:01", int(time.time()*US))
                self.assertEqual(result["dialog_count"], 3)
                records = {d["initiator"]: d for d in result["dialogs"]}
                self.assertEqual(set(records), btm.USTEER)
                self.assertEqual(records["usteer_policy"]["send"], "accepted")
                self.assertEqual(records["usteer_query"]["send"], "failed")
                self.assertEqual(records["usteer_band"]["quality"], "rpc_token_zero")
                self.assertEqual(result["metrics"]["acceptance"]["total"], 0)
                for d in records.values():
                    self.assertEqual(len(d["sources"]), 2)
                    self.assertEqual(d["movement"], "unknown")
