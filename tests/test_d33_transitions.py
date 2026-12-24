"""BTM evidence for individual movements in an observed A-B-A cycle."""
from dataclasses import replace
import unittest
from unittest.mock import patch

import roam_diagnostics as diag

import btm_dialogs as btm
import monitor
import test_roam_diagnostics as fixtures
from test_roam_diagnostics import A, B, CLIENT, S


C = replace(B, ap="fixture-c", bssid="02:00:00:00:00:03")
D = replace(B, ap="fixture-d", bssid="02:00:00:00:00:04")


class TransitionTests(unittest.TestCase):
    setUp = fixtures.DiagnosticsTests.setUp
    event = fixtures.DiagnosticsTests.event
    cycle = fixtures.DiagnosticsTests.cycle
    read = fixtures.DiagnosticsTests.read

    def store_btm(self, kind, when, source, boot, stream, seq, token, mono, **extra):
        sent = self.now + when * S
        payload = dict(version=1, kind="btm_event", bss=source.iface, bssid=source.bssid,
                       mac=CLIENT, boot_id=boot, stream_id=stream, seq=seq, token=token,
                       sent_us=sent, monotonic_us=mono, uncertainty_us=0, event_type=kind)
        event = btm.structured(payload | extra, source, sent)
        self.assertIsNotNone(event)
        with monitor.database() as conn:
            btm.refresh(conn, btm.store(conn, [event]))

    def request(self, when=7, source=A, target=B, *, boot="boot", generation="request-1",
                token=17, seq=1, outcome="accepted", status=0, reported=None, mono=None,
                response_stream="capture"):
        at = (when + 1) * S if mono is None else mono
        stream = "manual-" + generation
        fields = dict(generation=generation, initiator="manual", target_bssid=target.bssid)
        self.store_btm("attempt", when, source, boot, stream, 1, token, at, **fields)
        if outcome is not None:
            self.store_btm(outcome, when, source, boot, stream, 2, token, at, **fields)
        if status is not None:
            response = {"status": status}
            if reported is not None:
                response["target_bssid"] = reported.bssid
            self.store_btm("response", when + 1, source, boot, response_stream, seq, token, at + S,
                           **response)

    def result(self, fast):
        finding = self.read(40)["scopes"][0]["ping_pong"]
        self.assertEqual(finding["spontaneous"], {"fast": fast, "slow": 0})
        self.assertEqual(len(finding["cycles"]), 1)
        cycle = finding["cycles"][0]
        self.assertEqual(cycle["bssids"], [A.bssid, B.bssid, A.bssid])
        self.assertEqual(len(cycle["btm"]), 2)
        return cycle

    def assert_btm(self, entry, state, requested=None, reported=None, authorized=None, status=None):
        expected = dict(
            state=state, requested_target=requested, reported_target=reported,
            authorized_target=authorized, status=status)
        self.assertEqual({key: entry[key] for key in expected}, expected)

    def test_links_both_directions_in_movement_order(self):
        self.cycle()
        self.request(reported=B)
        self.request(37, B, A, generation="request-2", reported=A)
        cycle = self.result(fast=0)
        self.assertEqual(cycle["exclusions"], ["manual_btm"])
        self.assert_btm(cycle["btm"][0], "linked", B.bssid, B.bssid, B.bssid, 0)
        self.assert_btm(cycle["btm"][1], "linked", A.bssid, A.bssid, A.bssid, 0)

    def test_rejected_return_records_independent_movement(self):
        self.cycle()
        self.request(37, B, A, status=7)
        cycle = self.result(fast=1)
        self.assertEqual(cycle["exclusions"], [])
        self.assert_btm(cycle["btm"][0], "none", authorized=B.bssid)
        self.assert_btm(cycle["btm"][1], "rejected", A.bssid, None, A.bssid, 7)

    def test_requested_reported_and_authorized_targets_are_preserved(self):
        self.cycle()
        self.request(target=C, reported=D)
        cycle = self.result(fast=0)
        first, second = cycle["btm"]
        self.assertEqual(cycle["exclusions"], ["manual_btm"])
        self.assert_btm(first, "linked", C.bssid, D.bssid, B.bssid, 0)
        self.assert_btm(second, "none", authorized=A.bssid)

    def test_failed_local_send_excludes_cycle_with_explicit_state(self):
        self.cycle()
        self.request(outcome="failed", status=None)
        cycle = self.result(fast=0)
        self.assertEqual(cycle["exclusions"], ["btm_failed"])
        self.assert_btm(cycle["btm"][0], "failed", B.bssid, authorized=B.bssid)
        self.assert_btm(cycle["btm"][1], "none", authorized=A.bssid)

    def test_accepted_send_without_response_excludes_cycle_as_ambiguous(self):
        self.cycle()
        self.request(status=None)
        cycle = self.result(fast=0)
        self.assertEqual(cycle["exclusions"], ["btm_ambiguous"])
        first, second = cycle["btm"]
        self.assert_btm(first, "ambiguous", B.bssid, authorized=B.bssid)
        self.assert_btm(second, "none", authorized=A.bssid)

    def test_orphan_response_in_source_association_excludes_cycle_as_ambiguous(self):
        self.cycle()
        self.store_btm("response", 8, A, "boot", "capture", 1, 17, 9 * S,
                       status=0, target_bssid=B.bssid)
        cycle = self.result(fast=0)
        self.assertEqual(cycle["exclusions"], ["btm_ambiguous"])
        self.assert_btm(cycle["btm"][0], "ambiguous", authorized=B.bssid)
        self.assert_btm(cycle["btm"][1], "none", authorized=A.bssid)

    def test_competing_requests_are_ambiguous_even_with_unique_responses(self):
        self.cycle()
        self.request(6, reported=B)
        self.request(7, target=C, generation="request-2", token=18, seq=2, reported=C)
        cycle = self.result(fast=0)
        self.assertEqual(cycle["exclusions"], ["btm_ambiguous"])
        self.assert_btm(cycle["btm"][0], "ambiguous", authorized=B.bssid)
        self.assert_btm(cycle["btm"][1], "none", authorized=A.bssid)

    def test_request_from_another_interface_does_not_compete_with_current_link(self):
        self.cycle()
        self.request(reported=B)
        self.request(source=replace(A, iface="wlan1"), generation="request-2", token=18,
                     reported=B, response_stream="capture-wlan1")
        cycle = self.result(fast=0)
        self.assertEqual(cycle["exclusions"], ["manual_btm"])
        self.assert_btm(cycle["btm"][0], "linked", B.bssid, B.bssid, B.bssid, 0)
        self.assert_btm(cycle["btm"][1], "none", authorized=A.bssid)

    def assert_request_ignored(self, **fields):
        self.cycle()
        self.request(reported=B, **fields)
        cycle = self.result(fast=1)
        self.assertEqual(cycle["exclusions"], [])
        self.assert_btm(cycle["btm"][0], "none", authorized=B.bssid)
        self.assert_btm(cycle["btm"][1], "none", authorized=A.bssid)

    def test_source_boot_must_match(self):
        self.assert_request_ignored(boot="other-boot")

    def test_source_ap_must_match(self):
        self.assert_request_ignored(source=replace(A, ap="other-ap"))

    def test_source_interface_must_match(self):
        self.assert_request_ignored(source=replace(A, iface="wlan1"))

    def test_source_bssid_must_match(self):
        self.assert_request_ignored(source=replace(A, bssid=C.bssid))

    def test_request_before_association_uses_monotonic_time(self):
        self.assert_request_ignored(mono=0)

    def test_request_after_departure_uses_monotonic_time(self):
        self.assert_request_ignored(mono=11 * S)

    def test_late_response_revises_uncertain_steering(self):
        self.cycle()
        self.request(status=None)
        before = self.read(40)["scopes"][0]["ping_pong"]
        self.assertEqual(before["uncertain_steering_cycles"], 1)
        self.store_btm("response", 8, A, "boot", "capture", 1, 17, 9 * S,
                       status=0, target_bssid=B.bssid)
        after = self.read(40)["scopes"][0]["ping_pong"]
        self.assertEqual(after["uncertain_steering_cycles"], 0)
        self.assertEqual(after["cycles"][0]["btm"][0]["state"], "linked")

    def test_request_overflow_does_not_discard_signal_result(self):
        self.cycle()
        self.request()
        self.request(37, B, A, generation="request-2")
        with patch.object(diag, "EVIDENCE_LIMIT", 4):
            item = self.read(40)["scopes"][0]
        self.assertEqual(item["ping_pong"]["rule"], "analysis_limit")
        self.assertEqual(item["sticky"]["quality"], "partial_capture")
