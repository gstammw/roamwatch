"""Cross-language contract: original blobmsg values -> AP encoder -> mTLS -> SQLite and API."""
import json
from pathlib import Path
import shutil
import subprocess
import time
import unittest

import test_ap_ingress as ingress_tests
import btm_dialogs
import monitor


@unittest.skipUnless(all(shutil.which(exe) for exe in ("cc", "zstd", "tar")), "C toolchain and zstd required")
class EventChain(unittest.TestCase):
    def test_native_ingress(self):
        fixture = ingress_tests.IngressTests("test_direct_and_revoked_open_session")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        sender = Path(__file__).with_name("check-ap-events.sh")
        frames = subprocess.run(["sh", str(sender)], capture_output=True, timeout=40)
        self.assertEqual(frames.returncode, 0, frames.stderr)
        self.assertEqual(len(frames.stdout.splitlines()), 11)
        with fixture.direct() as address, fixture.connect(address) as client:
            client.sendall(frames.stdout)
            ingress_tests.eventually(lambda: fixture.count("btm_event") == 7 and fixture.count("roam_event") == 4)
            with monitor.database() as db:
                responses = db.execute("SELECT token, status, delay FROM btm_event WHERE kind='response' ORDER BY token")
                self.assertEqual([tuple(row) for row in responses], [(n,n,n) for n in (0,1,7,255)])
                self.assertEqual(db.execute("SELECT count(*) FROM roam_association WHERE generation_quality='ap_confirmed'").fetchone()[0], 2)
                result = btm_dialogs.read(db, "02:00:00:00:aa:01", int(time.time()*1e6))
                self.assertEqual(result["metrics"]["orphan_responses"], 4)
                manual = [d for d in result["dialogs"] if d["initiator"]=="manual"]
                self.assertEqual(len(manual), 1)
                self.assertEqual(manual[0]["send"], "accepted")
                self.assertEqual(manual[0]["response"], "unknown")
                self.assertEqual(len(manual[0]["sources"]), 2)
                self.assertEqual(manual[0]["candidates"][0]["preference"], 254)
                json.dumps(result, allow_nan=False)
