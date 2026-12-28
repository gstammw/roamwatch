"""Read-only inventory rendering; no new action or HTML injection."""
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
class InventoryDashboardTests(unittest.TestCase):
    def test_inventory_rendering_and_unknown_states(self):
        html = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text()
        script = html[html.index("function showSystemInventory("):html.index("function showTopology(")]
        fixture = r"""
const assert = require('node:assert/strict');
function addText(parent, tag, value, cls) {
    const node = {tag, value, cls, children:[]};
    parent.children.push(node);
    return node;
}
const formatDate = value => String(value);
function render(inventory, ips) {
    const root = {children:[]};
    showSystemInventory(root, inventory, ips);
    return JSON.stringify(root);
}
assert.match(render(undefined, []), /Not reported/);
assert.match(render(undefined, ['a','b']), /Ambiguous AP identity/);
const report = {release:'25.12.6', model:'Fixture <AP>', uptime:0, received:1, trust:'mtls', fresh:true};
const current = render(report, ['a']);
assert.match(current, /OpenWrt 25\.12\.6/);
assert.match(current, /Fixture <AP>/);
assert.match(current, /0d 0h 0m/);
assert.match(current, /Authenticated AP report/);
assert.doesNotMatch(current, /Stale/);
assert.match(render({...report, fresh:false, trust:'unverified'}, ['a']), /Stale/);
assert.match(render({...report, fresh:false, trust:'unverified'}, ['a']), /Unverified report/);
"""
        self.assertNotIn("innerHTML", script)
        result = subprocess.run(["node", "-"], input=script + fixture, text=True,
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
