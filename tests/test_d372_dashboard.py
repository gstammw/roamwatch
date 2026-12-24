"""Verify station measurement cache labels and their input validation."""

from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
class StationMeasurementCacheDashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        html = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text(encoding="utf-8")
        add_text = html[html.index("function addText("):html.index("function logsHash(")]
        fields = html[html.index("function stationField("):html.index("function stationBtmCapability(")]
        cls.script = add_text + fields + r"""
            const assert = require('node:assert/strict');
            const node = tag => ({
                tag, children: [], textContent: '',
                append(child) { this.children.push(child); },
                set innerHTML(value) { assert.fail('Unexpected HTML assignment: ' + value); }
            });
            const document = {createElement: node};
            const fields = node('dl');
            const field = id => {
                assert.equal(id, 'station-fields');
                return fields;
            };
            const render = details => {
                fields.children = [];
                stationMeasurementCache(details);
                const values = {};
                for (let index = 0; index < fields.children.length; index += 2) {
                    const [label, value] = fields.children.slice(index, index + 2);
                    assert.equal(label.tag, 'dt');
                    assert.equal(value.tag, 'dd');
                    values[label.textContent] = value.textContent;
                }
                return values;
            };
            const title = '802.11k measurement cache';
            const update = 'Newest cache update';
            const uncertainty = 'Cache entry uncertainty';
            const cache = {state:'present', serving:1, other_local:0, remote_hint:0, unknown:0,
                timing_uncertain:0, signal_uncertain:0, newest_ms:2345};
        """

    def run_javascript(self, test):
        result = subprocess.run(
            ["node", "-"], input=self.script + test, text=True, capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_scoped_counts_uncertainty_and_age(self):
        self.run_javascript(r"""
            assert.deepEqual(render({measurement_cache:cache}), {
                [title]:'Serving interface only · 1 entry',
                [uncertainty]:'0 timing uncertain · 0 signal uncertain',
                [update]:'2.345 s before query'
            });
            const mixed = {...cache, other_local:2, remote_hint:3, unknown:4,
                timing_uncertain:8, signal_uncertain:9};
            assert.deepEqual(render({measurement_cache:mixed}), {
                [title]:'Serving interface (1) · Other local interfaces (2) · Reported remote node hints (3) · Unmapped (4)',
                [uncertainty]:'8 timing uncertain · 9 signal uncertain',
                [update]:'2.345 s before query'
            });
            assert.equal(render({measurement_cache:{...cache, newest_ms:null}})[update], 'Age unavailable');
            assert.equal(render({measurement_cache:{...cache, newest_ms:0}})[update], '0 s before query');
            const boundary = {...cache, serving:512, signal_uncertain:512, timing_uncertain:512, newest_ms:86400000};
            assert.deepEqual(render({measurement_cache:boundary}), {
                [title]:'Serving interface only · 512 entries',
                [uncertainty]:'512 timing uncertain · 512 signal uncertain',
                [update]:'86400 s before query'
            });
            assert.equal(render({measurement_cache:{...cache, serving:0, other_local:1}})[title],
                'Serving interface (0) · Other local interfaces (1) · Reported remote node hints (0) · Unmapped (0)');
        """)

    def test_unavailable_empty_invalid_unbound_and_legacy(self):
        self.run_javascript(r"""
            for (const [state, label] of [
                ['unavailable', 'Unavailable'], ['empty', 'No cached entries'],
                ['invalid', 'Invalid cache data'], ['unbound', 'Association or interface context unavailable']
            ]) {
                assert.deepEqual(render({measurement_cache:{state}, measurement_age:4}), {[title]:label});
            }
            for (const age of [0, 4, 86400]) {
                assert.deepEqual(render({measurement_age:age}), {
                    [title]:'Scope unknown · Legacy observer',
                    [update]:age + ' s before query'
                });
            }
            for (const age of [undefined, null, false, '4', '<img src=x>', -1, 0.1, 86401]) {
                assert.deepEqual(render({measurement_age:age}), {[title]:'Unavailable'});
            }
        """)

    def test_malformed_cache_uses_fixed_text_and_ignores_legacy_age(self):
        self.run_javascript(r"""
            const {newest_ms, ...missingAge} = cache;
            for (const malformed of [
                null, undefined, [], false, {},
                {state:'constructor'}, {state:'<img src=x>'}, {state:{toString:null}},
                missingAge, {...cache, newest_ms:'2345'}, {...cache, newest_ms:86400001},
                {...cache, newest_ms:-1}, {...cache, newest_ms:0.2},
                {...cache, serving:0}, {...cache, serving:513}, {...cache, serving:-1}, {...cache, serving:'1'},
                {...cache, serving:true}, {...cache, serving:0.5}, {...cache, serving:{toString:null}},
                {...cache, serving:512, unknown:1}, {...cache, timing_uncertain:2},
                {...cache, remote_hint:'<img src=x>'}, {...cache, bssid:'<img src=x>'}
            ]) {
                assert.deepEqual(render({measurement_cache:malformed, measurement_age:4}), {[title]:'Invalid cache data'});
            }
        """)


if __name__ == "__main__":
    unittest.main()
