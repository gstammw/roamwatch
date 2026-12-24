"""Verify how station details show BSS transition capability observations."""

from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
class StationBtmCapabilityDashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        html = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text(encoding="utf-8")
        add_text = html[html.index("function addText("):html.index("function logsHash(")]
        fields = html[html.index("function stationField("):html.index("async function submitStationJob(")]
        dialog = html[html.index("async function showStationDetails("):html.index("async function get(path)")]
        cls.script = add_text + fields + dialog + r"""
            const assert = require('node:assert/strict');
            const makeNode = tag => ({
                tag, children: [], textContent: '', value: '',
                append(child) { this.children.push(child); },
                replaceChildren(...children) {
                    this.children = children;
                    this.value = children[0]?.value ?? '';
                },
                showModal() { this.open = true; },
                focus() {},
                set innerHTML(value) { assert.fail('Unexpected HTML assignment: ' + value); }
            });
            const document = {createElement: makeNode};
            const nodes = new Map();
            const field = id => {
                if (!nodes.has(id)) nodes.set(id, makeNode(id));
                return nodes.get(id);
            };
            class Option {
                constructor(label, value) { Object.assign(this, {label, value}); }
            }
            const station = {mac:'02:00:00:00:00:01', observer_node:'ap1'};
            const infoUrl = '/api/station-details?mac=02%3A00%3A00%3A00%3A00%3A01&node=ap1';
            const statusUrl = '/api/station-details?id=fixture';
            const band = () => '5 GHz';
            const stationBtmHistory = () => {};
            const stationRoamDiagnostics = () => {};
            const setTimeout = callback => queueMicrotask(callback);
            let stationRequest = 0;
            let info, response, jobs;
            async function get(url) {
                assert.ok(url === infoUrl || url === statusUrl, url);
                return url === infoUrl ? info : {details:response};
            }
            async function submitStationJob(payload) {
                jobs.push(payload);
                return statusUrl;
            }
            async function openStation(details, {roamOnly = false, client = station, ...overrides} = {}) {
                nodes.clear();
                info = {can_query:true, can_steer:true, candidates:[{node:'ap2', eligible:true}], ...overrides};
                response = details;
                jobs = [];
                const reading = showStationDetails(client, {roamOnly});
                const send = field('roam-send');
                assert.equal(send.disabled, true);
                await reading;
                assert.equal(send.disabled, true);
                const select = field('roam-target');
                select.value = 'ap2';
                select.onchange();
                const stationFields = field('station-fields').children;
                const values = Object.fromEntries(stationFields.reduce((pairs, child, index) => {
                    if (child.tag === 'dt') pairs.push([child.textContent, stationFields[index + 1].textContent]);
                    return pairs;
                }, []));
                return {send, values, candidates:field('roam-candidates').textContent,
                    state:field('station-state').textContent};
            }
        """

    def run_javascript(self, test):
        result = subprocess.run(
            ["node", "-"],
            input=self.script + "\n(async () => {\n" + test +
            "\n})().catch(error => { console.error(error); process.exitCode = 1; });",
            text=True,
            capture_output=True,
            timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_station_observations_and_cached_response_are_independent(self):
        self.run_javascript(r"""
            const cases = [
                ['advertised', false, 'different', true, 'Advertised', 'Clear', 'Sources differ', null],
                ['not_advertised', true, 'different', false, 'Not advertised', 'Set', 'Sources differ', /did not advertise/],
                ['not_advertised', false, 'agree', false, 'Not advertised', 'Clear', 'Sources agree', /did not advertise/],
                ['advertised', null, 'unknown', true, 'Advertised', 'Unknown', 'Comparison unavailable', null],
                ['short', true, 'unknown', undefined, /Unknown.*too short/, 'Set', 'Comparison unavailable', /incomplete/],
                ['invalid', false, 'unknown', undefined, /Unknown.*invalid/, 'Clear', 'Comparison unavailable', /invalid/],
                ['not_associated', true, 'unknown', undefined, /Unknown.*No station association/, 'Set',
                    'Comparison unavailable', /did not report an association/],
                ['missing', false, 'unknown', undefined, /Unknown.*field is missing/, 'Clear', 'Comparison unavailable', null]
            ];
            for (const [hostapd, usteer, comparison, btm, hostapdValue, usteerValue, comparisonValue, block] of cases) {
                const details = {
                    ...(btm === undefined ? {} : {btm}),
                    btm_capability:{hostapd, usteer, comparison},
                    btm_cache:{state:'compatible', age_ms:2345, code:0}
                };
                const {send, values, candidates} = await openStation(details);
                const hostapdLabel = values['802.11v BSS transition (hostapd)'];
                if (typeof hostapdValue === 'string') assert.equal(hostapdLabel, hostapdValue);
                else assert.match(hostapdLabel, hostapdValue);
                assert.equal(values['802.11v capability flag (usteer)'], usteerValue);
                assert.equal(values['802.11v capability comparison'], comparisonValue);
                assert.match(values['802.11v cached response'], /Status code 0.*2\.345 s.*Fits the reported association timing/);
                assert.equal(send.disabled, Boolean(block), hostapd);
                if (block) {
                    assert.match(candidates, block);
                    await send.onclick();
                    assert.equal(jobs.length, 1, hostapd);
                }
            }
        """)

    def test_legacy_observers_and_existing_action_guards(self):
        self.run_javascript(r"""
            const legacy = await openStation({btm:false, btm_response:{code:7, age:5}});
            assert.match(legacy.values['802.11v BSS transition (hostapd)'], /Unknown.*Legacy observer/);
            assert.equal(legacy.values['802.11v capability flag (usteer)'], 'Unknown');
            assert.equal(legacy.values['802.11v capability comparison'], 'Comparison unavailable');
            assert.match(legacy.values['802.11v cached response'], /Status code 7.*Cache timing unavailable/);
            assert.match(legacy.candidates, /did not confirm/);
            assert.doesNotMatch(legacy.candidates, /did not advertise/);
            assert.equal(legacy.send.disabled, true);
            await legacy.send.onclick();
            assert.equal(jobs.length, 1);

            assert.equal((await openStation({btm:true})).send.disabled, false);
            assert.equal((await openStation({btm:true}, {can_steer:false})).send.disabled, true);
            assert.equal((await openStation({btm:true}, {client:{...station, ambiguous:true}})).send.disabled, true);
            assert.equal((await openStation({btm:false, btm_capability:{hostapd:'missing'}})).send.disabled, true);

            const missing = await openStation({btm_capability:{hostapd:'missing', usteer:true, comparison:'unknown'}},
                {roamOnly:true});
            assert.equal(missing.send.disabled, false);
            assert.match(missing.state, /The AP will check 802\.11v support before sending/);
            const refreshing = field('roam-refresh').onclick();
            assert.equal(missing.send.disabled, true);
            await refreshing;
            assert.equal(missing.send.disabled, false);

            const short = await openStation({btm_capability:{hostapd:'short', usteer:true, comparison:'unknown'}},
                {roamOnly:true});
            assert.equal(short.send.disabled, true);
            assert.match(short.candidates, /incomplete/);
            assert.equal(short.state, '');
        """)


if __name__ == "__main__":
    unittest.main()
