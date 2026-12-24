"""Verify the station roaming diagnostics shown by the dashboard."""
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
class RoamingDashboardTests(unittest.TestCase):
    def test_quality_timing_and_btm_are_explained_per_result(self):
        html = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text(encoding="utf-8")
        add_text = html[html.index("function addText("):html.index("function logsHash(")]
        section = html[html.index("function renderRoamDiagnostics("):html.index("async function showStationDetails(")]
        script = """
            const assert = require('node:assert/strict');
            const node = tag => ({
                tag, children: [], textContent: '',
                append(child) { this.children.push(child); },
                replaceChildren() { this.children = []; },
                set innerHTML(value) { assert.fail('Unexpected HTML assignment: ' + value); }
            });
            const document = {createElement: node};
            const fields = Object.fromEntries(['diagnostic-history', 'diagnostic-state', 'diagnostic-results']
                .map(id => [id, node(id)]));
            const field = id => fields[id];
            const formatDate = String;
            let result;
            async function get(url) {
                assert.equal(url, '/api/roam-diagnostics?mac=fixture');
                return result;
            }
            const treeText = node => [node.textContent, ...node.children.flatMap(treeText)];
        """ + add_text + section + r"""
            (async () => {
                stationRoamDiagnostics('fixture', () => true, false);
                const panel = field('diagnostic-history');
                const state = field('diagnostic-state');
                const output = field('diagnostic-results');
                panel.open = true;
                const a = '02:00:00:00:00:01', b = '02:00:00:00:00:02', c = '02:00:00:00:00:03';
                const scope = {
                    site: '<img src=x>', ess: 'pilot',
                    sticky: {
                        state:'coverage', rule:'weak_without_qualified_alternative', quality:'partial_capture',
                        alternative_reason:'different_method', measurements:[], alternatives:[],
                        thresholds:{dwell:30, measurements:4, weak_percent:75, weak_rssi:-72, weak_snr:18,
                            pairs:3, pair_span:20, advantage:10, candidate_rssi:-67}
                    },
                    ping_pong: {
                        state:'unknown', rule:'analysis_limit', quality:'incomplete_history',
                        cycles:[], spontaneous:{fast:0, slow:0},
                        thresholds:{warning_window:300, warning_cycles:2, fast:30, slow:120}
                    }
                };
                result = {quality:'incomplete_history', scopes:[scope]};
                await panel.ontoggle();
                assert.match(state.textContent, /Some detector histories are incomplete/);
                assert.equal(output.children[0].textContent, '<img src=x> / pilot');
                const sticky = treeText(output.children[1]).join(' ');
                const overflow = treeText(output.children[2]).join(' ');
                assert.match(sticky, /Capture may be incomplete.*different methods/);
                assert.match(overflow, /History is incomplete.*analysis limit.*Return count unavailable/);
                assert.doesNotMatch(overflow, /0 fast/);

                const base = {
                    at_us:100000000, bssids:[a,b,a], clock:'wall_clock', ft:[true,null], same_ap:false,
                    bands:['5 GHz','5 GHz',null,null], signal_change_db:[null,null],
                    measurements:[null,null,null,null], exclusions:['time_uncertainty'], kind:'unknown'
                };
                const entry = (state, fields) => ({
                    state, requested_target:null, reported_target:null, authorized_target:null, status:null, ...fields
                });
                scope.ping_pong = {
                    ...scope.ping_pong, quality:'partial_capture', state:'clear', rule:'cycle_threshold_not_met',
                    spontaneous:{fast:0, slow:1}, uncertain_steering_cycles:1, cycles:[
                        {...base, dwell_us:null, uncertainty_us:null,
                            btm:[entry('none'), entry('ambiguous')]},
                        {...base, dwell_us:30000000, uncertainty_us:2000,
                            btm:[entry('rejected', {requested_target:c, authorized_target:b, status:7}), entry('failed')]},
                        {...base, kind:'slow', dwell_us:31000000, uncertainty_us:2000, exclusions:[],
                            btm:[entry('linked', {requested_target:c, reported_target:'<img src=x>',
                                authorized_target:b, status:0}), entry('none')]},
                        {...base, kind:'slow', dwell_us:31000000, uncertainty_us:0, same_ap:true, exclusions:[]}
                    ]
                };
                result.quality = 'partial_capture';
                await panel.ontoggle();
                const returns = treeText(output.children[2]).join(' ');
                assert.match(returns, /0 fast and 1 slow returns without observed steering/);
                assert.match(returns, /Returns with uncertain steering in this window 1/);
                assert.match(returns, /Time class unknown.*No usable clock error bound/);
                assert.match(returns, /Time on B 29\.998 s to 30\.002 s · Plausible interval crosses a timing boundary/);
                assert.match(returns, /slow · 31\.00 s/);
                assert.match(returns, /· Same AP/);
                assert.ok(returns.includes(a + ' → ' + b + ' · No BTM steering observed'));
                assert.ok(returns.includes(b + ' → ' + a + ' · BTM relationship unclear'));
                assert.ok(returns.includes(a + ' → ' + b + ' · Client rejected request · Requested target ' + c +
                    ' · Reported target unknown · Authorized target ' + b + ' · Client status 7'));
                assert.ok(returns.includes(b + ' → ' + a + ' · Local BTM request failed'));
                assert.ok(returns.includes(a + ' → ' + b + ' · Accepted request linked to authorization · Requested target ' +
                    c + ' · Reported target <img src=x> · Authorized target ' + b + ' · Client status 0'));
                assert.doesNotMatch(returns, /spontaneous|undefined/);

                const leg = scope.ping_pong.cycles[0];
                leg.measurement_states = ['unbounded_time', 'outside_bounds', 'no_sample', 'matched'];
                leg.measurements[3] = {observed_us:100000000, bssid:a, iface:'wlan1', signal:-62, method:'data_frame'};
                await panel.ontoggle();
                const samples = treeText(output.children[2]).join(' ');
                assert.match(samples, /Before departure from A · Clock error bound missing/);
                assert.match(samples, /After arrival on B · Sample outside confirmed time bounds/);
                assert.match(samples, /Before departure from B · No matching radio sample/);
                assert.match(samples, /After return on A .*wlan1 · -62 dBm/);

                scope.sticky = {...scope.sticky, state:'unknown', rule:'analysis_limit', quality:'incomplete_history'};
                result.quality = 'incomplete_history';
                await panel.ontoggle();
                assert.match(treeText(output.children[1]).join(' '), /History is incomplete.*analysis limit/);
                assert.match(treeText(output.children[2]).join(' '), /1 slow returns without observed steering/);

                result = {quality:'incomplete_history', scopes:[]};
                await panel.ontoggle();
                assert.equal(output.children.length, 0);
                assert.match(state.textContent, /Evidence exceeds the analysis limit/);
            })().catch(error => { console.error(error); process.exitCode = 1; });
        """
        subprocess.run(["node", "-e", script], check=True, timeout=5)


if __name__ == "__main__":
    unittest.main()
