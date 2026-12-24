"""Verify measurement coverage and retrospective evidence in station roaming diagnostics."""

from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
class MeasurementCoverageDashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        html = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text(encoding="utf-8")
        add_text = html[html.index("function addText("):html.index("function logsHash(")]
        render = html[html.index("function renderRoamDiagnostics("):html.index("function stationRoamDiagnostics(")]
        cls.script = add_text + render + r"""
            const assert = require('node:assert/strict');
            const node = tag => ({
                tag, children: [], textContent: '',
                append(child) { this.children.push(child); },
                set innerHTML(value) { assert.fail('Unexpected HTML assignment: ' + value); }
            });
            const document = {createElement: node};
            const formatDate = seconds => new Date(seconds * 1000).toISOString();
            const treeText = node => [node.textContent, ...node.children.flatMap(treeText)].join(' ');
            const thresholds = {dwell:30, measurements:4, weak_percent:75, weak_rssi:-72, weak_snr:18,
                pairs:3, pair_span:20, advantage:10, candidate_rssi:-67};
            const scope = (coverage, overrides) => ({
                site:'<img src=x>', ess:'pilot',
                sticky:{state:'coverage', rule:'weak_without_qualified_alternative',
                    alternative_reason:'insufficient_pairs', measurements:[], alternatives:[], thresholds,
                    ...(coverage === undefined ? {} : {measurement_coverage:coverage}), ...overrides},
                ping_pong:{state:'clear', rule:'cycle_threshold_not_met', cycles:[],
                    spontaneous:{fast:0, slow:0}, thresholds:{warning_window:300, warning_cycles:2, fast:30, slow:120}}
            });
            const available = {state:'available', method:'data_frame', freq:5180, phases:3,
                comparable_phases:2, qualified_phases:1, current:'insufficient_span', best_pairs:4, span_us:12750000};
            const unavailable = {state:'unavailable', method:null, freq:null, phases:null,
                comparable_phases:null, qualified_phases:null, current:'unavailable', best_pairs:null, span_us:null};
            const render = (...scopes) => {
                const output = node('output');
                renderRoamDiagnostics(scopes, output);
                return output.children;
            };
        """

    def run_javascript(self, test):
        result = subprocess.run(
            ["node", "-"], input=self.script + test, text=True, capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_retained_counts_and_current_candidate_are_shown_separately_per_scope(self):
        self.run_javascript(r"""
            const second = {...scope({...available, method:'probe_frame', freq:2412, phases:1,
                comparable_phases:0, qualified_phases:0, current:'insufficient_pairs', best_pairs:1, span_us:0}),
                site:'second', ess:'office'};
            const [heading, sticky, returns, secondHeading, secondSticky] = render(scope(available), second);
            assert.equal(heading.textContent, '<img src=x> / pilot');
            assert.equal(secondHeading.textContent, 'second / office');
            const title = sticky.children.find(child => child.textContent === 'Measurement coverage');
            assert.equal(title.tag, 'h4');
            const history = sticky.children.find(child => child.textContent.includes('retained analysis window'));
            assert.equal(history.tag, 'p');
            assert.match(history.textContent, /Data frames · 5180 MHz.*selected station series at this site and ESS/);
            assert.match(history.textContent, /2 of 3 distinct active weak phases had a comparable candidate \(66\.7%\)/);
            assert.match(history.textContent, /Of those, 1 met the signal thresholds/);
            const current = sticky.children.find(child => child.textContent.startsWith('Current phase'));
            assert.equal(current.tag, 'p');
            assert.match(current.textContent, /Comparable measurement span is too short/);
            assert.match(current.textContent, /Best pair evidence · 4 pairs \(minimum 3\) · span 12\.75 s \(minimum 20 s\)/);
            assert.doesNotMatch(treeText(sticky), /Too few comparable measurement pairs or too short/);
            assert.doesNotMatch(treeText(returns), /Measurement coverage/);
            assert.match(treeText(secondSticky), /Probe frames · 2412 MHz.*0 of 1.*\(0%\)/);
            assert.match(treeText(secondSticky), /Best pair evidence · 1 pair \(minimum 3\) · span 0\.00 s/);
        """)

    def test_legacy_unavailable_and_inactive_history_do_not_report_a_percentage(self):
        self.run_javascript(r"""
            const legacy = treeText(render(scope(undefined))[1]);
            assert.match(legacy, /Too few comparable measurement pairs or too short a measurement span/);
            assert.doesNotMatch(legacy, /Measurement coverage|Current phase/);

            const unknown = treeText(render(scope(unavailable, {state:'unknown', rule:'analysis_limit'}))[1]);
            assert.match(unknown, /Measurement coverage is unavailable.*Current phase · Comparison unavailable/);
            assert.doesNotMatch(unknown, /\(0%\)|Best pair evidence|Sticky client · Clear|of null|undefined/);

            const empty = {...unavailable, method:'iw_station', freq:5180, phases:0, comparable_phases:0,
                qualified_phases:0, current:'not_active_weak'};
            for (const state of ['no_active_weak_phase', 'available']) {
                const sticky = treeText(render(scope({...empty, state}))[1]);
                assert.match(sticky, /iw station · 5180 MHz.*no active weak phase was observed/);
                assert.match(sticky, /Current phase · No active weak phase/);
                assert.doesNotMatch(sticky, /\(0%\)|Best pair evidence|Sticky client · Clear|NaN/);
            }
        """)

    def test_current_reasons_and_optional_thresholds(self):
        self.run_javascript(r"""
            const cases = [
                ['no_candidate', 'No candidate measurements were observed'],
                ['different_method', 'Serving and candidate measurements use different methods'],
                ['missing_timing', 'Serving and candidate measurements lack comparable timing'],
                ['unusable', 'No usable candidate BSS'],
                ['high_load', 'Candidate load exceeds the threshold'],
                ['insufficient_pairs', 'Too few comparable measurement pairs'],
                ['insufficient_span', 'Comparable measurement span is too short'],
                ['stale', 'Candidate measurements are too old'],
                ['reset', 'Candidate comparison restarted after an evidence boundary'],
                ['thresholds', 'Comparable candidate measurements did not meet the signal thresholds'],
                ['qualified', 'A comparable candidate met the signal thresholds']
            ];
            for (const [current, label] of cases) {
                const sticky = treeText(render(scope({...available, current}, {alternative_reason:current}))[1]);
                assert.ok(sticky.includes('Current phase · ' + label + '.'), current);
                assert.equal(sticky.split(label).length, 2, current);
            }
            const [_, sticky] = render(scope({...available, method:'<script>', freq:'<img src=x>'},
                {thresholds:{...thresholds, pair_span:undefined}}));
            const text = treeText(sticky);
            assert.match(text, /Best pair evidence · 4 pairs \(minimum 3\) · span 12\.75 s\./);
            assert.doesNotMatch(text, /<script>|<img src=x>|undefined|NaN/);

            const none = treeText(render(scope({...available, current:'no_candidate', best_pairs:0, span_us:null}))[1]);
            assert.match(none, /No candidate measurements were observed\. 0 comparable pairs \(minimum 3\)/);
            assert.doesNotMatch(none, /Best pair evidence/);
        """)

    def test_retrospective_evidence_is_scoped_and_shows_comparable_examples(self):
        self.run_javascript(r"""
            const example = {at_us:1800000000000000, from_bssid:'<img src=x>', to_bssid:'02:00:00:00:00:02',
                weak_span_us:32500000, before_dbm:-81, after_dbm:-63, gain_db:18, method:'iw_station'};
            const history = {state:'repeated', rule:'repeated_improvement', window_s:3600, assessed:4,
                improved:3, repeated_count:2, excluded:{fast_return:1, timing:2, activity:0},
                examples:[example, {...example, method:'data_frame'}]};
            const [_, sticky, returns, secondHeading, secondSticky] = render(
                {...scope(available), sticky_history:history}, {...scope(undefined), site:'second'});
            assert.equal(sticky.children[0].textContent, 'Sticky client · Check coverage');
            const section = sticky.children.find(child => child.textContent === 'Retrospective roaming evidence');
            assert.equal(section.tag, 'h4');
            const text = treeText(sticky);
            assert.match(text, /Repeated signal improvement after weak service · Up to 60 min of retained history/);
            assert.match(text, /3 of 4 assessed switches met the improvement thresholds/);
            assert.match(text, /largest matching group has 2 switches in the same BSSID direction with the same method/);
            assert.match(text, /Exclusion reasons · Fast return or short stay \(1\) · Uncertain timing \(2\)/);
            assert.match(text, /Earlier target availability and client movement are undetermined/);
            const item = sticky.children.flatMap(child => child.children).find(child => child.textContent.includes('Weak span'));
            assert.equal(item.tag, 'li');
            assert.equal(item.textContent, '2027-01-15T08:00:00.000Z · <img src=x> → 02:00:00:00:00:02 · ' +
                'Weak span 32.50 s · -81 → -63 dBm · Gain 18 dB · iw station (approximate observation timing)');
            assert.match(text, /Gain 18 dB · Data frames/);
            assert.doesNotMatch(treeText(returns), /Retrospective roaming evidence/);
            assert.doesNotMatch(treeText(secondSticky), /Retrospective roaming evidence/);
        """)

    def test_retrospective_states_distinguish_insufficient_evidence_and_analysis_limits(self):
        self.run_javascript(r"""
            const base = {window_s:3600, assessed:0, improved:0, repeated_count:0, excluded:{gap:2}, examples:[]};
            const text = overrides => treeText(render({...scope(undefined), sticky_history:{...base, ...overrides}})[1]);
            const insufficient = text({state:'unknown', rule:'insufficient_evidence'});
            assert.match(insufficient, /Insufficient evidence to assess past switches/);
            assert.match(insufficient, /Evidence gap \(2\)/);
            assert.doesNotMatch(insufficient, /assessed switches|No qualifying signal improvement/);
            const limited = text({state:'unknown', rule:'analysis_limit'});
            assert.match(limited, /Evidence exceeds the retrospective analysis limit/);
            assert.doesNotMatch(limited, /assessed switches|Exclusion reasons|No qualifying signal improvement/);
            assert.match(text({state:'no_pattern', rule:'thresholds', assessed:2}),
                /No qualifying signal improvement.*0 of 2 assessed switches/);
            const single = text({state:'single', rule:'improved_once', assessed:2, improved:1, repeated_count:1});
            assert.match(single, /Isolated signal improvement.*1 of 2 assessed switches/);
            assert.doesNotMatch(single, /largest matching group/);
        """)


if __name__ == "__main__":
    unittest.main()
