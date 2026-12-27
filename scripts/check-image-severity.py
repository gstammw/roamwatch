import hashlib
import json
import os
from collections import Counter
from pathlib import Path

report = json.loads(Path('grype-results.json').read_text())
image_id = Path('image-id.txt').read_text().strip()
# A containerd-backed image store can use the manifest digest
# as Docker's image ID. Grype reports the config digest separately.
target = report['source']['target']
digests = {target['imageID'], target.get('manifestDigest')}
digests.update(ref.rsplit('@', 1)[-1] for ref in target.get('repoDigests', []))
if image_id not in digests or not isinstance(report['matches'], list):
    raise SystemExit('Scan does not describe the built image')
# Require the immutable manifest digest AND its bound config ID.
manifest_digest = Path('manifest-digest.txt').read_text().strip()
image_ref = Path('image-ref.txt').read_text().strip()
manifest_bytes = Path('staged-manifest.json').read_bytes()
config_bytes = Path('staged-config.json').read_bytes()
def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()
if (digest(manifest_bytes) != manifest_digest
        or json.loads(manifest_bytes)['config']['digest'] != image_id
        or digest(config_bytes) != image_id
        or not image_ref.endswith('@' + manifest_digest)
        or target['imageID'] != image_id
        or manifest_digest not in digests):
    raise SystemExit('Scan is not linked to the exact staged OCI manifest and config')
config = json.loads(config_bytes)
if Path('platform.txt').read_text().strip() != config['os'] + '/' + config['architecture']:
    raise SystemExit('Staged platform evidence mismatch')
print('Verified staged OCI manifest:', manifest_digest)
matches = report['matches']
counts = Counter(match['vulnerability']['severity'].lower() for match in matches)
print('Severity counts:', dict(sorted(counts.items())))

# Keep the raw artifact. These exceptions are limited to the exact
# Alpine package revisions reviewed in docs/image-cve-triage.md.
reviewed = {
    ('CVE-2026-119586', 'sqlite-libs', '3.54.1-r0'): 'SQLite CLI absent (verified during build)',
    **{
        ('CVE-2026-38754', name, '1.38.0-r9'): 'Fix included in Alpine BusyBox package'
        for name in ('busybox', 'busybox-binsh', 'ssl_client')
    },
}
distro = report.get('distro', {})
alpine_trial = distro.get('name') == 'alpine' and distro.get('version', '').split('.')[:2] == ['3', '25']
reviewed_rows = set()
blocking_rows = set()
for match in matches:
    vulnerability, package = match['vulnerability'], match['artifact']
    severity = vulnerability['severity'].lower()
    if severity not in ('high', 'critical'):
        continue
    key = (vulnerability['id'], package['name'], package['version'])
    if alpine_trial and package['type'] == 'apk' and vulnerability['namespace'] == 'nvd:cpe' and severity == 'high':
        reason = reviewed.get(key)
        if reason:
            reviewed_rows.add((*key, reason))
            continue
    blocking_rows.add((*key, severity))

with Path(os.environ['GITHUB_STEP_SUMMARY']).open('a') as summary:
    summary.write('## Image vulnerability review\n\n')
    summary.write('The raw Grype report is available in the workflow artifacts.\n\n')
    for title, rows in (('Documented exceptions', reviewed_rows), ('Release blockers', blocking_rows)):
        summary.write(f'### {title}\n\n')
        for cve, name, version, status in sorted(rows):
            summary.write(f'- `{cve}` · `{name}` `{version}` · {status}\n')
        if not rows:
            summary.write('None.\n')
        summary.write('\n')
raise SystemExit(int(bool(blocking_rows)))
