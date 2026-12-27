#!/usr/bin/env python3
"""Promote a tested Guardian STABLE digest (x.y.z) once every evidence gate passed; never build or relabel images.

Same trust model as prerelease.py (runs from the dispatched main snapshot, fixed failure text, no writes before all
gates), plus: hosted two-node lab evidence for the exact digest in both distro combinations. The owner's approval
is the required-reviewer click on the protected GitHub environment `stable-release`; the script verifies it positively
(an `approved` entry of this run, by the owner, for that environment) before the first write. Disabling the
administrator bypass of the environment is an operator setting this repository cannot change itself."""
import json
import os
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prerelease  # noqa: E402
from prerelease import Rejected, require, command, api, inspect, IMAGE, REPO  # noqa: E402

LAB_REQUIRED = ('preflight_capacity_kvm', 'cloud_image_checksums', 'independent_clusters', 'module_digest_runtime_readback',
                'private_ca_verified_https', 'hub_member_enrollment', 'member_to_hub_sync_and_drop', 'hub_to_member_sync_and_drop',
                'absolute_ttl', 'no_echo', 'allowlist_negative_control', 'ssh_bruteforce_detection', 'http_scan_detection',
                'engine_restart_event_replay', 'hub_unreachable_local_protection', 'reconnect_convergence_ban_unban',
                'member_guest_reboot', 'hub_guest_reboot', 'native_ns8_backup_restore', 'restore_new_epoch_tombstone_reconverge',
                'fresh_observer_no_resurrection', 'management_source_unaffected', 'owned_cleanup')
LAB_FEED = ('feed_policy_enforcement', 'feed_kernel_rebuild', 'feed_native_backup_restore', 'feed_absolute_expiry',
            'feed_resource_100k', 'feed_downgrade_rollforward')
COMBINATIONS = {'debian13/rocky9', 'rocky9/debian13'}
LIMIT_ROWS = ('5', '8', '9')      # stable-criteria.md rows whose status text must appear verbatim in the notes


def validate_stable_inputs(run_id, sha, digest, version, lab_runs):
    number = r'(?:0|[1-9][0-9]*)'
    for value, pattern in ((run_id, r'[1-9][0-9]*'), (sha, r'[a-f0-9]{40}'), (digest, r'sha256:[a-f0-9]{64}'),
                           (version, rf'{number}\.{number}\.{number}')):
        require(re.fullmatch(pattern, value), 'Invalid stable input')
    runs = lab_runs.split(',')
    require(2 <= len(runs) <= 4 and len(set(runs)) == len(runs) and all(re.fullmatch(r'[1-9][0-9]*', r) for r in runs),
            'Invalid lab run list')


def check_lab_evidence(runs, digest, sha, version):
    """runs: [{'run': id, 'result': result.json}] -> summary. Fails closed on anything missing."""
    combos, disk = set(), False
    for entry in runs:
        result = entry['result']
        require(result.get('schema') == 'guardian-two-node-lab/1' and result.get('overall') == 'pass' and result.get('real_ns8') is True,
                'Lab result is not a passed real-NS8 run')
        counts = result.get('counts', {})
        require(counts.get('fail') == 0 and all(c.get('status') == 'pass' for c in result.get('cases', []) if c.get('required'))
                and all(c.get('status') != 'fail' for c in result.get('cases', [])),
                'Lab result has failed or unexecuted required cases')   # optional cases that were not requested stay not_run
        source = result.get('source', {})
        require(source.get('module_digest') == digest and source.get('module_source_sha') == sha
                and source.get('module_version') == version, 'Lab ran a different module than the promoted digest')
        cases = {c.get('id'): c for c in result.get('cases', [])}
        for case_id in LAB_REQUIRED + LAB_FEED:
            require(cases.get(case_id, {}).get('status') == 'pass' and cases[case_id].get('required') is True,
                    'Required lab case missing or not passed')
        disk = disk or cases.get('hub_disk_snapshot_rollback', {}).get('status') == 'pass'
        env = result.get('environment', {})
        combos.add('%s/%s' % (env.get('hub_distro'), env.get('member_distro')))
    require(COMBINATIONS <= combos, 'Both hub/member distro combinations need a passed lab run')
    require(disk, 'No passed hub disk snapshot rollback case')
    return {'combinations': sorted(combos), 'runs': [e['run'] for e in runs]}


def fetch_lab_runs(run_ids):
    out = []
    for number in run_ids:
        meta = api('/actions/runs/' + number)
        expected = dict(id=int(number), name='Guardian two-node lab', path='.github/workflows/two-node-lab.yml', head_branch='main',
                        event='workflow_dispatch', status='completed', conclusion='success')
        require(all(meta.get(k) == v for k, v in expected.items()) and meta.get('repository', {}).get('full_name') == REPO,
                'Lab run identity or result mismatch')
        with tempfile.TemporaryDirectory(prefix='guardian-lab-') as target:
            command(['gh', 'run', 'download', number, '-R', REPO, '-p', 'two-node-lab-%s-*' % number, '-D', target])
            files = list(Path(target).rglob('result.json'))
            require(len(files) == 1, 'Lab artifact missing or ambiguous (retention is 14 days)')
            out.append({'run': int(number), 'result': json.loads(files[0].read_text())})
    return out


def release_notes(run_id, sha, digest, version, lab_runs, criteria_text):
    rows = {}
    for line in criteria_text.splitlines():
        cells = [c.strip() for c in line.strip().strip('|').split('|')]
        if len(cells) >= 4 and cells[0] in LIMIT_ROWS:
            rows[cells[0]] = cells[3]
    require(set(rows) == set(LIMIT_ROWS), 'Stable criteria rows needed for the release notes are missing')
    module = IMAGE + '@' + digest
    labs = '\n'.join('- https://github.com/%s/actions/runs/%s' % (REPO, n) for n in lab_runs)
    limits = '\n'.join('- criterion %s: %s' % (n, rows[n]) for n in LIMIT_ROWS)
    return f'''# Guardian {version}

Source SHA: `{sha}`
Immutable module: `{module}`
Validation: https://github.com/{REPO}/actions/runs/{run_id}
The same tested manifest is promoted without rebuild or relabeling.

## Evidence (exact digest above)
Hosted two-node NS8 lab runs (both hub/member distro combinations, feed lifecycle, native restore, disk rollback):
{labs}

## Known limitations (verbatim from docs/stable-criteria.md)
{limits}
- No application adapter is included: the event interface and SDK ship, log-based protection stays the default.
- Consumer ACK is at-least-once inside a 120 s replay window, not exactly-once; no WAF/AppSec inline blocking.
- Optional IP feeds are per node, not synchronized, and their capacity was measured on the lab guest only.

## Install by digest
Inventory existing modules, backups, allowlists and rollback before changing a host. For an EXISTING instance use
cluster/update-module with module_url `{module}` and an explicit instances list with only its verified module ID.
Do not use add-module to upgrade. Only for a verified FRESH install use cluster/add-module. Read back identity, health,
allowlists and ban/unban behaviour; keep the previous digest. Downgrade to a release without feed support only after
prepare-feed-rollback (docs/ip-feeds.md).
'''


STABLE_VERSION_RE = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')


def plan_tags(digest, version):
    """Tags that still need writing, in order. The version tag is immutable: it may only be absent or already this digest.
    `latest` is a moving tag: absent, already this digest, or an OLDER, fully published stable release (its labelled
    version has an immutable tag on the same digest). Anything else (newer/equal version, prerelease, unlabelled,
    drifted version tag) is rejected, so latest can never move backwards or away from a state this workflow cannot explain."""
    current = inspect(IMAGE + ':' + version, optional=True)
    require(current is None or current.get('Digest') == digest, 'Existing OCI version tag points to a different digest')
    todo = [version] if current is None else []
    latest = inspect(IMAGE + ':latest', optional=True)
    if latest is None:
        return todo + ['latest']
    if latest.get('Digest') == digest:
        return todo
    previous = (latest.get('Labels') or {}).get('org.opencontainers.image.version', '')
    match = STABLE_VERSION_RE.fullmatch(previous)
    require(match, 'Existing latest is not a labelled stable release')
    require(tuple(map(int, match.groups())) < tuple(map(int, STABLE_VERSION_RE.fullmatch(version).groups())),
            'latest would move to an older or equal version')
    published = inspect(IMAGE + ':' + previous, optional=True)
    require(published is not None and published.get('Digest') == latest.get('Digest'),
            'Existing latest has no matching immutable version tag')
    return todo + ['latest']


ENVIRONMENT = 'stable-release'


def require_environment_approval(current_run):
    """Positive, run-specific proof of the owner's required-reviewer decision, before any write.

    A run that merely executes inside the protected environment is not proof: an administrator who may bypass
    the environment (`can_admins_bypass`) starts the same job, and GitHub then records the approval as
    `skipped`, not `approved`. Only an entry of THIS run, for exactly this environment, with state `approved`
    by the repository owner passes; everything else, including an unreadable record, fails closed."""
    require(re.fullmatch(r'[1-9][0-9]*', current_run or ''), 'Stable approval cannot be checked: no workflow run id')
    approvals = api('/actions/runs/' + current_run + '/approvals')
    require(isinstance(approvals, list), 'Stable approval record unreadable')
    owner = REPO.split('/')[0]
    require(any(isinstance(a, dict) and a.get('state') == 'approved'
                and ENVIRONMENT in [e.get('name') for e in a.get('environments') or [] if isinstance(e, dict)]
                and (a.get('user') or {}).get('login') == owner for a in approvals),
            'No approval of the owner for environment stable-release on this run')


def promote_stable(run_id, sha, digest, version, lab_runs):
    validate_stable_inputs(run_id, sha, digest, version, lab_runs)
    require_environment_approval(os.environ.get('GITHUB_RUN_ID'))
    prerelease.preflight(run_id, sha, digest, version, validator=lambda *a: None)
    ids = lab_runs.split(',')
    evidence = check_lab_evidence(fetch_lab_runs(ids), digest, sha, version)
    notes = release_notes(run_id, sha, digest, version, evidence['runs'], command(['git', 'show', sha + ':docs/stable-criteria.md']))
    tag_path, release_path = '/git/ref/tags/v' + version, '/releases/tags/v' + version
    expected = dict(tag_name='v' + version, target_commitish=sha, name='Guardian ' + version, body=notes,
                    draft=False, prerelease=False, make_latest='true')
    plan_tags(digest, version)
    ref = api(tag_path, optional=True)
    if ref is not None:
        prerelease.check_tag(ref, sha)
    release = api(release_path, optional=True)
    if release is not None:
        prerelease.check_release(release, expected)
    with tempfile.TemporaryDirectory(prefix='guardian-auth-') as private:
        authfile = private + '/auth.json'
        command(['skopeo', 'login', '--authfile', authfile, '--username', os.environ['GITHUB_ACTOR'], '--password-stdin', 'ghcr.io'],
                input=os.environ['GH_TOKEN'])
        for tag in (version, 'latest'):
            if tag not in plan_tags(digest, version):   # re-planned with credentials right before EACH write
                continue
            command(['skopeo', 'copy', '--all', '--preserve-digests', '--authfile', authfile,
                     'docker://' + IMAGE + '@' + digest, 'docker://' + IMAGE + ':' + tag])
    for tag in (version, 'latest'):
        require(inspect(IMAGE + ':' + tag).get('Digest') == digest, 'Promoted OCI digest mismatch')
    if ref is None:
        api('/git/refs', dict(ref='refs/tags/v' + version, sha=sha))
    prerelease.check_tag(api(tag_path), sha)
    if release is None:
        api('/releases', expected)
    prerelease.check_release(api(release_path), expected)
    latest = api('/releases/latest', optional=True)
    require(latest is not None and latest.get('tag_name') == 'v' + version, 'Stable release is not the latest release')


def main():
    try:
        promote_stable(*(os.environ[k] for k in ('CANDIDATE_RUN_ID', 'TESTED_SHA', 'MODULE_DIGEST', 'VERSION', 'LAB_RUNS')))
    except Exception:
        print('Guardian stable promotion failed; unsafe details suppressed.', file=sys.stderr)
        return 1
    print('Guardian stable verified: OCI version and latest tags, Git tag and GitHub release.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
