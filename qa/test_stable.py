"""Offline stable-promotion regressions. Stubs only the subprocess/HTTP boundaries; no registry or GitHub writes."""
import importlib.util
import io
import json
import subprocess
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / '.github/scripts'
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tests' / 'lab'))


def load():
    sys.path.insert(0, str(SCRIPTS))
    try:
        spec = importlib.util.spec_from_file_location('stable', SCRIPTS / 'stable.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(SCRIPTS))


REPO = 'Platypuschan/ns8-guardian'
SHA = 'a' * 40
DIGEST = 'sha256:' + 'b' * 64
ENGINE_DIGEST = 'sha256:' + 'c' * 64
BOUNCER = 'ghcr.io/platypuschan/guardian-runtime/crowdsec-firewall-bouncer@sha256:' + 'd' * 64
VERSION = '0.3.0'
LABS = '201,202'
GATES = ['tests', 'ui', 'policy / Renovate config and release policy', 'images', 'publish-candidate',
         'NS8 (rocky9) / install rocky9', 'NS8 (debian13) / install debian13', 'publish-development-image']
CRITERIA = ('| 5 | Upgrade path | log | **owner decision: rollback on node2 is waived** |\n'
            '| 8 | Real application adapters | log | **deferred: not required for the first stable**; no application adapter is included |\n'
            '| 9 | Soak | export | **ended early by owner decision after 5 d 20 h** |\n')


def lab_result(hub='debian13', member='rocky9', digest=DIGEST, disk=True, feed=True):
    from twolab.cases import REQUIRED_CASES, FEED_CASES
    ids = list(REQUIRED_CASES) + (list(FEED_CASES) if feed else []) + (['hub_disk_snapshot_rollback'] if disk else [])
    cases = [{'id': i, 'status': 'pass', 'required': True, 'evidence': {}} for i in ids]
    return {'schema': 'guardian-two-node-lab/1', 'overall': 'pass', 'real_ns8': True,
            'source': {'module_digest': digest, 'module_source_sha': SHA, 'module_version': VERSION},
            'environment': {'hub_distro': hub, 'member_distro': member},
            'cases': cases, 'counts': {'pass': len(cases), 'fail': 0, 'not_run': 0}}


class Inputs(unittest.TestCase):
    def test_only_stable_identity_with_two_labs_is_accepted(self):
        s = load()
        s.validate_stable_inputs('123', SHA, DIGEST, VERSION, LABS)
        for index, bad in ((0, '0'), (1, 'A' * 40), (2, 'sha256:xyz'), (3, '0.3.0-rc.1'), (3, 'v0.3.0'), (3, '0.3'), (3, '00.3.0'),
                           (4, '201'), (4, '201,201'), (4, '201,x'), (4, '201,202,203,204,205')):
            args = ['123', SHA, DIGEST, VERSION, LABS]
            args[index] = bad
            with self.subTest(index=index, bad=bad), self.assertRaises(s.prerelease.Rejected):
                s.validate_stable_inputs(*args)


class LabGate(unittest.TestCase):
    def check(self, results, **kw):
        s = load()
        runs = [{'run': 201 + i, 'result': r} for i, r in enumerate(results)]
        return s, s.check_lab_evidence(runs, DIGEST, SHA, VERSION, **kw)

    def test_both_distro_combinations_with_disk_rollback_and_feed_cases_pass(self):
        s, out = self.check([lab_result(), lab_result('rocky9', 'debian13', disk=False)])
        self.assertEqual(sorted(out['combinations']), ['debian13/rocky9', 'rocky9/debian13'])

    def test_unrun_optional_cases_do_not_block_but_failed_ones_do(self):
        s = load()
        ok = lab_result()
        ok['cases'].append({'id': 'module_update_rollback', 'status': 'not_run', 'required': False, 'evidence': {}})
        ok['counts']['not_run'] = 1
        s.check_lab_evidence([{'run': 201, 'result': ok}, {'run': 202, 'result': lab_result('rocky9', 'debian13')}], DIGEST, SHA, VERSION)
        bad = lab_result()
        bad['cases'].append({'id': 'module_update_rollback', 'status': 'fail', 'required': False, 'evidence': {}})
        with self.assertRaises(s.prerelease.Rejected):
            s.check_lab_evidence([{'run': 201, 'result': bad}, {'run': 202, 'result': lab_result('rocky9', 'debian13')}], DIGEST, SHA, VERSION)

    def test_every_missing_property_is_rejected(self):
        s = load()
        mutants = {
            'single combination': [lab_result(), lab_result()],
            'no disk rollback anywhere': [lab_result(disk=False), lab_result('rocky9', 'debian13', disk=False)],
            'feed cases missing': [lab_result(feed=False), lab_result('rocky9', 'debian13')],
            'other digest': [lab_result(digest='sha256:' + 'e' * 64), lab_result('rocky9', 'debian13')],
        }
        for name, results in mutants.items():
            with self.subTest(name), self.assertRaises(s.prerelease.Rejected):
                s.check_lab_evidence([{'run': 201 + i, 'result': r} for i, r in enumerate(results)], DIGEST, SHA, VERSION)
        for name, mutate in (('overall fail', lambda r: r.update(overall='fail')), ('not real', lambda r: r.update(real_ns8=False)),
                             ('wrong schema', lambda r: r.update(schema='x')),
                             ('case failed', lambda r: r['cases'][3].update(status='fail')),
                             ('case not run', lambda r: r['cases'][3].update(status='not_run')),
                             ('wrong sha', lambda r: r['source'].update(module_source_sha='f' * 40)),
                             ('wrong version', lambda r: r['source'].update(module_version='0.3.0-rc.1')),
                             ('fail count', lambda r: r['counts'].update(fail=1))):
            results = [lab_result(), lab_result('rocky9', 'debian13')]
            mutate(results[0])
            with self.subTest(name), self.assertRaises(s.prerelease.Rejected):
                s.check_lab_evidence([{'run': 201 + i, 'result': r} for i, r in enumerate(results)], DIGEST, SHA, VERSION)

    def test_required_case_list_matches_the_lab(self):
        from twolab.cases import REQUIRED_CASES, FEED_CASES
        s = load()
        self.assertEqual(list(s.LAB_REQUIRED), list(REQUIRED_CASES))
        self.assertEqual(list(s.LAB_FEED), list(FEED_CASES))


class Notes(unittest.TestCase):
    def test_limits_are_verbatim_and_adapters_are_not_claimed(self):
        s = load()
        text = s.release_notes('123', SHA, DIGEST, VERSION, ['201', '202'], CRITERIA)
        for row in ('rollback on node2 is waived', 'not required for the first stable', 'no application adapter is included',
                    'ended early by owner decision after 5 d 20 h'):
            self.assertIn(row, text)
        self.assertIn(DIGEST, text)
        self.assertIn('actions/runs/201', text)
        self.assertNotIn('prerelease, not production approval', text.lower().split('known limitations')[0])
        self.assertIn('log-based protection stays the default', text)

    def test_missing_criteria_rows_are_rejected(self):
        s = load()
        with self.assertRaises(s.prerelease.Rejected):
            s.release_notes('123', SHA, DIGEST, VERSION, ['201', '202'], '| 5 | x |\n')


class Boundaries:
    def __init__(self, s):
        self.s, p = s, s.prerelease
        self.commands, self.requests = [], []
        labels = {'org.opencontainers.image.revision': SHA, 'org.opencontainers.image.source': 'https://github.com/' + REPO,
                  'org.opencontainers.image.version': VERSION, 'org.nethserver.images': p.ENGINE + '@' + ENGINE_DIGEST + ' ' + BOUNCER}
        module = dict(Digest=DIGEST, Labels=labels)
        engine = dict(Digest=ENGINE_DIGEST, Labels={'org.opencontainers.image.revision': SHA,
                                                    'org.opencontainers.image.source': 'https://github.com/' + REPO})
        self.images = {p.IMAGE + '@' + DIGEST: module, p.IMAGE + ':sha-' + SHA[:12]: module,
                       p.ENGINE + '@' + ENGINE_DIGEST: engine, p.ENGINE + ':sha-' + SHA[:12]: engine}
        self.run = dict(id=123, name='Validate Guardian', path='.github/workflows/validate.yml', head_sha=SHA, head_branch='main', event='push',
                        status='completed', conclusion='success', repository={'full_name': REPO}, head_repository={'full_name': REPO})
        self.jobs = [dict(name=n, status='completed', conclusion='success') for n in GATES]
        self.labs = {201: lab_result(), 202: lab_result('rocky9', 'debian13', disk=False)}
        self.lab_meta = {n: dict(id=n, name='Guardian two-node lab', path='.github/workflows/two-node-lab.yml', head_branch='main',
                                 event='workflow_dispatch', status='completed', conclusion='success', repository={'full_name': REPO})
                         for n in self.labs}
        self.comment = dict(user={'login': 'Platypuschan'}, body='Stable approved: %s %s' % (VERSION, DIGEST))
        self.criteria = CRITERIA
        self.git_ref = self.release = None
        self.environ = {}
        self.approvals = [dict(state='approved', comment='', user={'login': REPO.split('/')[0]}, environments=[{'name': 'stable-release'}])]
        self.on_login, self.fail_copy = None, set()

    def command(self, args, **kwargs):
        self.commands.append(args)
        rc, out, err = 0, '', ''
        if args[:2] == ['git', 'merge-base']:
            pass
        elif args[:2] == ['git', 'show']:
            if args[2] == SHA + ':CATALOG_VERSION':
                out = VERSION + '\n'
            elif args[2] == SHA + ':build-images.sh':
                out = 'bouncer_image="${CROWDSEC_FIREWALL_BOUNCER_IMAGE:-' + BOUNCER + '}"'
            elif args[2] == SHA + ':docs/stable-criteria.md':
                out = self.criteria
            else:
                raise AssertionError(args)
        elif args[:2] == ['skopeo', 'inspect']:
            ref = args[-1].removeprefix('docker://')
            if ref in self.images:
                out = json.dumps(self.images[ref])
            else:
                rc, err = 1, 'manifest unknown'
        elif args[:2] == ['skopeo', 'login']:
            if self.on_login:
                self.on_login()
        elif args[:2] == ['skopeo', 'copy']:
            assert '--preserve-digests' in args and '--all' in args
            if args[-1].removeprefix('docker://') in self.fail_copy:
                return subprocess.CompletedProcess(args, 1, '', 'registry unavailable')
            self.images[args[-1].removeprefix('docker://')] = deepcopy(self.images[args[-2].removeprefix('docker://')])
        elif args[:3] == ['gh', 'run', 'download']:
            number = int(args[3])
            target = Path(args[args.index('-D') + 1])
            (target / 'result.json').write_text(json.dumps(self.labs[number]))
        else:
            raise AssertionError(args)
        return subprocess.CompletedProcess(args, rc, out, err)

    def http(self, request, **kwargs):
        path = request.full_url.removeprefix('https://api.github.com/repos/' + REPO)
        method = request.get_method()
        payload = json.loads(request.data) if request.data else None
        self.requests.append((method, path, payload))
        if path == '/actions/runs/123':
            result = self.run
        elif path.startswith('/actions/runs/123/jobs?'):
            result = dict(total_count=len(self.jobs), jobs=self.jobs)
        elif path.startswith('/actions/runs/') and path.rsplit('/', 1)[1].isdigit():
            result = self.lab_meta[int(path.rsplit('/', 1)[1])]
        elif path == '/actions/runs/777/approvals':
            result = self.approvals
        elif path == '/issues/comments/5551':
            result = self.comment
        elif path == '/git/ref/tags/v' + VERSION:
            result = self.git_ref
        elif path == '/git/refs' and method == 'POST':
            self.git_ref = dict(object=dict(type='commit', sha=payload['sha']))
            result = self.git_ref
        elif path == '/releases/latest':
            result = self.release
        elif path == '/releases/tags/v' + VERSION:
            result = self.release
        elif path == '/releases' and method == 'POST':
            self.release = dict(payload, id=42)
            result = self.release
        else:
            raise AssertionError((method, path, payload))
        if result is None:
            raise HTTPError(request.full_url, 404, 'nf', {}, None)
        return io.BytesIO(json.dumps(result).encode())

    def context(self):
        from contextlib import ExitStack
        p = self.s.prerelease
        stack = ExitStack()
        stack.enter_context(patch.object(p.subprocess, 'run', self.command))
        stack.enter_context(patch.object(p, 'urlopen', self.http))
        stack.enter_context(patch.dict(p.os.environ, {'GH_TOKEN': 'secret-token', 'GITHUB_REPOSITORY': REPO, 'GITHUB_REF': 'refs/heads/main',
                                                      'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_ACTOR': 'operator', 'GITHUB_RUN_ID': '777'}))
        return stack


class Promote(unittest.TestCase):
    def test_full_path_publishes_version_and_latest_tags_and_a_non_prerelease(self):
        s = load()
        b = Boundaries(s)
        with b.context():
            s.promote_stable('123', SHA, DIGEST, VERSION, LABS)
        p = s.prerelease
        for tag in (VERSION, 'latest'):
            self.assertEqual(b.images[p.IMAGE + ':' + tag]['Digest'], DIGEST)
        release = b.release
        self.assertFalse(release['prerelease'])
        self.assertEqual(release['make_latest'], 'true')
        self.assertIn('0.3.0', release['tag_name'])
        self.assertTrue(any(c[:2] == ['skopeo', 'copy'] for c in b.commands))

    def reject(self, mutate):
        s = load()
        b = Boundaries(s)
        mutate(b)
        with b.context(), self.assertRaises(s.prerelease.Rejected):
            s.promote_stable('123', SHA, DIGEST, VERSION, LABS)
        self.assertFalse(any(c[:2] == ['skopeo', 'copy'] for c in b.commands), 'no write may happen before every gate passes')
        self.assertFalse([r for r in b.requests if r[0] == 'POST'])

    def test_each_gate_blocks_before_any_write(self):
        self.reject(lambda b: b.lab_meta[201].update(conclusion='failure'))
        self.reject(lambda b: b.lab_meta[201].update(head_branch='feature'))
        self.reject(lambda b: b.lab_meta[201].update(event='push'))
        self.reject(lambda b: b.labs[202]['cases'][0].update(status='fail'))
        self.reject(lambda b: b.labs.update({202: lab_result('debian13', 'rocky9', disk=False)}))
        self.reject(lambda b: b.jobs.pop())
        self.reject(lambda b: setattr(b, 'criteria', ''))
        self.reject(lambda b: b.images.update({b.s.prerelease.IMAGE + ':latest': dict(Digest='sha256:' + '9' * 64)}))
        self.reject(lambda b: b.images.update({b.s.prerelease.IMAGE + ':' + VERSION: dict(Digest='sha256:' + '9' * 64)}))

    def test_rerun_of_the_same_inputs_recovers_without_overwriting(self):
        s = load()
        b = Boundaries(s)
        with b.context():
            s.promote_stable('123', SHA, DIGEST, VERSION, LABS)
            copies = sum(1 for c in b.commands if c[:2] == ['skopeo', 'copy'])
            s.promote_stable('123', SHA, DIGEST, VERSION, LABS)
            self.assertEqual(sum(1 for c in b.commands if c[:2] == ['skopeo', 'copy']), copies)


OLD = 'sha256:' + '1' * 64
NEWER = 'sha256:' + '2' * 64


def publish_stable(b, version, digest, latest=True):
    """An already published stable version in the fake registry (what a previous stable run leaves behind)."""
    p = b.s.prerelease
    image = dict(Digest=digest, Labels={'org.opencontainers.image.version': version})
    b.images[p.IMAGE + ':' + version] = image
    if latest:
        b.images[p.IMAGE + ':latest'] = deepcopy(image)


class SecondStable(unittest.TestCase):
    """`latest` is a moving tag: an OLDER STABLE digest may be replaced by a newer stable one; the version tag stays immutable."""

    def promote(self, mutate=None, expect=None):
        s = load()
        b = Boundaries(s)
        if mutate:
            mutate(b)
        with b.context():
            if expect:
                with self.assertRaises(expect or s.prerelease.Rejected):
                    s.promote_stable('123', SHA, DIGEST, VERSION, LABS)
            else:
                s.promote_stable('123', SHA, DIGEST, VERSION, LABS)
        return s, b

    def copies(self, b):
        return [c[-1].removeprefix('docker://') for c in b.commands if c[:2] == ['skopeo', 'copy']]

    def digest_of(self, b, tag):
        return b.images[b.s.prerelease.IMAGE + ':' + tag]['Digest']

    def test_latest_moves_from_an_older_stable_to_the_new_one_and_the_old_version_tag_stays(self):
        s, b = self.promote(lambda b: publish_stable(b, '0.2.9', OLD))
        self.assertEqual((self.digest_of(b, VERSION), self.digest_of(b, 'latest'), self.digest_of(b, '0.2.9')), (DIGEST, DIGEST, OLD))
        self.assertEqual(self.copies(b), [s.prerelease.IMAGE + ':' + VERSION, s.prerelease.IMAGE + ':latest'], 'version tag first, latest last')

    def reject_without_write(self, mutate):
        s, b = self.promote(mutate, expect=load().prerelease.Rejected)
        self.assertEqual(self.copies(b), [])
        self.assertFalse([r for r in b.requests if r[0] == 'POST'])
        return b

    def test_latest_is_never_moved_backwards_or_from_non_stable_state(self):
        p = lambda b: b.s.prerelease.IMAGE
        self.reject_without_write(lambda b: publish_stable(b, '0.4.0', NEWER))                       # downgrade
        self.reject_without_write(lambda b: publish_stable(b, '0.10.0', NEWER))                      # numeric, not lexical, order
        self.reject_without_write(lambda b: publish_stable(b, '0.3.0', OLD))                         # same version, other digest
        self.reject_without_write(lambda b: b.images.update({p(b) + ':latest': dict(Digest=OLD, Labels={'org.opencontainers.image.version': '0.2.0-rc.26'})}))
        self.reject_without_write(lambda b: b.images.update({p(b) + ':latest': dict(Digest=OLD)}))   # unlabelled
        self.reject_without_write(lambda b: b.images.update({p(b) + ':latest': dict(Digest=OLD, Labels={'org.opencontainers.image.version': '0.2.9'})}))  # no immutable 0.2.9 tag
        def drifted(b):
            publish_stable(b, '0.2.9', OLD)
            b.images[p(b) + ':0.2.9']['Digest'] = NEWER                                              # version tag differs from latest
        self.reject_without_write(drifted)

    def test_ref_and_release_conflicts_still_block_before_the_first_registry_write(self):
        def ref(b):
            publish_stable(b, '0.2.9', OLD)
            b.git_ref = dict(object=dict(type='commit', sha='f' * 40))
        self.reject_without_write(ref)
        def release(b):
            publish_stable(b, '0.2.9', OLD)
            b.release = dict(tag_name='v' + VERSION, target_commitish=SHA, name='other', body='x', draft=False, prerelease=False)
        self.reject_without_write(release)

    def test_rerun_after_partial_publication_completes_the_missing_tag(self):
        p = lambda b: b.s.prerelease.IMAGE
        def version_only(b):                       # first run died after the version tag, latest still the old stable
            publish_stable(b, '0.2.9', OLD)
            b.images[p(b) + ':' + VERSION] = dict(Digest=DIGEST)
        s, b = self.promote(version_only)
        self.assertEqual(self.copies(b), [p(b) + ':latest'])
        self.assertEqual(self.digest_of(b, 'latest'), DIGEST)
        def latest_only(b):                        # latest already new, version tag missing
            b.images[p(b) + ':latest'] = dict(Digest=DIGEST)
        s, b = self.promote(latest_only)
        self.assertEqual(self.copies(b), [p(b) + ':' + VERSION])

    def test_failure_between_the_two_tags_is_recoverable_by_rerun(self):
        s = load()
        b = Boundaries(s)
        publish_stable(b, '0.2.9', OLD)
        b.fail_copy = {s.prerelease.IMAGE + ':latest'}
        with b.context():
            with self.assertRaises(Exception):
                s.promote_stable('123', SHA, DIGEST, VERSION, LABS)
            self.assertEqual((self.digest_of(b, VERSION), self.digest_of(b, 'latest')), (DIGEST, OLD))
            self.assertIsNone(b.release, 'no release before both tags are verified')
            b.fail_copy = set()
            s.promote_stable('123', SHA, DIGEST, VERSION, LABS)
        self.assertEqual(self.digest_of(b, 'latest'), DIGEST)

    def test_concurrent_newer_stable_between_check_and_write_is_not_overwritten(self):
        s = load()
        b = Boundaries(s)
        publish_stable(b, '0.2.9', OLD)
        b.on_login = lambda: publish_stable(b, '0.4.0', NEWER)    # another promotion lands after the first inspection
        with b.context(), self.assertRaises(s.prerelease.Rejected):
            s.promote_stable('123', SHA, DIGEST, VERSION, LABS)
        self.assertEqual(self.copies(b), [])
        self.assertEqual(self.digest_of(b, 'latest'), NEWER)


class OwnerApproval(unittest.TestCase):
    """G1: the promotion needs a positive, run-specific owner approval of environment stable-release before any write."""
    def attempt(self, approvals, run_id='777', error=False):
        s = load()
        b = Boundaries(s)
        b.approvals = approvals
        with b.context() as stack:
            if run_id is None:
                del s.prerelease.os.environ['GITHUB_RUN_ID']
            if error:
                b.approvals = None
            try:
                s.promote_stable('123', SHA, DIGEST, VERSION, LABS)
                outcome = 'promoted'
            except s.prerelease.Rejected as exc:
                outcome = str(exc)
        copies = [c for c in b.commands if c[:2] == ['skopeo', 'copy']]
        posts = [r for r in b.requests if r[0] == 'POST']
        return outcome, copies, posts, b

    def entry(self, **kw):
        return dict(dict(state='approved', comment='', user={'login': 'Platypuschan'}, environments=[{'name': 'stable-release'}]), **kw)

    def test_a_positive_owner_approval_promotes(self):
        outcome, copies, posts, _ = self.attempt([self.entry()])
        self.assertEqual(outcome, 'promoted'); self.assertEqual(len(copies), 2); self.assertEqual(len(posts), 2)

    def test_admin_bypass_recorded_as_skipped_never_promotes_and_writes_nothing(self):
        for approvals in ([self.entry(state='skipped')],                           # the shape read from run 52115164296
                          [], [self.entry(state='rejected')],
                          [self.entry(user={'login': 'someone-else'})],            # approved by another account
                          [self.entry(environments=[{'name': 'staging'}])],        # approval for another environment
                          [self.entry(environments=[])], [{'state': 'approved'}], ['approved'], {'state': 'approved'}):
            with self.subTest(approvals=approvals):
                outcome, copies, posts, b = self.attempt(approvals)
                self.assertRegex(outcome, r'^(No approval of the owner for environment stable-release on this run|Stable approval record unreadable)$')
                self.assertNotEqual(outcome, 'promoted')
                self.assertEqual((copies, posts), ([], []))
                self.assertFalse([c for c in b.commands if c[:2] == ['skopeo', 'login']], 'not even a registry login')

    def test_a_missing_run_id_fails_closed(self):
        outcome, copies, posts, _ = self.attempt([self.entry()], run_id=None)
        self.assertEqual((outcome, copies, posts), ('Stable approval cannot be checked: no workflow run id', [], []))

    def test_an_approval_of_another_run_does_not_count(self):
        s = load(); b = Boundaries(s)
        with b.context(), patch.dict(s.prerelease.os.environ, {'GITHUB_RUN_ID': '778'}):
            with self.assertRaises(AssertionError):      # the stub only knows run 777: another run id is a different record
                s.promote_stable('123', SHA, DIGEST, VERSION, LABS)
        self.assertEqual([c for c in b.commands if c[:2] == ['skopeo', 'copy']], [])

    def test_workflow_passes_its_own_run_id_to_the_script(self):
        self.assertIn('GITHUB_RUN_ID: ${{ github.run_id }}', (ROOT / '.github/workflows/stable.yml').read_text())


class Wiring(unittest.TestCase):
    def test_workflow_is_owner_main_dispatch_only_with_a_protected_environment(self):
        text = (ROOT / '.github/workflows/stable.yml').read_text()
        self.assertIn('workflow_dispatch:', text)
        for trigger in ('pull_request', 'push:', 'schedule:', 'workflow_run'):
            self.assertNotIn(trigger, text.split('permissions:')[0])
        self.assertIn("github.ref == 'refs/heads/main'", text)
        self.assertIn('environment: stable-release', text)
        for line in ('CANDIDATE_RUN_ID', 'TESTED_SHA', 'MODULE_DIGEST', 'VERSION', 'LAB_RUNS'):
            self.assertIn(line, text)

    def test_prerelease_still_rejects_stable_versions(self):
        sys.path.insert(0, str(SCRIPTS))
        try:
            import prerelease
        finally:
            sys.path.remove(str(SCRIPTS))
        with self.assertRaises(prerelease.Rejected):
            prerelease.validate_inputs('1', SHA, DIGEST, '0.3.0')


if __name__ == '__main__':
    unittest.main()
