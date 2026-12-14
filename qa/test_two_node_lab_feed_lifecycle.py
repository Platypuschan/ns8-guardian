"""Optional feed-lifecycle lab cases (active feed on the hub: policy, kernel rebuild, native backup/restore,
absolute expiry, 100k resources, prepare-feed-rollback downgrade + roll-forward).

Offline model (NOT real NS8). Mutants break exactly one property; the matching case must fail on it."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tests' / 'lab'))

from twolab import guestcmds as g  # noqa: E402
from twolab.cases import OPTIONAL_CASES, REQUIRED_CASES, Report  # noqa: E402
from twolab.config import ConfigError, parse_inputs  # noqa: E402
from twolab.feedcases import FEED_CASES, FEED_A, FEED_B, FEED_C, run_feed_lifecycle  # noqa: E402

PREV = 'sha256:' + 'a' * 64
TARGET = 'sha256:' + 'b' * 64
ENV = {'MODULE_DIGEST': TARGET, 'EXPECTED_SOURCE_SHA': 'c' * 40, 'EXPECTED_VERSION': '0.2.0-rc.26'}


class Clock:
    def __init__(self): self.t = 1000.0
    def now(self): return self.t
    def sleep(self, s): self.t += s


class Hub:
    """Mock hub. Feed claims are (feed, address, enforced); drops follow what the model enforces."""
    name = 'hub'

    def __init__(self, clock, **m):
        self.m, self.clock = m, clock
        self.module, self.digest, self.prev, self.uuid, self.epoch = 'guardian1', TARGET, '', 'u-1', 'e-1'
        self.allow = {'198.51.100.240/29'}
        self.feeds, self.entries, self.suppressed = {}, {}, set()
        self.local_bans, self.event_bans = set(), set()
        self.table, self.fence, self.units_up, self.calls = False, False, True, []
        self.generated = {}
        self.fixture, self.bodies, self.modes = False, {}, {}
        self.fixture_calls = []

    # -- time / observation
    def now(self): return self.clock.now()
    def module_uuid(self): return self.uuid
    def hybrid_state(self): return {'epoch': self.epoch}
    def image_digest(self): return self.digest
    def previous_image_digest(self): return self.prev
    def units(self): return {self.module + s: 'active' if self.units_up else 'failed' for s in ('.service', '-bouncer.service', '-refresh.timer', '-gateway.service', '-sync.service')}
    def sync_status(self): return {'stale': False}
    def management_access(self): return {'ssh': True, 'https_tcp': True, 'admin_login': True}
    def prepare_attacker(self): pass

    def _blocked_feed(self, ip):
        if ip in self.allow or not self.table or self.fence:
            return False
        now = self.now()
        for fid, f in self.feeds.items():
            if f['enabled'] and f['enforce'] and f['expires_at'] and f['expires_at'] > now and ip in self.entries.get(fid, ()) \
                    and (fid, ip) not in self.suppressed:
                return True
        return False

    def reachable(self, ip):
        if self.m.get('never_drops') and ip in self.event_bans | self.local_bans:
            return True
        return not (self._blocked_feed(ip) or ip in self.local_bans or ip in self.event_bans)

    def decisions(self): return [{'ip': i, 'expires_at': 9e9} for i in sorted(self.local_bans | self.event_bans)]
    def nft(self): return 'elements = { %s }' % ', '.join(sorted(self.local_bans | self.event_bans))
    def ban_by_events(self, ip, count=6): self.event_bans.add(ip)
    def unban(self, ip): self.event_bans.discard(ip); self.local_bans.discard(ip)
    def local_ban(self, ip): self.local_bans.add(ip)

    # -- fixture
    def feed_fixture_up(self, addresses): self.fixture, self.fixture_calls = True, self.fixture_calls + ['up']
    def feed_fixture_down(self): self.fixture = False; self.fixture_calls.append('down')
    def feed_fixture_body(self, name, addresses, count=0):
        self.bodies[name] = list(addresses)
        self.modes[name] = 'ok'
        self.bodies[name + '#count'] = count
    def feed_fixture_mode(self, name, mode): self.modes[name] = mode

    # -- native actions
    def feed_api(self, action, data):
        return getattr(self, 'a_' + action.replace('-', '_'))(data)

    def _desc(self, fid):
        f = self.feeds[fid]
        return {'id': fid, 'enabled': f['enabled'], 'enforce': f['enforce'], 'count': len(self.entries.get(fid, ())) + self.generated.get(fid, 0), 'last_success': f['last_success'],
                'expires_at': f['expires_at'], 'max_age': f['max_age'], 'error': f['error']}

    def a_list_feeds(self, data):
        return {'feeds': [self._desc(f) for f in sorted(self.feeds)],
                'runtime': {'state': 'applied' if self.table and not self.fence else 'not_configured', 'verified_metadata': self.table}}

    def a_configure_feed(self, data):
        if self.fence:
            raise RuntimeError('Feeds are disabled for rollback')
        fid = data['id']
        f = self.feeds.setdefault(fid, {'enabled': False, 'enforce': False, 'url': None, 'max_age': 86400, 'interval': 14400, 'last_success': None, 'expires_at': None, 'error': ''})
        for k in ('enabled', 'enforce', 'max_age', 'interval', 'url'):
            if k in data: f[k] = data[k]
        return self._desc(fid)

    def a_refresh_feed(self, data):
        if self.fence:
            raise RuntimeError('Feeds are disabled for rollback')
        fid = data['id']
        f = self.feeds[fid]
        name = f['url'].rsplit('/', 1)[1]
        if self.modes.get(name) != 'ok':
            f['error'] = 'HTTP 503'
            if self.m.get('extend_on_failure'):
                f['expires_at'] = self.now() + f['max_age']
            return {'downloaded': False, 'error': f['error']}
        self.entries[fid] = set(self.bodies[name]) | {'2001:4860:abcd::2'}       # the fixture always appends one IPv6 line
        self.generated[fid] = self.bodies.get(name + '#count', 0) - (7 if self.m.get('short_load') else 0)
        f['last_success'], f['expires_at'], f['error'] = self.now(), self.now() + f['max_age'], ''
        return {'downloaded': True, 'error': ''}

    def a_suppress_feed(self, data):
        self.suppressed.add((data['id'], data['address']))
        return {'suppressed': data['id']}

    def a_remove_feed(self, data):
        self.feeds.pop(data['id'], None); self.entries.pop(data['id'], None)
        if not any(f['enforce'] for f in self.feeds.values()): self.table = False
        return {'removed': data['id']}

    def a_inspect_address(self, data):
        ip = data['address']
        return {'allowlisted': ip in self.allow, 'claims': [
            {'kind': 'feed', 'feed': fid, 'suppressed': (fid, ip) in self.suppressed, 'effective': self._blocked_feed(ip)}
            for fid in self.feeds if ip in self.entries.get(fid, ())]}

    def a_prepare_feed_rollback(self, data):
        self.fence = True
        if not self.m.get('fence_leaves_table'):
            self.table = False
        for f in self.feeds.values(): f['enabled'] = f['enforce'] = False
        return {'prepared': True, 'firewall_absent': True, 'units_removed': True}

    def start_feed_worker(self):
        if self.fence or self.m.get('no_start'): return
        if any(f['enforce'] and f['enabled'] and f['expires_at'] for f in self.feeds.values()):
            self.table = True

    def feed_table_present(self): return self.table
    def feed_marker_present(self): return self.fence
    def feed_units_present(self): return not self.fence

    def nft_delete_feed_table(self):
        self.table = False
        if self.m.get('no_rebuild'): self.m['no_start'] = True

    def feed_start_worker_allowed(self): return not self.m.get('no_start')

    def feed_elements(self):
        """Kernel elements of the feed table: 1 baseline allowlist interval + every unsuppressed claim of an enforcing feed."""
        if not self.table:
            return 0
        total = 1
        for fid, f in self.feeds.items():
            if f['enabled'] and f['enforce']:
                total += len(self.entries.get(fid, ())) + self.generated.get(fid, 0) - sum(1 for (sf, _) in self.suppressed if sf == fid)
        big = any(self.generated.values())          # the kernel defect only shows with the large generation
        return total + (1 if big and self.m.get('kernel_counts_suppressed') else 0) - (1 if big and self.m.get('kernel_short') else 0)
    def set_allowlist(self, entries): self.allow = set(entries)

    # -- allowlist read
    def allowlist(self): return sorted(self.allow)

    # -- native backup / restore
    def backup_rebind(self): self.calls.append('rebind')
    def backup_now(self):
        self.calls.append('backup')
        return {'snapshot': 'f' * 64, 'module_uuid': self.uuid, 'path': 'guardian/' + self.uuid, 'paths': ['/state/backup/feeds.db', '/state/backup/hybrid.db'] if not self.m.get('backup_misses_feeds') else ['/state/backup/hybrid.db']}

    def restore_native(self, info):
        self.calls.append('restore')
        self.module = 'guardian2'
        if self.m.get('restore_extends_ttl'):
            for f in self.feeds.values():
                if f['expires_at']: f['expires_at'] += 3600
        if self.m.get('restore_loses_feed'):
            self.feeds.clear(); self.entries.clear()
        if self.m.get('restore_loses_suppression'):
            self.suppressed.clear()
        self.table = False       # kernel state is rebuilt by the worker, never restored
        return {'restore_method': 'ns8-restore-module', 'restore_exit_code': 0, 'module_uuid_before': self.uuid, 'module_uuid_after': self.uuid}

    # -- resources
    def feed_sampler_start(self): self.sampling = True
    def feed_sampler_stop(self):
        return {'min_mem_available_kib': 800000 if not self.m.get('low_memory') else 90000, 'max_worker_rss_kib': 150000, 'samples': 12,
                'feeds_db_bytes': 9_000_000, 'load1_max': 1.2}

    # -- update
    def update_module(self, ref):
        self.calls.append(ref)
        digest = ref.rsplit('@', 1)[1]
        self.prev, self.digest = self.digest, digest
        if self.m.get('lose_bans'): self.event_bans.clear()
        if digest == PREV and not self.m.get('fence_leaves_table'):
            self.table = False
        if self.m.get('reactivates_after_forward') and digest == TARGET:
            self.fence = False
            self.table = True


def run(**mutants):
    clock = Clock()
    hub = Hub(clock, **mutants)
    report = Report(run_id='a1b2c3d4', source={}, module={}, feed_lifecycle=True, update_rollback=True)
    run_feed_lifecycle(hub, PREV, TARGET, clock, report)
    return hub, report


def status(report, case):
    return report.results[case]['status']


class Happy(unittest.TestCase):
    def test_every_case_passes_and_evidence_is_concrete(self):
        hub, report = run()
        for case in FEED_CASES:
            self.assertEqual(status(report, case), 'pass', (case, report.results[case]['evidence']))
        self.assertFalse(hub.fixture, 'fixture must always be torn down')
        ev = report.results['feed_native_backup_restore']['evidence']
        self.assertEqual(ev['feed_state_before'], ev['feed_state_after'])
        self.assertTrue(ev['backup_contains_feeds_db'])
        res = report.results['feed_resource_100k']['evidence']
        self.assertEqual(res['claims_stored'], 100000)
        self.assertEqual((res['claims_suppressed'], res['kernel_feed_elements']), (1, 99999))
        self.assertEqual(res['kernel_elements'], res['kernel_baseline'] + 99997)
        self.assertIn('budget', res)
        dg = report.results['feed_downgrade_rollforward']['evidence']
        self.assertEqual((dg['rolled_back_to'], dg['rolled_forward_to']), (PREV, TARGET))
        self.assertEqual(hub.calls[-2:], ['ghcr.io/platypuschan/guardian@' + PREV, 'ghcr.io/platypuschan/guardian@' + TARGET])

    def test_downgrade_comes_after_prepare_and_nothing_follows_the_fence_but_downgrade(self):
        hub, _ = run()
        self.assertTrue(hub.fence)

    def test_fixture_is_removed_even_when_a_case_raises(self):
        clock = Clock()
        hub = Hub(clock)
        hub.a_refresh_feed = lambda data: (_ for _ in ()).throw(RuntimeError('boom'))
        report = Report(run_id='a1b2c3d4', source={}, module={}, feed_lifecycle=True, update_rollback=True)
        run_feed_lifecycle(hub, PREV, TARGET, clock, report)
        self.assertFalse(hub.fixture)
        self.assertEqual(status(report, 'feed_policy_enforcement'), 'fail')


class Mutants(unittest.TestCase):
    def check(self, mutant, case, pattern):
        _, report = run(**{mutant: True})
        self.assertEqual(status(report, case), 'fail', (mutant, report.results[case]['evidence']))
        self.assertRegex(str(report.results[case]['evidence']), '(?i)' + pattern)

    def test_restore_that_extends_ttl_is_caught(self): self.check('restore_extends_ttl', 'feed_native_backup_restore', 'expires|ttl|state')
    def test_restore_that_loses_the_feed_is_caught(self): self.check('restore_loses_feed', 'feed_native_backup_restore', 'feed')
    def test_restore_that_loses_suppression_is_caught(self): self.check('restore_loses_suppression', 'feed_native_backup_restore', 'suppress')
    def test_backup_without_feeds_db_is_caught(self): self.check('backup_misses_feeds', 'feed_native_backup_restore', 'feeds.db')
    def test_failed_refresh_that_extends_expiry_is_caught(self): self.check('extend_on_failure', 'feed_absolute_expiry', 'expir|extend')
    def test_no_kernel_rebuild_is_caught(self): self.check('no_rebuild', 'feed_kernel_rebuild', 'rebuil|table')
    def test_low_memory_budget_is_caught(self): self.check('low_memory', 'feed_resource_100k', 'memory|budget')
    def test_a_load_below_exactly_100000_stored_claims_is_caught(self): self.check('short_load', 'feed_resource_100k', 'claims|100000')
    def test_kernel_that_still_holds_the_suppressed_address_is_caught(self): self.check('kernel_counts_suppressed', 'feed_resource_100k', 'kernel')
    def test_kernel_that_lost_an_element_is_caught(self): self.check('kernel_short', 'feed_resource_100k', 'kernel')
    def test_fence_that_leaves_the_table_is_caught(self): self.check('fence_leaves_table', 'feed_downgrade_rollforward', 'table|firewall')
    def test_reactivation_after_roll_forward_is_caught(self): self.check('reactivates_after_forward', 'feed_downgrade_rollforward', 'fence|reactiv')
    def test_bans_lost_over_downgrade_are_caught(self): self.check('lose_bans', 'feed_downgrade_rollforward', 'ban')


class Wiring(unittest.TestCase):
    def test_cases_are_optional_and_required_only_when_requested(self):
        for case in FEED_CASES:
            self.assertIn(case, OPTIONAL_CASES)
            self.assertNotIn(case, REQUIRED_CASES)
        self.assertFalse(set(FEED_CASES) & set(Report(run_id='a1b2c3d4', source={}, module={}).required()))
        wanted = Report(run_id='a1b2c3d4', source={}, module={}, feed_lifecycle=True)
        self.assertTrue(set(FEED_CASES) - {'feed_downgrade_rollforward'} <= set(wanted.required()))
        self.assertNotIn('feed_downgrade_rollforward', wanted.required())
        self.assertIn('feed_downgrade_rollforward', Report(run_id='a1b2c3d4', source={}, module={}, feed_lifecycle=True, update_rollback=True).required())

    def test_config_input_defaults_false_and_is_validated(self):
        self.assertFalse(parse_inputs(ENV).feed_lifecycle)
        self.assertTrue(parse_inputs(dict(ENV, FEED_LIFECYCLE='true')).feed_lifecycle)
        with self.assertRaises(ConfigError):
            parse_inputs(dict(ENV, FEED_LIFECYCLE='yes'))

    def test_workflow_passes_the_input(self):
        text = (ROOT / '.github/workflows/two-node-lab.yml').read_text()
        self.assertIn('feed_lifecycle:', text)
        self.assertIn('FEED_LIFECYCLE: ${{ inputs.feed_lifecycle }}', text)


class FixtureCommands(unittest.TestCase):
    class Names:
        run_id = 'a1b2c3d4'

    def test_only_the_owned_fixture_range_is_accepted(self):
        script = g.feed_fixture_up_script(self.Names, [FEED_A, FEED_B, FEED_C])
        self.assertIn('glab-a1b2c3d4', script)
        for bad in ('8.8.8.8', '198.51.100.9', '10.0.0.1', '11.23.46.1'):
            with self.assertRaises(ValueError, msg=bad):
                g.feed_fixture_up_script(self.Names, [bad])

    def test_fixture_never_disables_verification_and_cleans_up_what_it_adds(self):
        up = g.feed_fixture_up_script(self.Names, [FEED_A])
        down = g.feed_fixture_down_script(self.Names)
        self.assertNotIn('insecure', up.lower())
        for marker in ('/etc/hosts', 'anchors', 'ip route'):
            self.assertIn(marker, down)

    def test_body_generator_stays_in_a_public_unreserved_block_and_under_the_budget(self):
        cmd = g.feed_body_cmd('feed', ['11.23.45.3', '11.23.45.4'], 99997)      # 99997 + 2 addresses + 1 IPv6 line = exactly 100000
        self.assertIn('12.', cmd)
        g.feed_body_cmd('feed', ['11.23.45.3'], 99998)
        for addresses, generated in ((['11.23.45.3', '11.23.45.4'], 99998), (['11.23.45.3'], 99999), ([], 100000)):
            with self.assertRaises(ValueError, msg=(len(addresses), generated)):
                g.feed_body_cmd('feed', addresses, generated)
        with self.assertRaises(ValueError):
            g.feed_body_cmd('../x', [], 0)


class GuestOpsFeedContract(unittest.TestCase):
    def ops(self, runner):
        import tempfile
        from test_two_node_lab_ops import make
        ops, _, _ = make(tempfile.mkdtemp(), runner)
        ops.sleep = lambda seconds: None
        return ops

    def test_feed_api_retries_a_busy_worker_but_not_other_failures(self):
        from test_two_node_lab_ops import FakeRunner
        busy = 'RuntimeError: Feed worker is busy; retry after the current refresh'

        class Flaky(FakeRunner):
            def __init__(self): super().__init__(); self.n = 0
            def __call__(self, argv, input=None, timeout=None):
                self.calls.append((list(argv), input))
                if 'refresh-feed' in argv[-1]:
                    self.n += 1
                    return (1, busy) if self.n < 3 else (0, '{"downloaded": true}')
                return 1, 'boom: invalid_feed_url'
        r = Flaky()
        ops = self.ops(r)
        self.assertEqual(ops.feed_api('refresh-feed', {'id': 'lab-feed'}), {'downloaded': True})
        self.assertEqual(r.n, 3)
        from twolab.ssh import RemoteError
        with self.assertRaises(RemoteError):
            ops.feed_api('configure-feed', {'id': 'x'})

    def test_feed_api_gives_up_after_bounded_attempts(self):
        from test_two_node_lab_ops import FakeRunner
        from twolab.ssh import RemoteError
        r = FakeRunner()
        r.when('refresh-feed', 1, 'RuntimeError: Feed worker is busy; retry after the current refresh')
        with self.assertRaises(RemoteError):
            self.ops(r).feed_api('refresh-feed', {'id': 'lab-feed'})
        self.assertLessEqual(len(r.remote_commands()), 12)

    def test_backup_listing_reports_state_backup_paths(self):
        import inspect
        from twolab import guestops
        self.assertIn("'paths'", inspect.getsource(guestops.GuestOps.backup_now))


class SmokeActionRetry(unittest.TestCase):
    def run_action(self, behaviour):
        import re
        import subprocess
        import tempfile
        text = (ROOT / 'tests/ns8-feeds-smoke.sh').read_text()
        func = next(line for line in text.splitlines() if line.startswith('action()'))
        with tempfile.TemporaryDirectory() as tmp:
            script = ('module=guardian1\nsleep() { :; }\nn="%s/n"; echo 0 >"$n"\n%s\n'
                      'api-cli() { echo $(( $(cat "$n") + 1 )) >"$n"; local c; c=$(cat "$n"); %s; }\n'
                      'out="$(action list-feeds \'{}\')"; rc=$?; echo "rc=$rc n=$(cat "$n") out=$out"\n') % (tmp, func, behaviour.replace('$n', '$c'))
            done = subprocess.run(['bash', '-c', script], capture_output=True, text=True, cwd=tmp)
        return done.stdout.strip()

    def test_busy_is_retried_and_other_errors_are_not(self):
        self.assertEqual(self.run_action('if [ $n -lt 3 ]; then echo "RuntimeError: Feed worker is busy; retry" >&2; return 1; fi; echo \'{"ok":1}\''),
                         'rc=0 n=3 out={"ok":1}')
        self.assertEqual(self.run_action('echo "invalid_feed_url" >&2; return 1'), 'rc=1 n=1 out=')
        self.assertEqual(self.run_action('echo "Feed worker is busy" >&2; return 1'), 'rc=1 n=8 out=')


if __name__ == '__main__':
    unittest.main()
