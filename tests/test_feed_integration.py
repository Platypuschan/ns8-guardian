import json
import fake_systemd
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock
from cscompanion import actions, lifecycle


class FeedLifecycleTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        env = mock.patch.dict(os.environ, {'AGENT_STATE_DIR':td.name, 'MODULE_ID':'guardian1',
                                         'GUARDIAN_ENGINE_IMAGE':'test-engine',
                                         'CROWDSEC_FIREWALL_BOUNCER_IMAGE':'test-bouncer'})
        env.start(); self.addCleanup(env.stop)
        directory = Path(td.name) / 'systemd'
        directory.mkdir()
        unit_dir = mock.patch.object(lifecycle, 'UNIT_DIR', directory)
        unit_dir.start(); self.addCleanup(unit_dir.stop)
        journals = mock.patch.object(lifecycle.discovery, 'journal_dirs', return_value=[])
        journals.start(); self.addCleanup(journals.stop)

    def apply_fixture(self, feed_result, current):
        import contextlib
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        calls = []
        for name in ('prepare_dirs','wait_lapi','wait_agent','apply_samba_audit'):
            stack.enter_context(mock.patch.object(lifecycle, name))
        stack.enter_context(mock.patch.object(lifecycle,'ensure_community',return_value=False))
        stack.enter_context(mock.patch.object(lifecycle.render,'render_all',return_value=dict(restart=False,reload=False,bouncer=False,found={})))
        stack.enter_context(mock.patch.object(lifecycle,'load_config',return_value=current))
        stack.enter_context(mock.patch.object(lifecycle,'systemctl',side_effect=lambda *a,**k: calls.append(a) or mock.Mock(returncode=0)))
        stack.enter_context(mock.patch.object(lifecycle,'apply_feed_policy',return_value=feed_result))
        sync=stack.enter_context(mock.patch.object(lifecycle,'sync_allowlist'))
        return calls,sync

    def test_apply_finalizes_both_allowlist_backends_from_current_config(self):
        current={'role':'hub','allowlist':['1.1.1.1']}
        calls,sync=self.apply_fixture({'state':'applied'},current)
        lifecycle.apply({'role':'hub','allowlist':['stale']})
        self.assertEqual(sync.call_args.args[0]['allowlist'],['1.1.1.1'])
        self.assertEqual(lifecycle.apply_feed_policy.call_args.args[0]['allowlist'],['1.1.1.1'])

    def test_apply_rejects_failed_feed_ack_after_core_start(self):
        for state in ('error','unknown'):
            with self.subTest(state=state):
                calls,_=self.apply_fixture({'state':state,'error':'PRIVATE'},{'role':'hub','allowlist':[]})
                with self.assertRaisesRegex(RuntimeError,'^Feed policy application failed$'):
                    lifecycle.apply({'role':'hub','allowlist':[]})
                self.assertIn(('enable','--now','guardian1-gateway.service','guardian1-sync.service'),calls)

    def test_feed_service_can_kill_privilege_dropped_owned_helper(self):
        with mock.patch.object(lifecycle,'image',return_value='image'),mock.patch.object(lifecycle.discovery,'journal_dirs',return_value=[]):
            worker=lifecycle.units()['guardian1-feeds.service']
        self.assertIn('CAP_KILL',worker)

    def test_feed_scheduler_is_independent_hardened_and_bounded(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {'MODULE_ID':'guardian1','AGENT_STATE_DIR':td}), \
             mock.patch.object(lifecycle, 'image', return_value='test-image'), mock.patch.object(lifecycle.discovery, 'journal_dirs', return_value=[]):
            units = lifecycle.units()
        self.assertIn('guardian1-feeds.service', units)
        worker = units['guardian1-feeds.service']
        self.assertIn('MemoryMax=512M', worker)
        self.assertIn('TimeoutStartSec=90', worker)
        self.assertIn('NoNewPrivileges=true', worker)
        self.assertIn('cscompanion.feed_jobs', worker)
        self.assertNotIn('feed_jobs', units['guardian1-refresh.service'])
        self.assertIn('OnUnitActiveSec=30s', units['guardian1-feeds.timer'])

    def test_feed_database_is_consistently_included_in_backup_restore(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.object(lifecycle, 'state_dir', return_value=Path(td)):
            path = Path(td)/'feeds.db'
            db = sqlite3.connect(path); db.execute('PRAGMA journal_mode=WAL')
            db.execute('CREATE TABLE marker(value TEXT)'); db.execute("INSERT INTO marker VALUES('before')"); db.commit()
            self.assertTrue(lifecycle.dump_database())
            db.execute("UPDATE marker SET value='after'"); db.commit(); db.close()
            self.assertTrue(lifecycle.restore_database())
            restored = sqlite3.connect(path)
            try: self.assertEqual(restored.execute('SELECT value FROM marker').fetchone()[0], 'before')
            finally: restored.close()

    def test_restore_stops_feed_timer_and_writer_before_database_copy(self):
        calls = []
        with mock.patch.object(lifecycle,'prepare_dirs'), mock.patch.object(lifecycle,'module_id',return_value='guardian1'), \
             mock.patch.object(lifecycle,'systemctl',fake_systemd.FakeSystemd(calls=calls)), \
             mock.patch.object(lifecycle,'restore_database',side_effect=lambda: calls.append(('copy',))), \
             mock.patch.object(actions,'load_config',return_value={'role':''}):
            actions.restore_module({})
        stopped = calls[0]
        self.assertEqual(stopped[0], 'stop')
        self.assertIn('guardian1-feeds.timer', stopped)
        self.assertIn('guardian1-feeds.service', stopped)
        self.assertEqual(calls[-1], ('copy',))


    def test_restore_serializes_with_manual_feed_actions_before_copy(self):
        import contextlib
        locked=[]
        @contextlib.contextmanager
        def lock(*args,**kwargs):
            locked.append(True)
            try:yield
            finally:locked.pop()
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {'AGENT_STATE_DIR':td}), \
             mock.patch.object(lifecycle,'prepare_dirs'),mock.patch.object(lifecycle,'module_id',return_value='guardian1'), \
             mock.patch.object(lifecycle,'systemctl',fake_systemd.FakeSystemd()),mock.patch.object(actions,'load_config',return_value={'role':''}), \
             mock.patch('cscompanion.feed_jobs.operation_lock',side_effect=lock), \
             mock.patch.object(lifecycle,'restore_database',side_effect=lambda:self.assertEqual(locked,[True])):
            (Path(td)/'backup').mkdir();(Path(td)/'backup/feeds.db').touch()
            actions.restore_module({})

    def test_feed_runtime_directory_is_writable_inside_service_hardening(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {'MODULE_ID':'guardian1','AGENT_STATE_DIR':td}), \
             mock.patch.object(lifecycle,'image',return_value='image'),mock.patch.object(lifecycle.discovery,'journal_dirs',return_value=[]):
            text=lifecycle.units()['guardian1-feeds.service']
        self.assertIn('RuntimeDirectory=guardian-feeds',text)
        self.assertIn('RuntimeDirectoryPreserve=yes',text)

    def test_feed_error_is_reported_only_after_existing_core_services_are_started(self):
        calls=[]
        class Result:
            returncode=0
        with mock.patch.object(lifecycle,'module_id',return_value='guardian1'), \
             mock.patch.object(lifecycle,'prepare_dirs'), \
             mock.patch.object(lifecycle.render,'render_all',return_value={'restart':False,'reload':False,'bouncer':False,'found':{}}), \
             mock.patch.object(lifecycle,'wait_lapi'),mock.patch.object(lifecycle,'wait_agent'), \
             mock.patch.object(lifecycle,'ensure_community',return_value=False),mock.patch.object(lifecycle,'sync_allowlist'), \
             mock.patch.object(lifecycle,'apply_samba_audit'), \
             mock.patch.object(lifecycle,'systemctl',side_effect=lambda *a,**k: calls.append(a) or Result()), \
             mock.patch.object(lifecycle,'apply_feed_policy',side_effect=RuntimeError('test feed failure')):
            with self.assertRaises(RuntimeError):lifecycle.apply({'role':'hub'})
        self.assertIn(('enable','--now','guardian1-gateway.service','guardian1-sync.service'),calls)

    def test_prepared_rollback_does_not_recreate_optional_feed_units(self):
        state = lifecycle.state_dir()
        (state / 'feed-rollback-prepared').write_text('{}')
        directory = state / 'units'
        directory.mkdir()
        with mock.patch.object(lifecycle, 'UNIT_DIR', directory), \
             mock.patch.object(lifecycle, 'units', return_value={
                 'guardian1.service': 'core', 'guardian1-feeds.service': 'worker',
                 'guardian1-feeds.timer': 'timer'}), \
             mock.patch.object(lifecycle, 'systemctl'):
            lifecycle.install_units()
        self.assertEqual(sorted(p.name for p in directory.iterdir()), ['guardian1.service'])

    def test_unit_installation_and_rollback_are_one_serialized_transition(self):
        import contextlib
        import io
        import threading
        state = lifecycle.state_dir()
        directory = state / 'units'
        directory.mkdir()
        entered, release, prepared = threading.Event(), threading.Event(), threading.Event()
        errors = []
        write = lifecycle.atomic_write
        def write_unit(path, text, mode):
            if path.name == 'guardian1-feeds.service':
                entered.set()
                if not release.wait(5):
                    raise RuntimeError('test installation stalled')
            return write(path, text, mode)
        def install():
            try:
                lifecycle.install_units()
            except BaseException as exc:
                errors.append(type(exc).__name__)
        def rollback():
            try:
                actions.prepare_feed_rollback({'confirm': True})
                prepared.set()
            except BaseException as exc:
                errors.append(type(exc).__name__)
        with mock.patch.object(lifecycle, 'UNIT_DIR', directory), \
             mock.patch.object(lifecycle, 'atomic_write', side_effect=write_unit), \
             mock.patch.object(lifecycle, 'systemctl', return_value=mock.Mock(returncode=0, stdout='loaded')), \
             mock.patch('cscompanion.feed_runtime.cleanup'), contextlib.redirect_stdout(io.StringIO()):
            installer = threading.Thread(target=install)
            preparer = threading.Thread(target=rollback)
            installer.start()
            try:
                self.assertTrue(entered.wait(3))
                preparer.start()
                self.assertFalse(prepared.wait(.1), 'rollback completed while unit installation was live')
            finally:
                release.set()
                installer.join(5)
                if preparer.ident is not None:
                    preparer.join(5)
        self.assertFalse(installer.is_alive() or preparer.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(prepared.is_set())
        self.assertTrue((directory / 'guardian1.service').exists())
        self.assertFalse(any(directory.glob('guardian1-feeds.*')))

    def test_rollback_winning_before_late_optional_install_cannot_rearm_feeds(self):
        import contextlib
        import io
        import threading
        cfg = {'role': 'hub', 'allowlist': []}
        calls, _ = self.apply_fixture({'state': 'empty'}, cfg)
        core_ready, release = threading.Event(), threading.Event()
        errors, results = [], []
        def wait_agent():
            core_ready.set()
            if not release.wait(5):
                raise RuntimeError('test core readiness stalled')
        def apply():
            try:
                results.append(lifecycle.apply(cfg, restart=True))
            except BaseException as exc:
                errors.append(repr(exc))
        with mock.patch.object(lifecycle, 'wait_agent', side_effect=wait_agent), \
             mock.patch.object(lifecycle, 'systemctl', side_effect=lambda *a, **k:
                               calls.append(a) or mock.Mock(returncode=0, stdout='loaded')), \
             mock.patch('cscompanion.feed_runtime.cleanup'), contextlib.redirect_stdout(io.StringIO()):
            thread = threading.Thread(target=apply)
            thread.start()
            try:
                self.assertTrue(core_ready.wait(3))
                actions.prepare_feed_rollback({'confirm': True})
            finally:
                release.set()
                thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(results[0]['feeds']['state'], 'rollback_prepared')
        self.assertTrue((lifecycle.state_dir() / 'feed-rollback-prepared').exists())
        self.assertTrue((lifecycle.UNIT_DIR / 'guardian1.service').exists())
        self.assertFalse(any(lifecycle.UNIT_DIR.glob('guardian1-feeds.*')))
        self.assertIn(('restart', 'guardian1.service'), calls)
        self.assertIn(('restart', 'guardian1-bouncer.service'), calls)
        self.assertNotIn(('enable', '--now', 'guardian1-feeds.timer'), calls)
        lifecycle.apply_feed_policy.assert_not_called()

    def test_prepared_rollback_preserves_core_without_rearming_feeds(self):
        (lifecycle.state_dir() / 'feed-rollback-prepared').write_text('{}')
        cfg = {'role': 'hub', 'allowlist': ['1.1.1.1']}
        calls, sync = self.apply_fixture({'state': 'applied'}, cfg)
        result = lifecycle.apply(cfg)
        self.assertEqual(result['feeds']['state'], 'rollback_prepared')
        lifecycle.apply_feed_policy.assert_not_called()
        self.assertNotIn(('enable', '--now', 'guardian1-feeds.timer'), calls)
        self.assertIn(('enable', '--now', 'guardian1-gateway.service', 'guardian1-sync.service'), calls)
        self.assertEqual(sync.call_args.args[0]['allowlist'], ['1.1.1.1'])

class FeedActionsTests(unittest.TestCase):
    def test_ip_inspection_action_is_registered_without_public_gateway_route(self):
        self.assertIn('inspect-address', actions.ACTIONS)
        import contextlib, io
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {'AGENT_STATE_DIR':td}), \
             mock.patch.object(actions, 'load_config', return_value={'role':'hub','allowlist':[]}), \
             mock.patch('cscompanion.diagnostics.inspect_address', return_value={'address':'8.8.8.8','claims':[]}) as explain, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            actions.ACTIONS['inspect-address']({'address':'8.8.8.8'})
        self.assertEqual(json.loads(output.getvalue())['address'],'8.8.8.8')
        explain.assert_called_once()

    def test_all_new_action_inputs_are_explicit_and_bounded(self):
        root = Path(__file__).resolve().parents[1]
        for name in ('inspect-address','list-feeds','configure-feed','remove-feed','refresh-feed','suppress-feed'):
            with self.subTest(name=name):
                path = root/'imageroot/actions'/name/'validate-input.json'
                self.assertTrue(path.exists(), 'new NS8 action schema is missing')
                schema = json.loads(path.read_text())
                self.assertFalse(schema['additionalProperties'])
                self.assertEqual(schema['type'], 'object')
                if name!='list-feeds': self.assertTrue(schema['required'])

if __name__ == '__main__': unittest.main()
