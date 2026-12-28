"""Real SQLite/manual-worker concurrency; systemd and nft are explicit recording seams."""
import fake_systemd
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock
from cscompanion import actions, feed_jobs, lifecycle
from cscompanion.feeds import FeedStore


class ConcurrentFeedLifecycle(unittest.TestCase):
    def test_core_enable_and_restart_do_not_wait_for_feed_operation_lock(self):
        import contextlib
        for restart in (False, True):
            with self.subTest(restart=restart), tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as stack:
                state = Path(td)
                directory = state / 'units'
                directory.mkdir()
                stack.enter_context(mock.patch.dict(os.environ, {
                    'AGENT_STATE_DIR': td, 'MODULE_ID': 'guardian1',
                    'GUARDIAN_ENGINE_IMAGE': 'test-engine',
                    'CROWDSEC_FIREWALL_BOUNCER_IMAGE': 'test-bouncer'}))
                stack.enter_context(mock.patch.object(lifecycle, 'UNIT_DIR', directory))
                stack.enter_context(mock.patch.object(lifecycle.discovery, 'journal_dirs', return_value=[]))
                stack.enter_context(mock.patch.object(lifecycle.render, 'render_all', return_value={
                    'restart': False, 'reload': False, 'bouncer': False, 'found': {}}))
                for name in ('wait_lapi', 'wait_agent', 'apply_samba_audit', 'sync_allowlist'):
                    stack.enter_context(mock.patch.object(lifecycle, name))
                stack.enter_context(mock.patch.object(lifecycle, 'ensure_community', return_value=False))
                cfg = {'role': 'hub', 'allowlist': []}
                stack.enter_context(mock.patch.object(lifecycle, 'load_config', return_value=cfg))
                stack.enter_context(mock.patch.object(lifecycle, 'apply_feed_policy', return_value={'state': 'empty'}))
                core_ready, finished = threading.Event(), threading.Event()
                calls, errors = [], []
                def systemctl(*args, **kwargs):
                    calls.append(args)
                    if args == ('enable', '--now', 'guardian1-gateway.service', 'guardian1-sync.service'):
                        core_ready.set()
                    return mock.Mock(returncode=1 if args[0] == 'is-active' else 0)
                stack.enter_context(mock.patch.object(lifecycle, 'systemctl', side_effect=systemctl))
                def apply():
                    try:
                        lifecycle.apply(cfg, restart=restart)
                    except BaseException as exc:
                        errors.append(repr(exc))
                    finally:
                        finished.set()
                thread = threading.Thread(target=apply)
                try:
                    with feed_jobs.operation_lock(state, blocking=True):
                        thread.start()
                        self.assertTrue(core_ready.wait(2), 'feed lock blocked independent core startup')
                        self.assertIn(('enable', 'guardian1.service'), calls)
                        self.assertIn(('restart', 'guardian1.service'), calls)
                        self.assertIn(('restart', 'guardian1-bouncer.service'), calls)
                        self.assertTrue((directory / 'guardian1.service').exists())
                        self.assertFalse((directory / 'guardian1-feeds.service').exists())
                        self.assertFalse(finished.is_set(), 'optional phase must wait for feed lock')
                finally:
                    thread.join(5)
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors, [])
                self.assertTrue((directory / 'guardian1-feeds.service').exists())
                self.assertIn(('enable', '--now', 'guardian1-feeds.timer'), calls)


class ConcurrentFeedRestore(unittest.TestCase):
    def test_backup_restore_waits_for_manual_refresh_and_rebuilds_saved_policy(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {'AGENT_STATE_DIR':td,'MODULE_ID':'guardian1'}):
            state=Path(td); store=FeedStore(state)
            row=store.configure({'id':'source','url':'https://example.org/a','enabled':True,'enforce':True},now=1000)
            store.replace('source',['8.8.8.8'],expected_revision=row['revision'],now=1000)
            with mock.patch.object(lifecycle,'state_dir',return_value=state):
                self.assertTrue(lifecycle.dump_database())
            entered=threading.Event(); release=threading.Event(); restored=threading.Event()
            policies=[]; errors=[]; observed=[]
            def apply(*args,**kwargs):
                policies.append(FeedStore(state).snapshot(now=1002)['networks'])
                return {'state':'applied'}
            def fetch(url):
                entered.set()
                if not release.wait(5):raise RuntimeError('test release timeout')
                return ['9.9.9.9']
            def writer():
                try: feed_jobs.run_once(state,{'allowlist':[]},store=store,fetch=fetch,apply=apply,now=1001,force_id='source')
                except BaseException as exc:errors.append(type(exc).__name__)
            def restore():
                try:actions.restore_module({});restored.set()
                except BaseException as exc:errors.append(type(exc).__name__)
            def reader():
                try:
                    for _ in range(50):
                        rows=store.list_feeds(now=1002)
                        observed.append(rows[0]['count'])
                        store.query('8.8.8.8',now=1002)
                except BaseException as exc:errors.append(type(exc).__name__)
            cfg={'role':'hub','allowlist':[]}
            # Native writer ordering is real; only external systemd/routing/kernel calls are recorded.
            with mock.patch.object(lifecycle,'prepare_dirs'),mock.patch.object(lifecycle,'module_id',return_value='guardian1'), \
                 mock.patch.object(lifecycle,'systemctl',fake_systemd.FakeSystemd()),mock.patch.object(lifecycle,'route'), \
                 mock.patch.object(actions,'load_config',return_value=cfg), \
                 mock.patch.object(feed_jobs,'load_config',return_value=cfg), \
                 mock.patch.object(lifecycle,'apply',side_effect=lambda *a,**k:apply()):
                threads=[threading.Thread(target=writer),threading.Thread(target=restore),threading.Thread(target=reader)]
                try:
                    threads[0].start();self.assertTrue(entered.wait(3))
                    threads[1].start();threads[2].start()
                    self.assertFalse(restored.wait(.05),'restore copied over a live manual writer')
                finally:
                    release.set()
                    for thread in threads:
                        if thread.ident is not None:thread.join(8)
                self.assertFalse(any(t.is_alive() for t in threads))
            self.assertEqual(errors,[])
            self.assertTrue(restored.is_set())
            self.assertTrue(observed);self.assertEqual(set(observed),{1})
            self.assertEqual(policies[-1],['8.8.8.8'])
            self.assertTrue(store.query('8.8.8.8',now=1002)[0]['effective'])
            self.assertEqual(store.query('9.9.9.9',now=1002),[])


if __name__=='__main__':unittest.main()
