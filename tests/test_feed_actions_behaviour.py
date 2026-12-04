import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from cscompanion import actions, lifecycle


class FeedActionBehaviourTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name)
        self.env = mock.patch.dict(os.environ, {'AGENT_STATE_DIR': str(self.state), 'MODULE_ID':'guardian1'})
        self.env.start()
        self.config = mock.patch.object(actions, 'load_config', return_value={'role':'hub','allowlist':['9.9.9.9']})
        self.config.start()
        self.addCleanup(self.tmp.cleanup); self.addCleanup(self.env.stop); self.addCleanup(self.config.stop)

    def call(self, name, request):
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()) as out:
            actions.ACTIONS[name](request)
        return json.loads(out.getvalue()) if out.getvalue() else None

    def test_list_defaults_off_without_creating_feed_database_or_using_nft(self):
        with mock.patch('cscompanion.feed_runtime.status', side_effect=AssertionError('unexpected nft read')):
            out = self.call('list-feeds', {})
        self.assertEqual(out['feeds'], [])
        self.assertFalse((self.state/'feeds.db').exists())

    def test_configure_remove_are_owned_and_reconciled_without_lapi_calls(self):
        with mock.patch('cscompanion.feed_runtime.reconcile',return_value={'state':'applied'}) as apply, \
             mock.patch.object(lifecycle, 'cscli', side_effect=AssertionError('feed exported to LAPI')):
            first = self.call('configure-feed', {'id':'first','url':'https://example.org/a'})
            self.assertFalse(first['enabled']); self.assertFalse(first['enforce'])
            self.call('configure-feed', {'id':'other','url':'https://example.org/b'})
            self.call('remove-feed', {'id':'first'})
            rows=self.call('list-feeds', {})['feeds']
        self.assertEqual([r['id'] for r in rows],['other'])
        self.assertEqual(apply.call_count,3)

    def test_refresh_uses_separate_bounded_job(self):
        with mock.patch('cscompanion.feed_jobs.run_once',return_value={'downloaded':False,'runtime':{'state':'unknown'}}) as job:
            self.call('refresh-feed', {'id':'source'})
        self.assertEqual(job.call_args.kwargs['force_id'],'source')

    def test_suppression_changes_only_named_feed_and_applies_policy(self):
        from cscompanion.feeds import FeedStore
        store=FeedStore(self.state)
        for name in ('first','other'):
            f=store.configure({'id':name,'url':'https://example.org/'+name,'enabled':True,'enforce':True},now=100)
            store.replace(name,['8.8.8.8'],expected_revision=f['revision'],now=100)
        with mock.patch('cscompanion.feed_runtime.reconcile',return_value={'state':'applied'}), \
             mock.patch('cscompanion.feeds.time.time',return_value=110):
            self.call('suppress-feed', {'id':'first','address':'8.8.8.8','duration':30})
        found={r['id']:r for r in store.query('8.8.8.8',now=120)}
        self.assertTrue(found['first']['suppressed']);self.assertTrue(found['other']['effective'])

    def test_configure_waiting_for_lock_cannot_restore_old_allowlist(self):
        import contextlib, threading
        from cscompanion import feed_jobs
        entered, release = threading.Event(), threading.Event()
        original = feed_jobs.operation_lock
        errors, seen = [], []
        @contextlib.contextmanager
        def delayed(*a, **kw):
            entered.set()
            if not release.wait(5): raise AssertionError('lock test stalled')
            with original(*a, **kw): yield
        def worker():
            try: self.call('configure-feed', {'id':'first','url':'https://example.org/a'})
            except BaseException as e: errors.append(e)
        with mock.patch.object(feed_jobs,'operation_lock',side_effect=delayed), \
             mock.patch('cscompanion.feed_runtime.reconcile',side_effect=lambda state, allowlist: seen.append(allowlist) or {'state':'applied'}):
            thread=threading.Thread(target=worker);thread.start()
            self.assertTrue(entered.wait(5))
            actions.load_config.return_value={'role':'hub','allowlist':['1.1.1.1']}
            release.set();thread.join(5)
        self.assertFalse(thread.is_alive());self.assertEqual(errors,[])
        self.assertEqual(seen,[['1.1.1.1']])

    def test_feed_transition_failure_is_sanitized_and_desired_state_is_saved(self):
        from cscompanion.feeds import FeedStore
        for state in ('error','unknown'):
            with self.subTest(state=state), mock.patch('cscompanion.feed_runtime.reconcile',return_value={'state':state,'error':'PRIVATE'}):
                with self.assertRaisesRegex(RuntimeError,'^Feed policy application failed$'):
                    self.call('configure-feed', {'id':'first','url':'https://example.org/a'})
        self.assertEqual(FeedStore(self.state).list_feeds()[0]['id'],'first')

    def test_prepare_rollback_requires_literal_confirmation_without_side_effects(self):
        self.assertIn('prepare-feed-rollback',actions.ACTIONS)
        with mock.patch.object(lifecycle,'systemctl') as ctl:
            for request in ({},{'confirm':False},{'confirm':1},{'confirm':'true'}):
                with self.assertRaises(RuntimeError): self.call('prepare-feed-rollback',request)
            ctl.assert_not_called()
        self.assertFalse((self.state/'feeds.db').exists())

    def test_prepare_rollback_disables_all_feeds_and_removes_only_owned_units(self):
        from cscompanion.feeds import FeedStore
        store=FeedStore(self.state)
        for name in ('a','b'):
            store.configure(dict(id=name,url='https://example.org/'+name,enabled=True,enforce=True))
        units=self.state/'units';units.mkdir()
        for name in ('guardian1-feeds.timer','guardian1-feeds.service','guardian1.service','other-feeds.service'):
            (units/name).write_text('unit')
        calls=[]
        def ctl(*args,**kw):
            calls.append(args)
            return mock.Mock(returncode=0,stdout='loaded\n')
        def cleanup(*args,**kw):
            self.assertTrue(all(not r['enabled'] and not r['enforce'] for r in store.list_feeds()))
            self.assertTrue((units/'guardian1-feeds.service').exists())
            calls.append(('cleanup',))
        self.assertIn('prepare-feed-rollback',actions.ACTIONS)
        with mock.patch.object(lifecycle,'UNIT_DIR',units),mock.patch.object(lifecycle,'systemctl',side_effect=ctl), \
             mock.patch('cscompanion.feed_runtime.cleanup',side_effect=cleanup):
            out=self.call('prepare-feed-rollback',{'confirm':True})
        self.assertEqual(out,dict(prepared=True,firewall_absent=True,units_removed=True))
        self.assertEqual(sorted(p.name for p in units.iterdir()),['guardian1.service','other-feeds.service'])
        self.assertLess(calls.index(('disable','--now','guardian1-feeds.service')),calls.index(('cleanup',)))
        self.assertEqual(calls[-1],('daemon-reload',))
        self.assertTrue((self.state/'feed-rollback-prepared').exists())
        for name,request in [('configure-feed',dict(id='new',url='https://example.org/new')),('remove-feed',{'id':'a'}),
                             ('refresh-feed',{'id':'a'}),('suppress-feed',dict(id='a',address='8.8.8.8',duration=60))]:
            with self.subTest(name=name),self.assertRaises(RuntimeError):self.call(name,request)
        self.assertEqual({r['id'] for r in store.list_feeds()},{'a','b'})

    def test_prepare_rollback_never_reports_success_after_cleanup_or_systemctl_failure(self):
        import subprocess
        self.assertIn('prepare-feed-rollback',actions.ACTIONS)
        units=self.state/'units';units.mkdir()
        (units/'guardian1-feeds.service').write_text('unit')
        with mock.patch.object(lifecycle,'UNIT_DIR',units), \
             mock.patch.object(lifecycle,'systemctl',return_value=mock.Mock(returncode=0,stdout='loaded')), \
             mock.patch('cscompanion.feed_runtime.cleanup',side_effect=RuntimeError('PRIVATE')):
            with self.assertRaisesRegex(RuntimeError,'^Feed rollback preparation failed$'):
                self.call('prepare-feed-rollback',{'confirm':True})
        self.assertTrue((units/'guardian1-feeds.service').exists())
        with mock.patch.object(lifecycle,'UNIT_DIR',units), \
             mock.patch.object(lifecycle,'systemctl',side_effect=subprocess.CalledProcessError(1,['systemctl'])), \
             mock.patch('cscompanion.feed_runtime.cleanup') as cleanup:
            with self.assertRaisesRegex(RuntimeError,'^Feed rollback preparation failed$'):
                self.call('prepare-feed-rollback',{'confirm':True})
            cleanup.assert_not_called()

    def test_prepare_rollback_accepts_absent_optional_units_on_fresh_install(self):
        self.assertIn('prepare-feed-rollback',actions.ACTIONS)
        with mock.patch.object(lifecycle,'UNIT_DIR',self.state/'absent-units'), \
             mock.patch.object(lifecycle,'systemctl',return_value=mock.Mock(returncode=0,stdout='not-found')) as ctl, \
             mock.patch('cscompanion.feed_runtime.cleanup') as cleanup:
            out=self.call('prepare-feed-rollback',{'confirm':True})
        self.assertTrue(out['prepared']);cleanup.assert_called_once()
        self.assertFalse(any(c.args[0]=='disable' for c in ctl.call_args_list))
        self.assertFalse((self.state/'feeds.db').exists())

    def test_prepare_rollback_fences_and_syncs_before_service_changes_under_lock(self):
        from cscompanion import feed_jobs
        import fcntl
        events=[]
        original_fsync=os.fsync
        def sync(fd):
            events.append('sync')
            return original_fsync(fd)
        def ctl(*args, **kw):
            self.assertTrue((self.state/'feed-rollback-prepared').exists())
            self.assertGreaterEqual(events.count('sync'),2)
            fd=os.open(self.state/'feed-jobs.lock',os.O_RDWR)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:os.close(fd)
            return mock.Mock(returncode=0,stdout='loaded')
        with mock.patch.object(lifecycle,'UNIT_DIR',self.state/'units'), \
             mock.patch.object(lifecycle,'systemctl',side_effect=ctl), \
             mock.patch.object(feed_jobs.os,'fsync',side_effect=sync), \
             mock.patch('cscompanion.feed_runtime.cleanup'):
            self.call('prepare-feed-rollback',{'confirm':True})

    def test_prepare_rollback_sync_failure_cannot_disable_services(self):
        with mock.patch('cscompanion.feed_jobs.os.fsync',side_effect=OSError('PRIVATE')), \
             mock.patch.object(lifecycle,'systemctl') as ctl:
            with self.assertRaisesRegex(RuntimeError,'^Feed rollback preparation failed$'):
                self.call('prepare-feed-rollback',{'confirm':True})
            ctl.assert_not_called()
        self.assertTrue((self.state/'feed-rollback-prepared').exists())

    def test_prepare_rollback_nonzero_disable_preserves_units_and_fence(self):
        units=self.state/'units';units.mkdir()
        (units/'guardian1-feeds.service').write_text('unit')
        def ctl(*args,**kw):
            return mock.Mock(returncode=1 if args[0]=='disable' else 0,stdout='loaded')
        with mock.patch.object(lifecycle,'UNIT_DIR',units), \
             mock.patch.object(lifecycle,'systemctl',side_effect=ctl), \
             mock.patch('cscompanion.feed_runtime.cleanup') as cleanup:
            with self.assertRaisesRegex(RuntimeError,'^Feed rollback preparation failed$'):
                self.call('prepare-feed-rollback',{'confirm':True})
            cleanup.assert_not_called()
        self.assertTrue((units/'guardian1-feeds.service').exists())
        self.assertTrue((self.state/'feed-rollback-prepared').exists())

    def test_destroy_stops_workers_before_removing_only_feed_table(self):
        (self.state/'feeds.db').touch()
        calls=[]
        with mock.patch.object(lifecycle,'restore_samba_audit'), \
             mock.patch.object(actions,'load_config',return_value={'role':'member'}), \
             mock.patch.object(lifecycle,'remove_units',side_effect=lambda:calls.append('stop')), \
             mock.patch('cscompanion.feed_runtime.cleanup',side_effect=lambda *a,**k:calls.append('cleanup')):
            actions.destroy_module({})
        self.assertEqual(calls,['stop','cleanup'])
