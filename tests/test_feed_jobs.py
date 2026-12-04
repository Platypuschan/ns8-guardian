import tempfile
import unittest
from pathlib import Path
try:
    from cscompanion import feed_jobs
except ImportError:
    feed_jobs = None


class JobsTests(unittest.TestCase):
    def test_failed_download_still_reconciles_expiry_and_does_not_replace_claims(self):
        self.assertIsNotNone(feed_jobs, 'independent feed scheduler is missing')
        calls = []
        class Store:
            def list_feeds(self, now=None):
                return [{'id':'a','url':'https://example.org/a','revision':7,'enabled':True,'enforce':False,'interval':300,'last_success':1000}]
            def record_error(self, name, message, now=None): calls.append(('error', name))
            def replace(self, *args, **kw): calls.append(('replace',))
        def fetch(url):
            calls.append(('fetch',)); raise RuntimeError('private error text')
        def apply(state, allowlist, **kw): calls.append(('apply',)); return {'state':'applied'}
        with tempfile.TemporaryDirectory() as td:
            result = feed_jobs.run_once(Path(td), {'allowlist':[]}, store=Store(), fetch=fetch, apply=apply, now=1400)
        self.assertEqual(calls, [('apply',), ('fetch',), ('error','a'), ('apply',)])
        self.assertFalse(result['downloaded'])
        self.assertNotIn('private error text', str(result))

    def test_failed_feed_does_not_starve_other_due_sources(self):
        calls = []
        class Store:
            def list_feeds(self, now=None):
                return [dict(id=name,url='https://example.org/'+name,revision=1,enabled=True,enforce=False,interval=300,last_success=None) for name in ('a','b')]
            def record_error(self, *args, **kw): pass
            def replace(self, *args, **kw): calls.append(args[0])
        with tempfile.TemporaryDirectory() as td:
            for now in (1000, 1001):
                feed_jobs.run_once(Path(td), {}, store=Store(), fetch=lambda url: (_ for _ in ()).throw(RuntimeError()),
                    apply=lambda *a, **k: {}, now=now)
            import json
            attempts = json.loads((Path(td)/'feed-attempts.json').read_text())
        self.assertEqual(set(attempts), {'a','b'})

    def test_disabled_manual_refresh_never_downloads(self):
        class Store:
            def list_feeds(self, now=None):
                return [dict(id='a',url='https://example.org/a',revision=1,enabled=False,interval=300,last_success=None)]
        with tempfile.TemporaryDirectory() as td, self.assertRaises(ValueError):
            feed_jobs.run_once(Path(td), {}, store=Store(), fetch=lambda url: self.fail('disabled download'),
                apply=lambda *a, **k: {}, force_id='a', now=1000)

    def test_corrupt_retry_metadata_cannot_permanently_starve_feeds(self):
        import json
        class Store:
            def list_feeds(self, now=None):
                return [dict(id='a',url='https://example.org/a',revision=1,enabled=True,enforce=False,interval=300,last_success=None)]
            def replace(self,*a,**k): pass
        with tempfile.TemporaryDirectory() as td:
            (Path(td)/'feed-attempts.json').write_text(json.dumps({'a':'corrupt'}))
            out=feed_jobs.run_once(Path(td),{},store=Store(),fetch=lambda url:['8.8.8.8'],
                apply=lambda *a,**k:{'state':'inactive'},now=1000)
        self.assertTrue(out['downloaded'])

    def test_network_helper_is_isolated_and_returns_only_validated_entries(self):
        import os
        self.assertTrue(hasattr(feed_jobs, '_run_helper'), 'privilege-separated helper is missing')
        sources = {
            'cscompanion': '',
            'cscompanion.feed_transport': 'def download(url): return b"8.8.8.8"',
            'cscompanion.feeds': 'import os\ndef parse_feed(body):\n assert os.geteuid()!=0\n assert "HTTP_PROXY" not in os.environ\n return [body.decode()+"/32"]',
        }
        from unittest.mock import patch
        with patch.dict(os.environ, {'HTTP_PROXY':'http://proxy.invalid'}):
            out = feed_jobs._run_helper('https://example.org/a', sources=sources)
        self.assertEqual(out, ['8.8.8.8/32'])

class AuthorityTests(unittest.TestCase):
    def test_late_timer_and_manual_refresh_cannot_download_or_enforce_after_preparation(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as td:
            state=Path(td);(state/'feed-rollback-prepared').write_text('{}')
            apply,fetch=Mock(),Mock()
            result=feed_jobs.run_once(state,store=Mock(),apply=apply,fetch=fetch)
            self.assertEqual(result['runtime']['state'],'rollback_prepared')
            apply.assert_not_called();fetch.assert_not_called()
            with self.assertRaises(RuntimeError):feed_jobs.run_once(state,force_id='a',store=Mock(),apply=apply,fetch=fetch)
            with self.assertRaises(RuntimeError):feed_jobs.apply_current(state,apply=apply)
            apply.assert_not_called();fetch.assert_not_called()

    def test_helper_reaps_after_communicate_exception_even_if_group_kill_is_denied(self):
        import subprocess
        from unittest.mock import Mock,patch
        process=Mock(pid=1234)
        process.communicate.side_effect=OSError('PRIVATE')
        process.wait.return_value=-9
        with patch.object(feed_jobs.subprocess,'Popen',return_value=process), \
             patch.object(feed_jobs.os,'killpg',side_effect=PermissionError('PRIVATE')):
            with self.assertRaisesRegex(RuntimeError,'^Feed helper exceeded its execution deadline$'):
                feed_jobs._run_helper('https://example.org/a',sources={},timeout=0.1)
        process.kill.assert_called_once()
        process.wait.assert_called_once_with(timeout=2)

    def test_real_stalled_privilege_dropped_helper_is_killed_and_reaped(self):
        import os,subprocess
        from unittest.mock import patch
        if os.geteuid()!=0:self.skipTest('root privilege-drop probe')
        owned=[];popen=subprocess.Popen
        def spawn(*a,**kw):
            p=popen(*a,**kw);owned.append(p);return p
        sources={'cscompanion':'','cscompanion.feed_transport':'import time\ndef download(url): time.sleep(60)',
                 'cscompanion.feeds':'def parse_feed(body): return []'}
        try:
            with patch.object(feed_jobs.subprocess,'Popen',side_effect=spawn):
                with self.assertRaises(RuntimeError):feed_jobs._run_helper('https://example.org/a',sources=sources,timeout=0.15)
            self.assertEqual(len(owned),1)
            self.assertEqual(owned[0].returncode,-9)
            with self.assertRaises(ChildProcessError):os.waitpid(owned[0].pid,os.WNOHANG)
        finally:
            for p in owned:
                if p.poll() is None:p.kill();p.wait(timeout=2)

    def test_timer_reloads_authority_after_lock_and_before_each_reconcile(self):
        from unittest.mock import patch
        observed = []
        current = {'allowlist': ['9.9.9.9']}
        class Store:
            def list_feeds(self, **kw):
                return [dict(id='a',url='https://example.org/a',revision=1,enabled=True,interval=300,last_success=None)]
            def replace(self, *a, **kw): pass
        def fetch(url):
            current['allowlist'] = ['1.1.1.1']
            return ['8.8.8.8']
        with tempfile.TemporaryDirectory() as td, patch.object(feed_jobs, 'load_config', side_effect=lambda: current.copy()):
            feed_jobs.run_once(Path(td), {'allowlist': ['stale']}, store=Store(), fetch=fetch,
                apply=lambda state, allowlist, **kw: observed.append(allowlist) or {}, now=1000)
        self.assertEqual(observed, [['9.9.9.9'], ['1.1.1.1']])

    def test_settings_apply_does_not_trust_captured_config(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td, patch.object(feed_jobs, 'load_config', return_value={'allowlist':['1.1.1.1']}):
            out = feed_jobs.apply_current(Path(td), {'allowlist':['stale']}, apply=lambda state, allowlist: allowlist)
        self.assertEqual(out, ['1.1.1.1'])

if __name__ == '__main__': unittest.main()
