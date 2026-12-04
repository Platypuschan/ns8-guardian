import tempfile
import unittest
from pathlib import Path
try:
    from cscompanion import diagnostics
except ImportError:
    diagnostics = None


class DiagnosisTests(unittest.TestCase):
    def test_ip_query_explains_all_overlapping_decisions_without_inventing_enforcement(self):
        self.assertIsNotNone(diagnostics, 'IP diagnostics backend is missing')
        rows = [
            {'id': 1, 'origin': 'cscli', 'scenario': 'local', 'scope': 'Ip', 'value': '8.8.8.8', 'duration': '30m', 'type': 'ban'},
            {'id': 2, 'origin': 'CAPI', 'scenario': 'community', 'scope': 'Range', 'value': '8.8.8.0/24', 'duration': '1h', 'type': 'ban'},
        ]
        calls = []
        with tempfile.TemporaryDirectory() as td:
            out = diagnostics.inspect_address(Path(td), {'allowlist': []}, '8.8.8.8',
                query=lambda ip: calls.append(ip) or rows,
                probe=lambda ip: {'state': 'unknown', 'checked_at': 100, 'counters': [], 'error': 'unavailable'}, now=100)
        self.assertEqual(calls, ['8.8.8.8'])
        self.assertEqual(len(out['claims']), 2)
        self.assertEqual(out['claims'][0]['expires_at'], 1900)
        self.assertEqual(out['enforcement']['state'], 'unknown')
        self.assertNotIn('ip_hits', out)

    def test_real_loopback_lapi_request_does_not_use_proxy_and_preserves_cidr_claims(self):
        import http.server, json, threading
        self.assertTrue(hasattr(diagnostics, 'query_decisions'), 'local LAPI client is missing')
        requests = []
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append((self.path, self.headers.get('X-Api-Key')))
                body = json.dumps([{'id': 8, 'scope': 'Range', 'value': '8.8.8.0/24', 'duration': '30m', 'origin': 'CAPI', 'scenario': 'community', 'type': 'ban'}]).encode()
                self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
            def log_message(self, *args): pass
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True); worker.start()
        try:
            rows = diagnostics.query_decisions('8.8.8.8', port=server.server_port, key='test-only')
        finally:
            server.shutdown(); server.server_close(); worker.join()
        self.assertEqual(len(rows), 1)
        self.assertEqual(requests, [('/v1/decisions?ip=8.8.8.8&limit=257', 'test-only')])

    def test_invalid_ip_is_rejected_before_backend_io(self):
        calls = []
        with tempfile.TemporaryDirectory() as td, self.assertRaises(ValueError):
            diagnostics.inspect_address(Path(td), {}, 'not-an-ip', query=lambda ip: calls.append(ip), probe=lambda ip: {})
        self.assertFalse(calls)

    def test_api_failure_keeps_diagnosis_unknown_instead_of_reporting_unblocked(self):
        def unavailable(ip): raise RuntimeError('credential must not leak')
        with tempfile.TemporaryDirectory() as td:
            out = diagnostics.inspect_address(Path(td), {}, '8.8.8.8', query=unavailable,
                probe=lambda ip: {'state': 'unknown', 'counters': [], 'error': ''}, now=100)
        self.assertEqual(out['enforcement']['state'], 'unknown')
        self.assertTrue(out['warnings'])
        self.assertNotIn('credential must not leak', str(out))

    def test_bouncer_counters_alone_do_not_prove_ip_enforcement(self):
        import json, subprocess
        self.assertTrue(hasattr(diagnostics, 'probe_bouncer'), 'bouncer readback is missing')
        calls = []
        def runner(args):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0, json.dumps({'nftables': [{'counter': {'name':'cscli', 'packets':12, 'bytes':60}}]}), '')
        result = diagnostics.probe_bouncer('8.8.8.8', runner=runner, now=100)
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual(result['checked_at'], 100)
        self.assertEqual(len(result['counters']), 1)
        self.assertTrue(all('-t' in args for args in calls))


    def test_slow_progress_cannot_extend_the_absolute_lapi_deadline(self):
        import http.server,threading,time
        from unittest.mock import patch
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body=b'['+b' '*12+b']'
                self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers()
                try:
                    for byte in body:
                        self.wfile.write(bytes([byte]));self.wfile.flush();time.sleep(.03)
                except (BrokenPipeError,ConnectionResetError):pass
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        server.daemon_threads=True
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        try:
            with patch.object(diagnostics,'QUERY_TIMEOUT',.1,create=True):
                started=time.monotonic()
                with self.assertRaises(RuntimeError):diagnostics.query_decisions('8.8.8.8',port=server.server_port,key='test-only')
                self.assertLess(time.monotonic()-started,.3)
        finally:server.shutdown();server.server_close();worker.join()

    def test_mapped_ipv6_uses_the_same_ipv4_policy_and_kernel_family(self):
        calls=[]
        with tempfile.TemporaryDirectory() as td:
            out=diagnostics.inspect_address(Path(td),{'allowlist':['8.8.8.8']},'::ffff:8.8.8.8',
                query=lambda ip:calls.append(ip) or [],probe=lambda ip:{'state':'unknown','counters':[]},now=100)
        self.assertEqual(out['address'],'8.8.8.8')
        self.assertEqual(calls,['8.8.8.8'])
        self.assertTrue(out['allowlisted'])

    def test_feed_claims_are_explained_without_export_and_keep_dryrun_separate(self):
        from cscompanion.feeds import FeedStore
        with tempfile.TemporaryDirectory() as td:
            state=Path(td); store=FeedStore(state)
            row=store.configure({'id':'preview','url':'https://example.org/a','enabled':True},now=100)
            store.replace('preview',['8.8.8.0/24'],expected_revision=row['revision'],now=100)
            from unittest.mock import patch
            with patch('cscompanion.feed_runtime.status', return_value={'state':'unknown'}):
                out=diagnostics.inspect_address(state,{'allowlist':[]},'8.8.8.8',query=lambda ip:[],
                    probe=lambda ip:{'state':'unknown','counters':[]},now=110)
        self.assertEqual(len(out['claims']),1)
        claim=out['claims'][0]
        self.assertEqual((claim['kind'],claim['source'],claim['scope'],claim['value']),('feed','preview','Range','8.8.8.0/24'))
        self.assertFalse(claim['effective'])
        self.assertEqual(out['feed_enforcement']['state'],'unknown')

    def test_only_active_matching_bans_are_effective_even_for_malformed_lapi_rows(self):
        rows=[
            {'id':1,'origin':'test','value':'8.8.8.8','scope':'Ip','duration':'-1s','type':'ban'},
            {'id':2,'origin':'test','value':'9.9.9.9','scope':'Ip','duration':'1h','type':'ban'},
            {'id':3,'origin':'test','value':'8.8.8.8','scope':'Ip','duration':'1h','type':'captcha'},
            {'id':4,'origin':'test','value':'invalid','scope':'Range','duration':'1h','type':'ban'}]
        with tempfile.TemporaryDirectory() as td:
            out=diagnostics.inspect_address(Path(td),{},'8.8.8.8',query=lambda ip:rows,
                probe=lambda ip:{'state':'unknown','counters':[]},now=100)
        self.assertFalse(any(c['effective'] for c in out['claims']))

if __name__ == '__main__': unittest.main()
