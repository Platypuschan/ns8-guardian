"""Feed firewall unit contracts. Real nft tests live separately."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from cscompanion import feed_runtime as runtime


class AbsentRunner:
    def __init__(self):
        self.calls = []

    def __call__(self, args, *, input=None):
        self.calls.append((args, input))
        return subprocess.CompletedProcess(args, 1, '', 'Error: No such file or directory')


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)

    def test_production_lock_uses_private_systemd_runtime_directory(self):
        from unittest.mock import MagicMock
        directory = MagicMock()
        with patch.object(runtime, 'Path', return_value=directory) as path, patch.object(runtime.fcntl, 'flock'):
            with runtime._lock(self.state, False):
                pass
        path.assert_called_once_with('/run/guardian-feeds')
        directory.mkdir.assert_called_once_with(mode=0o700, parents=True, exist_ok=True)
        directory.__truediv__.assert_called_once_with('writer.lock')

    def test_absent_default_does_not_create_table(self):
        runner = AbsentRunner()
        with patch.object(runtime, '_snapshot', return_value={'revision': 0, 'networks': []}):
            ack = runtime.reconcile(self.state, [], runner=runner, now=1000)
        self.assertEqual(ack['state'], 'inactive')
        self.assertEqual(runner.calls, [], 'default nofeeds must not even probe nft')
        self.assertIsNone(ack['applied_revision'])
        self.assertEqual(json.loads((self.state / 'feed-runtime.json').read_text())['checked_at'], 1000)

    def test_plan_normalizes_overlaps_and_splits_hash_from_interval(self):
        plan = runtime._plan(['8.8.8.8', '8.8.9.4/24', '8.8.9.128/25',
                              '2606:4700::1111', '2606:4700:1::/48'], ['10.0.0.0/8'])
        self.assertEqual(plan['v4h'], ['8.8.8.8'])
        self.assertEqual(plan['v4n'], ['8.8.9.0/24'])
        self.assertEqual(plan['v6h'], ['2606:4700::1111'])
        self.assertEqual(plan['a4'], ['10.0.0.0/8'])
        self.assertEqual(len(runtime._digest(plan)), 64)
        for invalid in ['10.0.0.1', '8.0.0.0/6', '0.0.0.0/0', '2001:db8::1',
                        'ff00::/8', '8.8.8.8; flush ruleset', 'fe80::1%lo']:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                runtime._plan([invalid], [])

    def test_adjacent_single_ips_stay_hash_entries(self):
        plan = runtime._plan(['8.8.8.8', '8.8.8.9'], [])
        self.assertEqual(plan['v4h'], ['8.8.8.8', '8.8.8.9'])
        self.assertEqual(plan['v4n'], [])

    def test_status_rejects_ack_without_kernel_validity(self):
        (self.state / 'feed-runtime.json').write_text(json.dumps({
            'state': 'applied', 'checked_at': 1000, 'expires_next': 1600,
            'applied_hash': 'a' * 64, 'metadata': {'generation': 'g_' + 'b' * 16}}))
        with patch.object(runtime, '_metadata', return_value=[]) as metadata, patch.object(runtime, '_verify', return_value={}):
            self.assertEqual(runtime.status(self.state, now=1001)['state'], 'unknown')
            metadata.assert_not_called()

    def test_status_expired_ack_is_stale_even_if_recent(self):
        (self.state / 'feed-runtime.json').write_text(json.dumps({
            'state': 'applied', 'checked_at': 1000, 'expires_next': 1001}))
        self.assertEqual(runtime.status(self.state, now=1002)['state'], 'stale')

    def test_snapshot_failure_retains_crash_recovery_ownership(self):
        (self.state / 'feed-runtime.json').write_text(json.dumps({'owns_table': True}))
        with patch.object(runtime, '_snapshot', side_effect=ValueError('bad snapshot')):
            ack = runtime.reconcile(self.state, [], runner=AbsentRunner(), now=1000)
        self.assertEqual(ack['state'], 'error')
        self.assertTrue(ack['owns_table'])

    def test_metadata_failure_is_not_absence(self):
        (self.state / 'feed-runtime.json').write_text(json.dumps({'owns_table': True, 'checked_at': 999}))
        def denied(args, *, input=None):
            return subprocess.CompletedProcess(args, 1, '', 'Operation not permitted')
        with patch.object(runtime, '_snapshot', return_value={'revision': 9, 'networks': []}):
            ack = runtime.reconcile(self.state, [], runner=denied, now=1000)
        self.assertEqual(ack['state'], 'error')
        self.assertFalse(ack['verified_metadata'])

    def test_snapshot_records_earliest_live_enforced_expiry(self):
        from cscompanion.feeds import FeedStore
        store = FeedStore(self.state)
        feed = store.configure({'id': 'alpha', 'url': 'https://example.com/feed',
                                'enabled': True, 'enforce': True, 'interval': 300, 'max_age': 600}, now=1000)
        store.replace('alpha', ['8.8.8.8'], expected_revision=feed['revision'], now=1000)
        snapshot = runtime._snapshot(self.state, 1100)
        self.assertEqual(snapshot['expires_next'], 1600)
        self.assertEqual(runtime._snapshot(self.state, 1700)['networks'], [])

    def test_status_never_trusts_saved_ack_without_readback(self):
        (self.state / 'feed-runtime.json').write_text(json.dumps({'state': 'applied', 'checked_at': 1000}))
        self.assertEqual(runtime.status(self.state, now=1001)['state'], 'unknown')
        self.assertEqual(runtime.status(self.state, now=1400)['state'], 'stale')
