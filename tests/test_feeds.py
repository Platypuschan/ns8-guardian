"""Production feed contract tests: only public literals, independent provenance."""
import importlib
import contextlib
import unittest


class ParserTests(unittest.TestCase):
    def test_parser_limits_precede_dedup_and_empty_candidates_never_clear(self):
        from cscompanion.feeds import parse_feed
        self.assertEqual(parse_feed(b'8.8.8.8/32\n8.8.8.8\n'), ['8.8.8.8'])
        with self.assertRaises(ValueError):
            parse_feed(b'8.8.8.8\n' * 100001)
        with self.assertRaises(ValueError):
            parse_feed(b'#' * (16777216 + 1))
        with self.assertRaises(ValueError):
            parse_feed('\n'.join('8.%d.%d.0/24' % (i // 256, i % 256) for i in range(4097)).encode())

    def test_source_can_execute_without_a_package(self):
        import runpy
        from cscompanion import feeds
        standalone = runpy.run_path(feeds.__file__, run_name='guardian_feed_worker_parser')
        self.assertEqual(standalone['parse_feed'](b'8.8.8.8'), ['8.8.8.8'])

    def test_public_candidate_is_validated_as_a_whole(self):
        feeds = importlib.import_module('cscompanion.feeds')
        self.assertEqual(feeds.parse_feed(b'# comment\n8.8.8.8\n8.8.8.0/24\n8.8.8.8\n2606:4700:4700::1111\n'),
                         ['8.8.8.8', '8.8.8.0/24', '2606:4700:4700::1111'])
        for candidate in (b'', b'# only comment', b'8.8.8.8\n127.0.0.1', b'10.0.0.0/8',
                          b'0.0.0.0/0', b'2000::/3', b'8.8.8.8%eth0',
                          b'2606:4700::1%eth0', b'100.64.0.1', b'192.0.0.0/8',
                          b'2001:4860::/16', b'::ffff:8.8.8.8', b'8.8.8.8 junk',
                          b'http://8.8.8.8', b'8.8.8.8\xff'):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                feeds.parse_feed(candidate)


class StoreTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        from cscompanion import feeds
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = feeds.FeedStore(Path(self.tmp.name))

    def add(self, name='one', **values):
        return self.store.configure(dict(id=name, url='https://feeds.example/ips', **values), now=1000)

    def test_suppression_is_source_owned_and_subtracts_cidr_without_host_expansion(self):
        import ipaddress
        one = self.add(enabled=True, enforce=True)
        two = self.add('two', enabled=True, enforce=True)
        self.store.replace('one', ['8.8.8.0/24', '2606:4700::/32'], one['revision'], now=1001)
        self.store.replace('two', ['8.8.8.8'], two['revision'], now=1001)
        self.store.suppress('one', '8.8.8.8', 60, now=1002)
        self.store.suppress('one', '2606:4700::1', 60, now=1002)
        claims = self.store.query('8.8.8.8', now=1003)
        self.assertEqual([(c['id'], c['suppressed'], c['effective']) for c in claims],
                         [('one', True, False), ('two', False, True)])
        self.assertTrue(all(not c['effective'] for c in self.store.query('8.8.8.8', ['8.8.8.0/24'], now=1003)))
        self.store.remove('two')
        networks = self.store.snapshot(now=1003)['networks']
        self.assertLess(len(networks), 128)
        for ip in ('8.8.8.8', '2606:4700::1'):
            self.assertFalse(any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in networks))
        self.assertTrue(any(ipaddress.ip_address('8.8.8.9') in ipaddress.ip_network(n) for n in networks))
        self.assertEqual(self.store.snapshot(now=1062)['networks'], ['2606:4700::/32', '8.8.8.0/24'])
        self.assertFalse(self.store.query('8.8.8.8', now=1062)[0]['suppressed'])

    def test_refresh_cannot_exceed_reserved_suppression_budget(self):
        from unittest.mock import patch
        one = self.add(enabled=True, enforce=True)
        self.store.replace('one', ['8.8.8.8'], one['revision'], now=1001)
        self.store.suppress('one', '8.8.8.8', 60, now=1002)
        before = self.store.snapshot(now=1003)
        with patch('cscompanion.feeds.MAX_CIDRS', 4), self.assertRaises(ValueError):
            self.store.replace('one', ['8.8.8.0/24'], one['revision'], now=1003)
        self.assertEqual(self.store.snapshot(now=1003), before)

    def test_snapshot_includes_suppression_expiry_even_when_all_entries_hidden(self):
        one = self.add(enabled=True, enforce=True, interval=300, max_age=600)
        self.store.replace('one', ['8.8.8.8'], one['revision'], now=1001)
        self.store.suppress('one', '8.8.8.8', 60, now=1002)
        snapshot = self.store.snapshot(now=1003)
        self.assertEqual(snapshot['networks'], [])
        self.assertEqual(snapshot['expires_next'], 1062)
        self.assertEqual(self.store.snapshot(now=1062)['networks'], ['8.8.8.8'])
        self.assertEqual(self.store.snapshot(now=1062)['expires_next'], 1601)

    def test_snapshot_reports_absolute_earliest_contributing_expiry(self):
        self.assertIsNone(self.store.snapshot(now=1000)['expires_next'])
        one = self.add(enabled=True, enforce=True, interval=300, max_age=600)
        two = self.add('two', enabled=True, enforce=True, interval=300, max_age=900)
        self.store.replace('one', ['8.8.8.8'], expected_revision=one['revision'], now=1001)
        self.store.replace('two', ['1.1.1.1'], expected_revision=two['revision'], now=1001)
        self.assertEqual(self.store.snapshot(now=1002)['expires_next'], 1601)
        self.store.suppress('one', '8.8.8.8', 800, now=1002)
        self.assertEqual(self.store.snapshot(now=1003)['expires_next'], 1601)
        self.assertIsNone(self.store.snapshot(now=1901)['expires_next'])

    def test_late_same_config_refresh_does_not_replace_newer_data(self):
        one = self.add(enabled=True, enforce=True)
        self.store.replace('one', ['8.8.8.8'], one['revision'], now=2000)
        before = self.store.snapshot(now=2001)
        with self.assertRaises(ValueError):
            self.store.replace('one', ['1.1.1.1'], one['revision'], now=1999)
        self.assertEqual(self.store.snapshot(now=2001), before)

    def test_existing_100k_database_migrates_to_bounded_indexed_prefix_lookup(self):
        import ipaddress
        import sqlite3
        import time
        from unittest.mock import patch
        from cscompanion.feeds import FeedStore
        one = self.add(enabled=True, enforce=True)
        two = self.add('two', enabled=True, enforce=False)
        entries = [str(ipaddress.IPv4Address(0x08000000 + i)) for i in range(99996)]
        self.store.replace('one', entries + ['8.0.0.0/8', '8.0.0.0/16'], one['revision'], now=1001)
        self.store.replace('two', ['8.0.0.0/16', '2606:4700::/32'], two['revision'], now=1001)
        # Simulate the interrupted pre-index schema and populate the new index
        # from real existing rows (no synthetic result or scaled quota).
        with contextlib.closing(sqlite3.connect(self.store.state / 'feeds.db')) as db:
            db.execute('DROP INDEX IF EXISTS feed_entries_net')
            db.commit()
        migrated = FeedStore(self.store.state)
        statements = []
        original = migrated._transaction
        @contextlib.contextmanager
        def traced(*args, **kwargs):
            with original(*args, **kwargs) as db:
                db.set_trace_callback(statements.append)
                yield db
        start = time.monotonic()
        with patch.object(migrated, '_transaction', traced), patch('cscompanion.feeds.ipaddress.ip_network', wraps=ipaddress.ip_network) as parse:
            claims = migrated.query('8.0.0.1', now=1002)
            self.assertLess(parse.call_count, 140, 'query scanned stored networks instead of prefix probes')
        self.assertLess(time.monotonic() - start, 1.0)
        self.assertEqual([(c['id'], c['net'], c['effective']) for c in claims],
                         [('one', '8.0.0.0/16', True), ('one', '8.0.0.0/8', True),
                          ('one', '8.0.0.1', True), ('two', '8.0.0.0/16', False)])
        select = next(s for s in statements if 'SELECT e.net' in s)
        with contextlib.closing(sqlite3.connect(self.store.state / 'feeds.db')) as db:
            plan = [r[3] for r in db.execute('EXPLAIN QUERY PLAN ' + select)]
        self.assertTrue(any('SEARCH e USING' in p and 'feed_entries_net' in p for p in plan), plan)
        self.assertFalse(any('SCAN e' in p for p in plan), plan)
        self.assertEqual(migrated.query('2606:4700::1', now=1002)[0]['id'], 'two')
        self.assertEqual(migrated.query('1.1.1.1', now=1002), [])

    def test_snapshot_revision_data_and_expiry_are_one_wal_read(self):
        from unittest.mock import patch
        one = self.add(enabled=True, enforce=True, interval=300, max_age=600)
        self.store.replace('one', ['8.8.8.8'], one['revision'], now=1001)
        before = self.store.snapshot(now=1002)
        original = self.store._suppression_map
        def concurrent_write(db, now):
            # snapshot() has read its revision; a second WAL writer commits
            # before its subsequent policy/expiry reads, without blocking.
            self.store.configure({'id': 'one', 'enabled': False}, now=1002)
            return original(db, now)
        with patch.object(self.store, '_suppression_map', concurrent_write):
            self.assertEqual(self.store.snapshot(now=1002), before)
        after = self.store.snapshot(now=1002)
        self.assertGreater(after['revision'], before['revision'])
        self.assertEqual(after['networks'], [])
        self.assertIsNone(after['expires_next'])

    def test_disable_and_url_change_remove_only_their_own_claims(self):
        one = self.add(enabled=True, enforce=True, interval=300, max_age=600)
        two = self.add('two', enabled=True, enforce=True, interval=300, max_age=900)
        self.store.replace('one', ['8.8.8.8'], one['revision'], now=1001)
        self.store.replace('two', ['8.8.8.8'], two['revision'], now=1001)
        disabled = self.store.configure({'id': 'one', 'enabled': False}, now=1002)
        self.assertFalse(self.store.query('8.8.8.8', now=1003)[0]['effective'])
        self.assertEqual(self.store.snapshot(now=1003)['expires_next'], 1901)
        with self.assertRaises(ValueError):
            self.store.replace('one', ['1.1.1.1'], one['revision'], now=1004)
        self.store.configure({'id': 'one', 'enabled': True}, now=1005)
        self.assertEqual(self.store.snapshot(now=1006)['expires_next'], 1601)
        self.store.configure({'id': 'one', 'url': 'https://other.example/ips'}, now=1007)
        with self.assertRaises(ValueError):
            self.store.replace('one', ['1.1.1.1'], disabled['revision'], now=1008)
        self.assertEqual([(r['id'], r['net']) for r in self.store.query('8.8.8.8', now=1009)], [('two', '8.8.8.8')])
        self.assertEqual(self.store.snapshot(now=1901)['networks'], [])
        self.assertTrue(self.store.query('8.8.8.8', now=1901)[0]['expired'])

    def test_query_indicates_truncation_without_dropping_the_256_claim_bound(self):
        import ipaddress
        entries = [str(ipaddress.ip_network('2606:4700::1/' + str(prefix), strict=False))
                   for prefix in range(19, 129)]
        for name in ('one', 'two', 'three'):
            feed = self.add(name, enabled=True, enforce=True)
            self.store.replace(name, entries, feed['revision'], now=1001)
        claims = self.store.query('2606:4700::1', now=1002)
        self.assertEqual(len(claims), 256)
        self.assertTrue(claims[-1]['truncated'])

    def test_configuration_validation_opt_in_and_generation_invalidation(self):
        from cscompanion.feeds import validate_url
        for url in ('http://feeds.example/ips', 'https://u:p@feeds.example/',
                    'https://feeds.example:444/', 'https://feeds.example/?x=secret',
                    'https://feeds.example/#x', 'https://127.0.0.1/',
                    'https://[::1]/', 'https://feeds.example/\r\nInjected: yes',
                    'https://feeds.example\\@evil.example/', 'https://bad_label.example/'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_url(url)
        for extra in ({'id': 'INVALID'}, {'interval': 299}, {'max_age': 604801},
                      {'max_age': 500}, {'enabled': 1}, {'enforce': 'true'},
                      {'unknown': 1}, {'interval': True}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.store.configure(dict({'id': 'one', 'url': 'https://feeds.example/'}, **extra), now=1000)
        one = self.add(enabled=True, enforce=True, interval=300, max_age=600)
        self.store.replace('one', ['8.8.8.8'], one['revision'], now=1001)
        self.store.record_error('one', 'https://u:SECRET@example/?token=SECRET\nsecret body', now=1200)
        self.assertNotIn('SECRET', self.store.list_feeds(now=1200)[0]['error'])
        larger = self.store.configure({'id': 'one', 'max_age': 900}, now=1200)
        self.assertEqual(larger['expires_at'], 1601)
        self.assertEqual(larger['last_success'], 1001)
        with self.assertRaises(ValueError):
            self.store.replace('one', ['1.1.1.1'], one['revision'], now=1201)
        changed = self.store.configure({'id': 'one', 'url': 'https://new.example/ips'}, now=1201)
        self.assertEqual(changed['count'], 0)
        self.assertIsNone(changed['expires_at'])
        with self.assertRaises(ValueError):
            self.store.replace('one', ['8.8.8.8'], larger['revision'], now=1202)
        self.store.remove('one')
        recreated = self.add(enabled=True, enforce=True)
        self.assertGreater(recreated['revision'], changed['revision'])
        with self.assertRaises(ValueError):
            self.store.replace('one', ['8.8.8.8'], changed['revision'], now=1203)

    def test_entire_replace_candidate_validated_and_failed_refresh_never_renews(self):
        one = self.add(enabled=True, enforce=True)
        self.store.replace('one', ['8.8.8.8'], one['revision'], now=1001)
        before = self.store.snapshot(now=1002)
        for entries in ([], ['1.1.1.1', '10.0.0.1'], ['8.8.8.0/7'], ['2606:4700::1%lo'], [None]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                self.store.replace('one', entries, one['revision'], now=2000)
        self.store.record_error('one', 'failure', now=3000)
        self.assertEqual(self.store.snapshot(now=1002), before)
        self.assertEqual(self.store.list_feeds(now=3000)[0]['last_success'], 1001)
        self.assertEqual(self.store.snapshot(now=87401)['networks'], [])

    def test_the_advertised_maximum_is_exactly_100000_unique_claims_and_one_more_is_refused(self):
        import ipaddress
        base = int(ipaddress.IPv4Address('12.0.0.1'))
        entries = [str(ipaddress.IPv4Address(base + i)) for i in range(100000)]
        feed = self.add(enabled=True, enforce=True)
        with self.assertRaises(ValueError):
            self.store.replace('one', entries + ['12.99.99.99'], feed['revision'], now=1001)        # 100001 in one candidate
        self.assertEqual(self.store.list_feeds(now=1001)[0]['count'], 0)
        with self.assertRaises(ValueError):                                                         # the candidate LIST is bounded before de-duplication
            self.store.replace('one', entries + entries[:5], feed['revision'], now=1001)
        described = self.store.replace('one', entries, feed['revision'], now=1001)
        self.assertEqual(described['count'], 100000)
        self.store.suppress('one', entries[0], 3600, now=1002)
        networks = self.store.snapshot(now=1003)['networks']
        self.assertEqual((described['count'], len(networks)), (100000, 99999))                      # stored claims vs kernel desired state
        self.assertNotIn(entries[0], networks)
        other = self.add('two', enabled=True, enforce=True)
        with self.assertRaises(ValueError):
            self.store.replace('two', ['12.200.0.1'], other['revision'], now=1004)                  # the 100001st unique claim of ANY feed

    def test_global_storage_limits_count_expired_disabled_and_overlapping_owners(self):
        import ipaddress
        one = self.add()
        entries = [str(ipaddress.IPv4Address(int(ipaddress.IPv4Address('8.0.0.0')) + i)) for i in range(100000)]
        self.store.replace('one', entries, one['revision'], now=1001)
        two = self.add('two')
        with self.assertRaises(ValueError):
            self.store.replace('two', ['8.0.0.0'], two['revision'], now=1000000)
        self.assertEqual(self.store.list_feeds(now=1000000)[0]['count'], 100000)
        self.assertEqual(self.store.list_feeds(now=1000000)[1]['count'], 0)
        self.store.remove('one')
        self.store.replace('two', ['8.0.0.0'], two['revision'], now=1000001)
        for name in ('three', 'four', 'five', 'six', 'seven', 'eight', 'nine'):
            self.add(name)
        with self.assertRaises(ValueError):
            self.add('ten')

    def test_global_cidr_and_suppression_limits_are_atomic(self):
        one = self.add(enabled=True, enforce=True)
        entries = ['8.%d.%d.0/24' % (i // 256, i % 256) for i in range(4096)]
        self.store.replace('one', entries, one['revision'], now=1001)
        two = self.add('two')
        with self.assertRaises(ValueError):
            self.store.replace('two', ['1.1.1.0/24'], two['revision'], now=1002)
        before = self.store.snapshot(now=1002)
        with self.assertRaises(ValueError):
            self.store.suppress('one', '8.0.0.1', 60, now=1002)
        self.assertEqual(self.store.snapshot(now=1002), before)
        self.store.replace('one', ['8.8.8.8'], one['revision'], now=1003)
        for i in range(32):
            self.store.suppress('one', '8.8.8.%d' % i, 60, now=1004)
        with self.assertRaises(ValueError):
            self.store.suppress('two', '1.1.1.1', 60, now=1005)
        for address, duration in (('8.8.8.0/24', 1), ('8.8.8.8', 0), ('8.8.8.8', 86401), ('8.8.8.8', True)):
            with self.subTest(address=address, duration=duration), self.assertRaises(ValueError):
                self.store.suppress('one', address, duration, now=1005)
        self.store.suppress('two', '1.1.1.1', 60, now=1064)

    def test_durable_opt_in_source_ownership_and_absolute_expiry(self):
        import sqlite3
        from cscompanion.feeds import FeedStore
        one = self.add()
        self.assertFalse(one['enabled'])
        self.assertFalse(one['enforce'])
        self.store.replace('one', ['8.8.8.8', '8.8.8.0/24'], one['revision'], now=1001)
        self.assertEqual(self.store.snapshot(now=1002)['networks'], [])
        one = self.store.configure({'id': 'one', 'enabled': True, 'enforce': True}, now=1002)
        self.assertEqual(one['url'], 'https://feeds.example/ips')
        two = self.add('two', enabled=True, enforce=True)
        self.store.replace('two', ['8.8.8.8'], two['revision'], now=1001)
        self.store.remove('one')
        self.assertEqual(self.store.snapshot(now=1002)['networks'], ['8.8.8.8'])
        restored = FeedStore(self.store.state)
        self.assertEqual(restored.snapshot(now=87401)['networks'], [])
        claims = restored.query('8.8.8.8', now=87401)
        self.assertTrue(claims[0]['expired'])
        self.assertFalse(claims[0]['effective'])
        self.assertEqual(restored.list_feeds(now=87401)[0]['expires_at'], 87401)
        with contextlib.closing(sqlite3.connect(self.store.state / 'feeds.db')) as db:
            self.assertEqual(db.execute('PRAGMA journal_mode').fetchone()[0], 'wal')


if __name__ == '__main__':
    unittest.main()
