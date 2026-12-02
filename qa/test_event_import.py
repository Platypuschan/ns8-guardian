"""Importing a native application's outbox preserves its immutable identity."""
import datetime as dt
from pathlib import Path
import tempfile
import unittest
import uuid

from test_sender import sender, local_receiver


def event():
    return {'schema_version': 1, 'id': str(uuid.uuid4()),
            'occurred_at': dt.datetime.now(dt.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
            'event': 'authentication_failed', 'source_ip': '198.51.100.42'}


class EventImportTests(unittest.TestCase):
    def test_import_preserves_original_id_and_time_through_restart_and_delivery(self):
        module = sender()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'private/events.sqlite'
            spool = module.Spool(path)
            self.assertTrue(callable(getattr(spool, 'enqueue_event', None)),
                            'native outboxes need immutable event import, not enqueue(ip)')
            item = event()
            self.assertEqual(spool.enqueue_event(item), item)
            self.assertEqual(module.Spool(path).pending(), [item])
            with local_receiver(lambda value: (202, {}, {'id': value['id'], 'accepted': True})) as (endpoint, received):
                self.assertEqual(module.Spool(path).flush(endpoint, 'fixture-source'), 1)
            self.assertEqual(received[0][3], item)
            self.assertEqual(module.Spool(path).pending(), [])

    def test_import_rejects_non_contract_payloads_without_storing_them(self):
        module = sender()
        assert module is not None
        item = event()
        invalid = [None, [], 'event', item | {'username': 'private'},
                   {k: v for k, v in item.items() if k != 'id'},
                   item | {'schema_version': True}, item | {'schema_version': 2},
                   item | {'event': 'ban'}, item | {'id': item['id'].upper()},
                   item | {'id': 42}, item | {'occurred_at': None},
                   item | {'occurred_at': '2026-02-31T12:00:00Z'},
                   item | {'occurred_at': '2026-12-01T12:00:00.123456789Z'},
                   item | {'occurred_at': '2026-12-01T12:00:00+00:00'},
                   item | {'source_ip': 42}, item | {'source_ip': '127.0.0.1'},
                   item | {'source_ip': '169.254.1.1'}, item | {'source_ip': 'ff02::1'},
                   item | {'source_ip': 'fe80::1%eth0'}, item | {'source_ip': '255.255.255.255'}]
        with tempfile.TemporaryDirectory() as directory:
            spool = module.Spool(Path(directory) / 'private/events.sqlite')
            for value in invalid:
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        spool.enqueue_event(value)
                    self.assertEqual(spool.pending(), [])

    def test_import_identity_is_idempotent_and_immutable_even_at_capacity_or_in_quarantine(self):
        module = sender()
        assert module is not None
        item = event()
        with tempfile.TemporaryDirectory() as directory:
            spool = module.Spool(Path(directory) / 'private/events.sqlite', limit=1)
            spool.enqueue_event(item)
            self.assertEqual(spool.enqueue_event(dict(item)), item)
            self.assertEqual(spool.pending(), [item])
            with self.assertRaises(ValueError):
                spool.enqueue_event(item | {'source_ip': '198.51.100.43'})
            with self.assertRaises(OverflowError):
                spool.enqueue_event(event())
            with local_receiver(lambda value: (422, {}, {
                    'id': value['id'], 'permanent': True, 'error': 'invalid_event'})) as (endpoint, received):
                self.assertEqual(spool.flush(endpoint, 'fixture-source'), 0)
            self.assertEqual(spool.pending(), [])
            self.assertEqual(spool.quarantine_count(), 1)
            self.assertEqual(spool.enqueue_event(dict(item)), item)
            self.assertEqual(spool.pending(), [])
            with self.assertRaises(ValueError):
                spool.enqueue_event(item | {'occurred_at': '2026-01-01T00:00:00Z'})
            self.assertEqual(spool.quarantined()[0]['payload'], item)


if __name__ == '__main__':
    unittest.main()
