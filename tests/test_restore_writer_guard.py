"""Restore must prove every existing writer is stopped before a database is replaced (G3)."""
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cscompanion import actions, lifecycle
from fake_systemd import FakeSystemd

ALL = ['guardian1-feeds.timer', 'guardian1-feeds.service', 'guardian1-sync.service',
       'guardian1-gateway.service', 'guardian1-bouncer.service', 'guardian1.service']


class RestoreWriterGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        (self.state / 'backup').mkdir()
        for name, value in (('hybrid.db', 'live'), ('backup/hybrid.db', 'from-backup')):
            db = sqlite3.connect(self.state / name)
            db.execute('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)')
            db.execute("INSERT INTO meta VALUES('marker',?)", (value,))
            db.execute("INSERT INTO meta VALUES('epoch','e0')")
            db.execute('CREATE TABLE events(source TEXT, id TEXT, body TEXT, accepted REAL, delivered INTEGER DEFAULT 0, replay INTEGER DEFAULT 0, appended_gen TEXT, acked REAL, PRIMARY KEY(source,id))')
            db.commit(); db.close()
        self.patches = [mock.patch.object(lifecycle, 'prepare_dirs'), mock.patch.object(lifecycle, 'module_id', return_value='guardian1'),
                        mock.patch.object(lifecycle, 'state_dir', return_value=self.state), mock.patch.object(actions, 'state_dir', return_value=self.state),
                        mock.patch.object(actions, 'load_config', return_value={'role': ''}),
                        mock.patch.object(lifecycle, 'WRITER_STOP_TIMEOUT', 0.3, create=True), mock.patch.object(lifecycle, 'WRITER_STOP_INTERVAL', 0.01, create=True)]
        for p in self.patches:
            p.start(); self.addCleanup(p.stop)

    def marker(self):
        db = sqlite3.connect(self.state / 'hybrid.db')
        try: return db.execute("SELECT value FROM meta WHERE key='marker'").fetchone()[0]
        finally: db.close()

    def restore(self, systemd):
        with mock.patch.object(lifecycle, 'systemctl', systemd):
            actions.restore_module({})

    def test_successful_stop_restores_the_backup(self):
        self.restore(FakeSystemd())
        self.assertEqual(self.marker(), 'from-backup')

    def test_failed_stop_of_a_running_writer_changes_no_database(self):
        for kwargs in (dict(stuck=['guardian1.service'], stop_rc=1), dict(stuck=['guardian1-sync.service']),   # stop failed / hangs
                       dict(stuck=['guardian1-gateway.service', 'guardian1-feeds.service'], stop_rc=1)):         # partial stop
            with self.subTest(**kwargs):
                with self.assertRaisesRegex(RuntimeError, 'databases were not changed'):
                    self.restore(FakeSystemd(**kwargs))
                self.assertEqual(self.marker(), 'live')

    def test_a_stop_that_does_not_finish_in_time_changes_no_database(self):
        with self.assertRaisesRegex(RuntimeError, 'deactivating'):
            self.restore(FakeSystemd(slow={'guardian1.service': 10**6}))
        self.assertEqual(self.marker(), 'live')

    def test_a_slow_but_successful_stop_is_awaited(self):
        self.restore(FakeSystemd(slow={'guardian1.service': 5}))
        self.assertEqual(self.marker(), 'from-backup')

    def test_nonzero_stop_status_of_units_that_are_inactive_is_not_an_obstacle(self):
        self.restore(FakeSystemd(stop_rc=5))
        self.assertEqual(self.marker(), 'from-backup')

    def test_optional_units_that_are_not_installed_do_not_block_the_restore(self):
        systemd = FakeSystemd(installed={'guardian1.service', 'guardian1-bouncer.service'})
        self.restore(systemd)
        self.assertEqual(self.marker(), 'from-backup')
        self.assertEqual(sorted(systemd.stop_calls[0]), ['guardian1-bouncer.service', 'guardian1.service'])

    def test_an_installed_optional_unit_that_stays_active_blocks_the_restore(self):
        with self.assertRaises(RuntimeError):
            self.restore(FakeSystemd(installed={'guardian1.service', 'guardian1-feeds.timer'}, stuck=['guardian1-feeds.timer']))
        self.assertEqual(self.marker(), 'live')


if __name__ == '__main__':
    unittest.main()
