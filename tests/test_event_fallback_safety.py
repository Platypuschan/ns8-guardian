"""Credential provisioning must not take over application-login detection."""
import datetime as dt
import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import patch

from cscompanion import render
from cscompanion.hybrid import Store


class EventFallbackSafetyTests(unittest.TestCase):
    def test_source_lifecycle_never_removes_application_router_fallbacks(self):
        kinds = ('gitea', 'vaultwarden', 'organizr', 'adguard', 'maubot', 'ntfy', 'obsidian-livesync')
        found = {kind: [{'module': kind + '1'}, {'module': kind + '2'}]
                 for kind in kinds}
        with tempfile.TemporaryDirectory() as directory, patch.dict(
                os.environ, {'AGENT_STATE_DIR': directory}):
            store = Store(Path(directory))

            def assert_fallbacks(stage):
                expression = json.loads(render.routers_parser(found))['statics'][0]['expression']
                for kind in kinds:
                    for number in (1, 2):
                        for suffix in render.ROUTER_SUFFIXES:
                            self.assertIn(kind + str(number) + suffix, expression,
                                          stage + ': registration is not verified login coverage')

            assert_fallbacks('unregistered')
            tokens = {kind: store.add_source(kind, kind + '1', active=False)
                      for kind in kinds}
            assert_fallbacks('pending credentials')
            for kind, token in tokens.items():
                store.activate_source(kind, token)
            assert_fallbacks('active credentials but zero events')
            for token in tokens.values():
                store.accept_event(token, {
                    'schema_version': 1, 'id': str(uuid.uuid4()),
                    'occurred_at': dt.datetime.now(dt.timezone.utc).isoformat().replace('+00:00', 'Z'),
                    'event': 'authentication_failed', 'source_ip': '198.51.100.42',
                })
            assert_fallbacks('one event is not full-flow acceptance')
            store = Store(Path(directory))
            assert_fallbacks('existing registrations after restart or upgrade')
            for kind in kinds:
                store.remove_source(kind)
            assert_fallbacks('revoked credentials')


if __name__ == '__main__':
    unittest.main()
