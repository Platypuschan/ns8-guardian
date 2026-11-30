"""Opt-in CrowdSec community blocklist (Central API): off by default, no network for registration unless enabled,
decisions are never replicated between Guardian nodes, disabling removes them again."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from cscompanion import actions, common, lifecycle, render

CREDS = 'crowdsec_config/online_api_credentials.yaml'


def cfg(**kw):
    return {**common.DEFAULTS, 'role': 'hub', 'hub_host': 'g.example.org', **kw}


class Rendering(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name)
        self.root = tempfile.TemporaryDirectory()
        env = mock.patch.dict(os.environ, {'TCP_PORTS': '20001,20002', 'MODULE_ID': 'guardian1', 'AGENT_STATE_DIR': str(self.state)})
        env.start(); self.addCleanup(env.stop)
        self.addCleanup(self.tmp.cleanup); self.addCleanup(self.root.cleanup)
        common.secret('bouncer_key')
        (self.state / 'crowdsec_config').mkdir(exist_ok=True)

    def online(self, c, **kw):
        # What the engine will be given at its next start: the fragment offline-start.sh merges after a reachability probe.
        found = render.render_all(c, 'guardian1', self.state, root=self.root.name)
        fragment = self.state / 'crowdsec_config/community.yaml'
        self.assertNotIn('online_client', json.loads(render.config_local(c, state=self.state))['api']['server'],
                         'config.yaml.local must never carry the client: crowdsec exits at start when the API is unreachable')
        if kw.get('registering'):
            return json.loads(render.config_local(c, state=self.state, registering=True))['api']['server']['online_client']
        return json.loads(fragment.read_text()) if fragment.exists() else None

    def test_default_is_off_and_offline(self):
        self.assertFalse(common.DEFAULTS['community_blocklist'])
        self.assertFalse(common.DEFAULTS['community_sharing'])
        self.assertIsNone(self.online(cfg()))

    def test_enabled_without_credentials_stays_offline_until_registered(self):
        self.assertIsNone(self.online(cfg(community_blocklist=True)))

    def test_enabled_with_credentials_pulls_the_community_list_only(self):
        (self.state / CREDS).write_text('url: x\n')
        online = self.online(cfg(community_blocklist=True))
        self.assertEqual(online['credentials_path'], '/etc/crowdsec/online_api_credentials.yaml')
        self.assertEqual(online['pull'], {'community': True, 'blocklists': False})
        self.assertFalse(online['sharing'], 'signals are never shared unless asked')

    def test_sharing_is_a_separate_explicit_choice(self):
        (self.state / CREDS).write_text('url: x\n')
        self.assertTrue(self.online(cfg(community_blocklist=True, community_sharing=True))['sharing'])

    def test_disabling_removes_the_fragment_and_asks_for_a_restart(self):
        (self.state / CREDS).write_text('url: x\n')
        self.online(cfg(community_blocklist=True))
        found = render.render_all(cfg(community_blocklist=False), 'guardian1', self.state, root=self.root.name)
        self.assertFalse((self.state / 'crowdsec_config/community.yaml').exists())
        self.assertTrue(found['restart'])

    def test_disabled_never_renders_online_client_even_with_old_credentials(self):
        (self.state / CREDS).write_text('url: x\n')
        self.assertIsNone(self.online(cfg(community_blocklist=False, community_sharing=True)))

    def test_registration_phase_renders_the_client_so_cscli_can_register(self):
        online = self.online(cfg(community_blocklist=True), registering=True)
        self.assertEqual(online['credentials_path'], '/etc/crowdsec/online_api_credentials.yaml')

    def test_engine_env_keeps_the_upstream_online_api_disabled(self):
        # Registration is done by the module (fail-soft); the upstream entry point must never register or abort the start.
        env = render.crowdsec_env(cfg(community_blocklist=True), 'guardian1')
        self.assertIn('DISABLE_ONLINE_API=true', env)


class Configuration(unittest.TestCase):
    def test_validate_schema_and_defaults_accept_both_flags(self):
        schema = json.loads((Path(__file__).resolve().parents[1] / 'imageroot/actions/configure-module/validate-input.json').read_text())
        for key in ('community_blocklist', 'community_sharing'):
            self.assertEqual(schema['properties'][key]['type'], 'boolean')

    def test_get_configuration_reports_the_flags(self):
        import io, contextlib
        with mock.patch.object(actions, 'load_config', return_value=cfg(community_blocklist=True)), \
                mock.patch.object(actions, 'read_secret', return_value=''), contextlib.redirect_stdout(io.StringIO()) as out:
            actions.get_configuration({})
        data = json.loads(out.getvalue())
        self.assertTrue(data['community_blocklist'])
        self.assertFalse(data['community_sharing'])


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name)
        (self.state / 'crowdsec_config').mkdir()
        self.creds = self.state / CREDS
        self.calls = []
        env = mock.patch.dict(os.environ, {'MODULE_ID': 'guardian1'})
        env.start(); self.addCleanup(env.stop)
        cl = mock.patch.object(lifecycle.render, 'config_local', return_value='{}')
        cl.start(); self.addCleanup(cl.stop)
        sd = mock.patch.object(lifecycle, 'state_dir', return_value=self.state)
        sd.start(); self.addCleanup(sd.stop)
        self.addCleanup(self.tmp.cleanup)

    def fake_cscli(self, ok=True):
        def run(*args, check=True, timeout=60):
            self.calls.append(args)
            if args[:2] == ('capi', 'register') and ok:
                self.creds.write_text('login: a\npassword: b\nurl: https://api.crowdsec.net/\n')
            return mock.Mock(returncode=0 if ok else 1, stdout='', stderr='' if ok else 'network unreachable')
        return mock.patch.object(lifecycle, 'cscli', side_effect=run)

    def test_registers_once_when_enabled_and_reports_a_restart_need(self):
        with self.fake_cscli(), mock.patch.object(lifecycle.render, 'render_all') as render_all:
            self.assertTrue(lifecycle.ensure_community(cfg(community_blocklist=True)))
        self.assertTrue(any(c[:2] == ('capi', 'register') for c in self.calls))
        self.assertEqual(oct(self.creds.stat().st_mode & 0o777), '0o600')
        self.assertTrue(render_all.called, 'the rendering with credentials must be written after registering')

    def test_existing_credentials_are_reused_without_contacting_the_central_api(self):
        self.creds.write_text('login: a\n')
        with self.fake_cscli():
            self.assertFalse(lifecycle.ensure_community(cfg(community_blocklist=True)))
        self.assertEqual(self.calls, [])

    def test_failed_registration_is_recorded_and_does_not_break_the_module(self):
        with self.fake_cscli(ok=False), mock.patch.object(lifecycle.render, 'render_all'):
            self.assertFalse(lifecycle.ensure_community(cfg(community_blocklist=True)))
        self.assertFalse(self.creds.exists())
        state = json.loads((self.state / 'community.json').read_text())
        self.assertIn('network unreachable', state['error'])

    def test_failed_registration_is_not_retried_every_refresh(self):
        with self.fake_cscli(ok=False), mock.patch.object(lifecycle.render, 'render_all'):
            lifecycle.ensure_community(cfg(community_blocklist=True))
            self.calls.clear()
            lifecycle.ensure_community(cfg(community_blocklist=True))
        self.assertEqual(self.calls, [], 'CAPI rate-limits aggressive re-registration')

    def test_disabling_removes_the_imported_community_decisions_and_keeps_local_ones(self):
        self.creds.write_text('login: a\n')
        with self.fake_cscli():
            self.assertTrue(lifecycle.ensure_community(cfg(community_blocklist=False)))
        deletes = [c for c in self.calls if c[:2] == ('decisions', 'delete')]
        self.assertEqual({c[c.index('--origin') + 1] for c in deletes}, {'CAPI', 'lists'})
        self.assertFalse(any('--all' in c or '--ip' in c for c in deletes))
        self.assertFalse(self.creds.exists(), 'a later opt-in must register afresh to get the full list again')
        with self.fake_cscli():
            self.assertFalse(lifecycle.ensure_community(cfg(community_blocklist=False)))
        self.assertEqual(self.calls[len(deletes):], [], 'purge happens once')

    def test_never_enabled_never_touches_cscli(self):
        with self.fake_cscli():
            self.assertFalse(lifecycle.ensure_community(cfg()))
        self.assertEqual(self.calls, [])


class Health(unittest.TestCase):
    """The Central API outage of 2026-11-26..29 left `community.error` empty: registration succeeded long before, so
    nothing recorded that the daily pull had stopped. The refresh job now probes the Central API and the status shows it."""
    setUp = Lifecycle.setUp
    fake_cscli = Lifecycle.fake_cscli

    def probe(self, ok, now, stderr='lookup api.crowdsec.net: network is unreachable'):
        def run(*args, check=True, timeout=60):
            self.calls.append(args)
            return mock.Mock(returncode=0 if ok else 1, stdout='', stderr='' if ok else stderr)
        with mock.patch.object(lifecycle, 'cscli', side_effect=run), mock.patch.object(lifecycle.time, 'time', return_value=now):
            lifecycle.probe_community(cfg(community_blocklist=True))

    def health(self):
        return lifecycle.community_health()

    def test_successful_probe_records_the_time(self):
        self.creds.write_text('login: a\n')
        self.probe(True, 1000.0)
        self.assertEqual(self.calls, [('capi', 'status')])
        self.assertEqual(self.health(), {'ok': True, 'checked_at': 1000.0, 'last_success': 1000.0, 'error': ''})

    def test_failed_probe_keeps_the_last_success_and_records_the_reason(self):
        self.creds.write_text('login: a\n')
        self.probe(True, 1000.0)
        self.probe(False, 5000.0)
        h = self.health()
        self.assertFalse(h['ok'])
        self.assertEqual((h['checked_at'], h['last_success']), (5000.0, 1000.0))
        self.assertIn('network is unreachable', h['error'])

    def test_failure_text_is_bounded_and_single_line(self):
        self.creds.write_text('login: a\n')
        self.probe(False, 5000.0, stderr='x' * 900 + '\nsecond line')
        self.assertLessEqual(len(self.health()['error']), 300)
        self.assertNotIn('\n', self.health()['error'])

    def test_recovery_clears_the_error(self):
        self.creds.write_text('login: a\n')
        self.probe(False, 5000.0)
        self.probe(True, 6000.0)
        self.assertEqual(self.health()['error'], '')
        self.assertTrue(self.health()['ok'])

    def test_disabled_or_unregistered_never_contacts_the_central_api(self):
        self.creds.write_text('login: a\n')
        with self.fake_cscli():
            lifecycle.probe_community(cfg())                       # opt-out
        self.assertEqual(self.calls, [])
        self.creds.unlink()
        with self.fake_cscli():
            lifecycle.probe_community(cfg(community_blocklist=True))   # not registered
        self.assertEqual(self.calls, [])
        self.assertEqual(self.health(), {})

    def test_opt_out_forgets_the_old_health(self):
        self.creds.write_text('login: a\n')
        self.probe(False, 5000.0)
        with self.fake_cscli():
            lifecycle.probe_community(cfg())
        self.assertEqual(self.health(), {})

    def test_status_reports_an_unreachable_central_api_as_error(self):
        self.creds.write_text('login: a\n')
        self.probe(True, 1000.0)
        self.probe(False, 5000.0)
        info = actions.community_status(cfg(community_blocklist=True), entries=17000)
        self.assertEqual(info['entries'], 17000)
        self.assertFalse(info['reachable'])
        self.assertEqual(info['last_success'], 1000.0)
        self.assertIn('network is unreachable', info['error'])
        self.assertIn('1970-01-01', info['error'], 'the message names the last successful contact (UTC)')

    def test_status_healthy_and_never_probed(self):
        self.creds.write_text('login: a\n')
        info = actions.community_status(cfg(community_blocklist=True), entries=5)
        self.assertEqual((info['error'], info['reachable'], info['last_success']), ('', None, None))
        self.probe(True, 1000.0)
        info = actions.community_status(cfg(community_blocklist=True), entries=5)
        self.assertEqual((info['error'], info['reachable'], info['last_success']), ('', True, 1000.0))

    def test_registration_error_still_wins(self):
        (self.state / 'community.json').write_text(json.dumps({'error': 'registration failed', 'failed_at': 1}))
        info = actions.community_status(cfg(community_blocklist=True), entries=0)
        self.assertEqual(info['error'], 'registration failed')

    def test_refresh_job_probes_after_ensuring_the_registration(self):
        from cscompanion import refresh
        order = []
        with mock.patch.object(refresh, 'load_config', return_value=cfg(community_blocklist=True)), \
                mock.patch.object(refresh.lifecycle, 'module_id', return_value='guardian1'), \
                mock.patch.object(refresh.render, 'render_all', return_value={'restart': False, 'reload': False, 'bouncer': False, 'found': {}}), \
                mock.patch.object(refresh.lifecycle, 'ensure_community', side_effect=lambda c: order.append('ensure') or False), \
                mock.patch.object(refresh.lifecycle, 'probe_community', side_effect=lambda c: order.append('probe')), \
                mock.patch.object(refresh.lifecycle, 'apply_samba_audit'):
            refresh.main()
        self.assertEqual(order, ['ensure', 'probe'])


class UsageMetrics(unittest.TestCase):
    """CrowdSec queued usage metrics for the Central API and logged a warning every 30 minutes while it was
    unreachable. Guardian shares signals only through its own opt-in switch, so the metrics export stays off."""
    def test_export_is_disabled_for_hub_and_member(self):
        for role in ('hub', 'member'):
            with mock.patch.dict(os.environ, {'TCP_PORTS': '20001,20002', 'MODULE_ID': 'guardian1'}):
                server = json.loads(render.config_local(cfg(role=role, hub_url='https://h.example.org/')))['api']['server']
            self.assertIs(server['disable_usage_metrics_export'], True)


class NoReplication(unittest.TestCase):
    def test_hub_sync_reads_local_decisions_only(self):
        text = (Path(__file__).resolve().parents[1] / 'imageroot/pypkg/cscompanion/sync.py').read_text()
        self.assertIn("'alerts','list','--limit','0'", text)
        self.assertNotIn("'--all'", text)
        self.assertNotIn("'-a'", text)


if __name__ == '__main__':
    unittest.main()
