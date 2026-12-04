"""The native QEMU acceptance must exercise new APIs and the hardened worker."""
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
class NativeFeedAcceptance(unittest.TestCase):
    def test_native_suite_is_transferred_and_called(self):
        self.assertIn('ns8-feeds-smoke.sh',(ROOT/'test-module.sh').read_text())
        self.assertIn('bash /tmp/ns8-feeds-smoke.sh',(ROOT/'tests/ns8-smoke.sh').read_text())
    def test_native_action_helper_supplies_real_empty_json(self):
        import json,subprocess
        text=(ROOT/'tests/ns8-feeds-smoke.sh').read_text()
        helper=next(line for line in text.splitlines() if line.startswith('action()'))
        stub='api-cli() { printf "%s\\n" "${@: -1}"; }; module=guardian1; '
        out=subprocess.check_output(['bash','-c',stub+helper+'\naction list-feeds'],text=True)
        self.assertEqual(json.loads(out),{})

    def test_ci_does_not_skip_new_security_suites(self):
        workflow=(ROOT/'.github/workflows/validate.yml').read_text()
        self.assertIn('node --test qa/*.test.cjs', workflow)
        suites = {p.name for p in (ROOT/'ui/qa').glob('*.test.cjs')}
        self.assertTrue({'views.test.cjs', 'feeds.test.cjs', 'expiry-runtime.test.cjs'} <= suites)
        self.assertIn('FEED_RUNTIME_NFT=1',workflow)
        self.assertIn('test_feed_runtime_nft.py',workflow)

    def test_hardened_service_downloads_a_new_due_source(self):
        text=(ROOT/'tests/ns8-feeds-smoke.sh').read_text()
        self.assertIn('"id":"ci-worker"', text)
        start=text.index("echo '=== hardened worker performs a due HTTPS download'")
        end=text.index("echo '=== native enforcement and hardened service'", start)
        section=text[start:end]
        self.assertIn('systemctl start "$module-feeds.service"', section)
        self.assertIn('last_success', section)
        self.assertNotIn('refresh-feed', section)
        self.assertIn('remove-feed', section)

    def test_native_rollback_rechecks_core_and_does_not_rearm_units(self):
        text = (ROOT/'tests/ns8-feeds-smoke.sh').read_text()
        marker = "echo '=== native rollback preparation and lifecycle fence'"
        self.assertIn(marker, text)
        section = text[text.index(marker):]
        self.assertIn('prepare-feed-rollback', section)
        self.assertIn('firewall_absent', section)
        self.assertIn('units_removed', section)
        self.assertGreater(section.index('configure-module'), section.index('prepare-feed-rollback'))
        self.assertIn('systemctl is-active --quiet "$module.service"', section)
        self.assertIn('"$module-feeds.service"', section)
        self.assertIn('"$module-feeds.timer"', section)

    def test_suite_tests_real_transport_without_insecure_override(self):
        path=ROOT/'tests/ns8-feeds-smoke.sh'
        self.assertTrue(path.exists())
        text=path.read_text()
        for required in ('configure-feed','refresh-feed','inspect-address','suppress-feed','remove-feed',
                         'feeds.service','update-ca','ssl.PROTOCOL_TLS_SERVER','guardian_feeds'):
            self.assertIn(required,text)
        self.assertNotIn('ssl_context=',text)
        self.assertNotIn('verify=False',text)
if __name__=='__main__':unittest.main()
