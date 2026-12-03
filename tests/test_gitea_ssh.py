"""Gitea audit uses a dedicated trusted host unit, never app stdout."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'imageroot/pypkg'))
from cscompanion import render

class GiteaSSHTests(unittest.TestCase):
    def test_acquisition_binds_host_unit_and_module_uid(self):
        found = {'gitea': [{'module':'gitea-reworked4','uid':1004,'rootfull':False}]}
        docs = [json.loads(x) for x in render.acquisition(found).split('---\n')]
        ssh = [d for d in docs if d['labels'].get('ns8_source') == 'gitea-ssh']
        self.assertEqual(len(ssh), 1, 'dedicated Gitea SSH source missing')
        self.assertEqual(ssh[0]['journalctl_filter'], ['_SYSTEMD_USER_UNIT=gitea-ssh-audit.service', '_UID=1004'])
        self.assertEqual(ssh[0]['labels']['type'], 'syslog')  # journald delivers syslog-framed lines
        self.assertEqual(ssh[0]['labels']['ns8_module'], 'gitea-reworked4')
        self.assertNotIn('CONTAINER_NAME', json.dumps(ssh))

    def test_rules_ship_a_distinct_session_failure_parser_and_scenario(self):
        parser = ROOT / 'imageroot/crowdsec/parsers/s01-parse/ns8-gitea-ssh.yaml'
        self.assertTrue(parser.exists(), 'Gitea SSH JSON parser is missing')
        text = parser.read_text()
        self.assertIn("ns8.gitea.ssh.v1", text)
        self.assertIn("ns8_gitea_ssh_failed", text)
        self.assertIn("gitea-ssh-audit", text)  # program of the host unit
        scenario = ROOT / 'imageroot/crowdsec/scenarios/ns8-gitea-ssh-bf.yaml'
        self.assertTrue(scenario.exists())
        self.assertIn('distinct: evt.Meta.ns8_event_id', scenario.read_text())
        self.assertIn('evt.Meta.ns8_module', scenario.read_text())

if __name__ == '__main__':
    unittest.main()
