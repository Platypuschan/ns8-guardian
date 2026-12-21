"""Unit tests for the module's Python package (no NS8, no containers)."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from cscompanion import common, discovery, lifecycle, render


class TokenTests(unittest.TestCase):
    def test_round_trip(self):
        data = {"url": "https://hub.example.org/", "peer": "m1", "secret": "x"*43}
        self.assertEqual(common.decode_token(common.encode_token(data))["peer"], "m1")

    def test_rejects_plain_http_and_missing_fields(self):
        bad = common.encode_token({"url": "http://hub/", "machine": "m", "password": "p", "bouncer": "b", "bouncer_key": "k"})
        with self.assertRaises(ValueError):
            common.decode_token(bad)
        with self.assertRaises(ValueError):
            common.decode_token(common.encode_token({"url": "https://hub/"}))
        with self.assertRaises(ValueError):
            common.decode_token("not-a-token")


class AllowlistTests(unittest.TestCase):
    def test_normalizes_and_deduplicates(self):
        self.assertEqual(common.normalize_allowlist(["192.0.2.7/32", " 192.0.2.7 ", "198.51.100.9/24", "", "2001:db8::/48"]),
                         ["192.0.2.7", "198.51.100.0/24", "2001:db8::/48"])

    def test_rejects_garbage(self):
        with self.assertRaises(ValueError):
            common.normalize_allowlist(["example.org"])


class DiscoveryTests(unittest.TestCase):
    def tree(self, root):
        def env(path, text):
            p = Path(root, path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        env("home/traefik1/.config/state/environment", "MODULE_ID=traefik1\nTRAEFIK_IMAGE=docker.io/traefik:v3.7.13\n")
        env("home/gitea2/.config/state/environment", "MODULE_ID=gitea2\nIMAGE_URL=ghcr.io/platypuschan/gitea-reworked:0.4.2\n")
        env("home/organizr1/.config/state/environment", "MODULE_ID=organizr1\nORGANIZR_RUNTIME_IMAGE=ghcr.io/platypuschan/organizr-runtime:x\n")
        env("home/vaultwarden1/.config/state/environment", "MODULE_ID=vaultwarden1\nIMAGE_URL=ghcr.io/platypuschan/vaultwarden-reworked:0.1.6\n")
        env("home/adguard1/.config/state/environment", "MODULE_ID=adguard1\nIMAGE_URL=ghcr.io/platypuschan/adguard-home:0.1.10\n")
        env("home/ntfy2/.config/state/environment", "MODULE_ID=ntfy2\nIMAGE_URL=ghcr.io/platypuschan/ntfy-reworked:0.6.5\n")
        env("home/maubot1/.config/state/environment", "MODULE_ID=maubot1\nIMAGE_URL=ghcr.io/platypuschan/maubot:0.1.14\n")
        env("home/obsidian-livesync1/.config/state/environment", "MODULE_ID=obsidian-livesync1\nIMAGE_URL=ghcr.io/platypuschan/obsidian-livesync:0.4.6\n")
        env("home/other1/.config/state/environment", "MODULE_ID=other1\nOTHER_IMAGE=x\n")
        # Loki runs its own Traefik proxy; seen on a real NS8 node.
        env("home/loki1/.config/state/environment", "MODULE_ID=loki1\nIMAGE_URL=ghcr.io/nethserver/loki:3.4.0\nTRAEFIK_IMAGE=docker.io/traefik:v3.7.11\n")
        env("home/../evil/.config/state/environment", "MODULE_ID=../x1\nGITEA_IMAGE=x\n")
        env("var/lib/nethserver/samba1/state/environment", "MODULE_ID=samba1\nSAMBA_DC_IMAGE=ghcr.io/nethserver/samba-dc:3\n")
        env("var/lib/nethserver/guardian1/state/environment", "MODULE_ID=guardian1\n")

    def test_kinds_and_owners(self):
        with tempfile.TemporaryDirectory() as root:
            self.tree(root)
            uids = {"traefik1": 1001, "gitea2": 1002, "organizr1": 1003, "loki1": 1004, "vaultwarden1": 1005, "adguard1": 1006, "ntfy2": 1007, "maubot1": 1008, "other1": 1009, "obsidian-livesync1": 1010}
            with mock.patch.object(discovery, "uid_of", side_effect=lambda m: uids.get(m)):
                found = discovery.discover(root)
        self.assertEqual(found["traefik"], [{"module": "traefik1", "uid": 1001, "rootfull": False}])
        self.assertEqual([i["module"] for i in found["gitea"]], ["gitea2"])
        self.assertEqual([i["module"] for i in found["organizr"]], ["organizr1"])
        self.assertEqual([i["module"] for i in found["vaultwarden"]], ["vaultwarden1"])
        self.assertEqual([i["module"] for i in found["adguard"]], ["adguard1"])
        self.assertEqual(found["samba"], [{"module": "samba1", "uid": 0, "rootfull": True}])
        self.assertEqual([i["module"] for i in found["ntfy"]], ["ntfy2"])
        self.assertEqual([i["module"] for i in found["maubot"]], ["maubot1"])
        self.assertEqual([i["module"] for i in found["obsidian-livesync"]], ["obsidian-livesync1"])
        self.assertNotIn("other1", [i["module"] for items in found.values() for i in items])

    def test_module_without_user_is_skipped(self):
        with tempfile.TemporaryDirectory() as root:
            self.tree(root)
            with mock.patch.object(discovery, "uid_of", return_value=None):
                found = discovery.discover(root)
        self.assertNotIn("gitea", found)
        self.assertIn("samba", found)


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"TCP_PORTS": "20001,20002", "MODULE_ID": "guardian1"})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_hub_config_binds_loopback_and_pins_hub_branch(self):
        cfg = {**common.DEFAULTS, "role": "hub", "hub_host": "hub.example.org"}
        data = json.loads(render.config_local(cfg))
        self.assertEqual(data["api"]["server"]["listen_uri"], "127.0.0.1:20001")
        self.assertTrue(data["api"]["server"]["use_forwarded_for_headers"])
        self.assertEqual(data["api"]["server"]["trusted_proxies"], ["127.0.0.1/32", "::1/128"])
        self.assertEqual(data["prometheus"]["listen_addr"], "127.0.0.1")
        self.assertEqual(data["cscli"]["hub_branch"], "master")

    def test_member_config_has_local_listener(self):
        cfg = {**common.DEFAULTS, "role": "member", "hub_url": "https://hub.example.org/"}
        self.assertEqual(json.loads(render.config_local(cfg))["api"]["server"]["listen_uri"], "127.0.0.1:20001")

    def test_acquisition_binds_sources_to_owner_uid(self):
        found = {"traefik": [{"module": "traefik1", "uid": 1001}], "samba": [{"module": "samba1", "uid": 0}]}
        docs = [json.loads(d) for d in render.acquisition(found, "/nonexistent").split("---\n")]
        traefik = [d for d in docs if d["labels"]["ns8_source"] == "traefik"][0]
        self.assertEqual(traefik["journalctl_filter"], ["CONTAINER_NAME=traefik", "_UID=1001"])
        samba = [d for d in docs if d["labels"]["ns8_source"] == "samba"][0]
        self.assertEqual(samba["journalctl_filter"], ["CONTAINER_NAME=samba-dc", "_UID=0"])
        self.assertTrue(all(d["labels"]["type"] == "syslog" for d in docs if d['source']=='journalctl'))

    def test_router_map(self):
        text = render.routers_parser({"gitea": [{"module": "gitea2"}], "organizr": [{"module": "organizr1"}]})
        expr = json.loads(text)["statics"][0]["expression"]
        self.assertIn('"gitea2-https@file"', expr)
        self.assertIn('"organizr1-http@file"', expr)
        text = render.routers_parser({"vaultwarden": [{"module": "vaultwarden1"}], "adguard": [{"module": "adguard1"}]})
        expr = json.loads(text)["statics"][0]["expression"]
        self.assertIn("? 'vaultwarden'", expr)
        self.assertIn('"vaultwarden1-https@file"', expr)
        self.assertIn("'adguard'", expr)
        self.assertNotIn("vaultwarden1-admin", expr, "only the application's own route, never an admin route name")
        self.assertEqual(json.loads(render.routers_parser({}))["statics"][0]["expression"], "''")

    def test_router_map_knows_maubot_and_ntfy(self):
        expr = json.loads(render.routers_parser({"maubot": [{"module": "maubot1"}], "ntfy": [{"module": "ntfy2"}]}))["statics"][0]["expression"]
        self.assertIn("? 'maubot'", expr)
        self.assertIn('"maubot1-https@file"', expr)
        self.assertIn("? 'ntfy'", expr)
        self.assertIn('"ntfy2-http@file"', expr)
        self.assertNotIn("maubot1-admin", expr)

    def test_router_map_does_not_end_the_enrich_stage(self):
        # onsuccess=next_stage would skip crowdsecurity/whitelists (sorted after ns8-router-apps in s02-enrich)
        # and private-network clients of Traefik-routed apps would get banned.
        parsed = json.loads(render.routers_parser({"gitea": [{"module": "gitea1"}]}))
        self.assertNotEqual(parsed.get("onsuccess"), "next_stage")

    def test_member_env_and_bouncer(self):
        with tempfile.TemporaryDirectory() as state:
            with mock.patch.dict(os.environ, {"AGENT_STATE_DIR": state}):
                common.write_secret("machine", "member1")
                common.write_secret("machine_password", "secret-pass")
                common.write_secret("bouncer_key", "bkey")
                cfg = {**common.DEFAULTS, "role": "member", "hub_url": "https://hub.example.org/"}
                env = render.crowdsec_env(cfg, "guardian1")
                bouncer = json.loads(render.bouncer(cfg, "guardian1"))
        self.assertNotIn("DISABLE_LOCAL_API", env)
        self.assertNotIn("LOCAL_API_URL", env)
        self.assertNotIn("AGENT_PASSWORD", env)
        self.assertIn("BOUNCER_KEY_guardian1_firewall=bkey\n", env)
        self.assertEqual(bouncer["api_url"], "http://127.0.0.1:20001/")
        self.assertEqual(bouncer["api_key"], "bkey")
        self.assertEqual(bouncer["nftables"]["ipv4"]["table"], "guardian")
        self.assertFalse(bouncer["insecure_skip_verify"])

    def test_hub_registers_local_bouncer(self):
        with tempfile.TemporaryDirectory() as state:
            with mock.patch.dict(os.environ, {"AGENT_STATE_DIR": state}):
                key = common.secret("bouncer_key")
                env = render.crowdsec_env({**common.DEFAULTS, "role": "hub"}, "guardian1")
                bouncer = json.loads(render.bouncer({**common.DEFAULTS, "role": "hub"}, "guardian1"))
        self.assertIn("BOUNCER_KEY_guardian1_firewall=%s\n" % key, env)
        self.assertNotIn("DISABLE_LOCAL_API", env)
        self.assertEqual(bouncer["api_url"], "http://127.0.0.1:20001/")

    def test_missing_ports_fail_clearly(self):
        with mock.patch.dict(os.environ, {"TCP_PORTS": "20001"}):
            with self.assertRaises(RuntimeError):
                render.ports()

    def test_render_all_reports_changes_once(self):
        with tempfile.TemporaryDirectory() as state, tempfile.TemporaryDirectory() as root:
            with mock.patch.dict(os.environ, {"AGENT_STATE_DIR": state}):
                common.secret("bouncer_key")
                cfg = {**common.DEFAULTS, "role": "hub", "hub_host": "hub.example.org"}
                first = render.render_all(cfg, "guardian1", state, root)
                second = render.render_all(cfg, "guardian1", state, root)
            self.assertTrue(first["reload"] and first["restart"])
            self.assertFalse(second["reload"] or second["restart"] or second["bouncer"])
            self.assertTrue(Path(state, "crowdsec_config/scenarios/ns8-gitea-web-bf.yaml").exists())
            self.assertEqual(oct(Path(state, "crowdsec.env").stat().st_mode & 0o777), "0o600")


class SambaLevelTests(unittest.TestCase):
    def test_raises_only_json_audit(self):
        self.assertEqual(lifecycle.samba_level("1 auth_audit:0 auth_json_audit:0"), "1 auth_audit:0 auth_json_audit:2")
        self.assertEqual(lifecycle.samba_level("3 auth_json_audit:5"), "3 auth_json_audit:5")
        self.assertEqual(lifecycle.samba_level("1"), "1 auth_json_audit:2")


class ActionNameTests(unittest.TestCase):
    # Actions the NS8 agent provides to every module (ns8-core
    # core/imageroot/usr/local/agent/actions). A module directory with the same
    # name adds a step to them; for these, a second JSON output breaks the action.
    RESERVED = {"get-name", "get-status", "set-name", "set-note", "list-volumes",
                "list-backup-repositories", "list-service-providers", "transfer-state",
                "import-module", "clone-module"}

    def test_no_collision_with_core_actions(self):
        actions = Path(__file__).resolve().parents[1] / "imageroot" / "actions"
        self.assertFalse(self.RESERVED & {p.name for p in actions.iterdir()})


if __name__ == "__main__":
    unittest.main()
