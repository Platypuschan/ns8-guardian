"""Contract tests: the HTTP statuses that the maubot and ntfy rules rely on.

Hand-written replay fixtures cannot notice an application update that changes these statuses. Skipped unless
RUN_NTFY_CONTRACT=1 / RUN_MAUBOT_CONTRACT=1 (needs podman and the images; no network access of the containers needed).
Images: NTFY_IMAGE, MAUBOT_IMAGE (defaults: the versions the modules pin).
"""
import json
import os
import secrets
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request

NTFY_IMAGE = os.environ.get("NTFY_IMAGE", "docker.io/binwiederhier/ntfy:v2.38.2")
MAUBOT_IMAGE = os.environ.get("MAUBOT_IMAGE", "dock.mau.dev/maubot/maubot:v0.6.0")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def podman(*args, check=True):
    return subprocess.run(["podman", *args], capture_output=True, text=True, check=check)


def request(url, method="GET", data=None, headers=None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status
    except urllib.error.HTTPError as err:
        return err.code


def wait_up(url):
    for _ in range(60):
        try:
            request(url)
            return
        except (urllib.error.URLError, ConnectionError, OSError):
            time.sleep(1)
    raise AssertionError("application did not start: " + url)


@unittest.skipUnless(os.environ.get("RUN_NTFY_CONTRACT") == "1", "set RUN_NTFY_CONTRACT=1")
class NtfyContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.name = "guardian-contract-ntfy-" + secrets.token_hex(4)
        cls.port = free_port()
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = os.path.join(cls.tmp.name, "server.yml")
        with open(cfg, "w") as fd:
            fd.write('base-url: "http://127.0.0.1"\nlisten-http: ":80"\ncache-file: "/var/lib/ntfy/cache.db"\n'
                     'auth-file: "/var/lib/ntfy/auth.db"\nauth-default-access: "deny-all"\nenable-login: true\n'
                     'enable-signup: false\nbehind-proxy: true\n')
        os.chmod(cfg, 0o644)
        podman("run", "-d", "--name", cls.name, "-p", "127.0.0.1:%d:80" % cls.port, "-v", cfg + ":/etc/ntfy/server.yml:ro,z",
               "-v", cls.name + ":/var/lib/ntfy", NTFY_IMAGE, "serve")
        cls.password = "Ct-" + secrets.token_hex(10)
        cls.base = "http://127.0.0.1:%d" % cls.port
        wait_up(cls.base + "/v1/health")
        podman("exec", "-e", "NTFY_PASSWORD=" + cls.password, cls.name, "ntfy", "user", "add", "probe")
        podman("exec", cls.name, "ntfy", "access", "probe", "alpha", "rw")

    @classmethod
    def tearDownClass(cls):
        podman("rm", "-f", cls.name, check=False)
        podman("volume", "rm", "-f", cls.name, check=False)
        cls.tmp.cleanup()

    def basic(self, user, password):
        import base64
        return {"Authorization": "Basic " + base64.b64encode((user + ":" + password).encode()).decode()}

    def test_statuses_the_rule_relies_on(self):
        url = self.base + "/alpha/json?poll=1"
        self.assertEqual(request(url, headers=self.basic("probe", "wrong")), 401, "wrong password must be 401 (GET)")
        self.assertEqual(request(self.base + "/v1/account", headers=self.basic("nobody", "x")), 401, "unknown user must be 401")
        self.assertEqual(request(self.base + "/v1/account/token", "POST", b"", self.basic("probe", "wrong")), 401)
        self.assertEqual(request(url), 403, "anonymous request on a deny-all server must be 403, not counted")
        self.assertEqual(request(self.base + "/beta/json?poll=1", headers=self.basic("probe", self.password)), 403,
                         "valid user without permission must be 403, not counted")
        self.assertEqual(request(url, headers=self.basic("probe", self.password)), 200)


@unittest.skipUnless(os.environ.get("RUN_MAUBOT_CONTRACT") == "1", "set RUN_MAUBOT_CONTRACT=1")
class MaubotContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.name = "guardian-contract-maubot-" + secrets.token_hex(4)
        cls.port = free_port()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.password = "Ct-" + secrets.token_hex(10)
        config = {
            "database": "sqlite:/data/maubot.db", "crypto_database": "default", "crypto_db_pickle_key": "mau.crypto",
            "plugin_directories": {"upload": "/data/plugins", "load": ["/data/plugins"], "trash": "/data/trash"},
            "plugin_databases": {"sqlite": "/data/dbs", "postgres": None},
            "server": {"hostname": "0.0.0.0", "port": 29316, "public_url": "https://localhost", "ui_base_path": "/_matrix/maubot",
                       "plugin_base_path": "/_matrix/maubot/plugin/", "override_resource_path": "/opt/maubot/frontend",
                       "unshared_secret": secrets.token_urlsafe(32)},
            "homeservers": {}, "admins": {"admin": cls.password},
            "api_features": {"login": True, "plugin": True, "instance": True, "client": True, "log": True},
        }
        os.makedirs(os.path.join(cls.tmp.name, "config"))
        with open(os.path.join(cls.tmp.name, "config", "maubot.yaml"), "w") as fd:
            json.dump(config, fd)  # JSON is valid YAML
        os.chmod(os.path.join(cls.tmp.name, "config"), 0o755)
        os.chmod(os.path.join(cls.tmp.name, "config", "maubot.yaml"), 0o644)
        podman("run", "-d", "--name", cls.name, "-p", "127.0.0.1:%d:29316" % cls.port, "-v", cls.name + ":/data:z",
               "-v", os.path.join(cls.tmp.name, "config") + ":/etc/maubot:ro,z", "--entrypoint", "/bin/sh", MAUBOT_IMAGE,
               "-c", "mkdir -p /data/plugins /data/trash /data/dbs && exec python3 -m maubot -c /etc/maubot/maubot.yaml --no-update")
        cls.base = "http://127.0.0.1:%d/_matrix/maubot" % cls.port
        wait_up(cls.base + "/")

    @classmethod
    def tearDownClass(cls):
        podman("rm", "-f", cls.name, check=False)
        podman("volume", "rm", "-f", cls.name, check=False)
        cls.tmp.cleanup()

    def login(self, user, password):
        return request(self.base + "/v1/auth/login", "POST", json.dumps({"username": user, "password": password}).encode())

    def test_statuses_the_rule_relies_on(self):
        self.assertEqual(self.login("admin", "wrong"), 401, "wrong password must be 401")
        self.assertEqual(self.login("nobody", "wrong"), 401, "unknown user must be 401")
        self.assertEqual(self.login("admin", self.password), 200, "success must be 200")
        for _ in range(8):
            self.assertEqual(self.login("admin", "wrong"), 401, "maubot must not lock out or rate-limit the source")


if __name__ == "__main__":
    unittest.main()
