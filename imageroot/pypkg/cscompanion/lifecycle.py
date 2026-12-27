"""Host services of the rootful module: CrowdSec, firewall bouncer, refresh timer."""
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import subprocess
import time

from . import discovery, render
from .common import atomic_write, load_config, state_dir

UNIT_DIR = Path("/etc/systemd/system")


def module_id():
    return os.environ["MODULE_ID"]


def run(args, check=True, timeout=120, **kwargs):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=timeout, **kwargs)


def systemctl(*args, check=True):
    return run(["systemctl", *args], check=check)


WRITER_STOP_TIMEOUT = 60
WRITER_STOP_INTERVAL = 0.5


def stop_writers_confirmed(units, timeout=None, interval=None, sleep=time.sleep):
    """Stop every existing unit of ``units`` and prove that none is running.

    Units that are not installed (the optional feed timer/service, or a role the
    module does not run) are skipped; a unit that exists must end up inactive or
    failed. Anything else (a failed stop, a stop that does not finish, a partial
    stop) raises before any caller touches a database."""

    timeout = WRITER_STOP_TIMEOUT if timeout is None else timeout
    interval = WRITER_STOP_INTERVAL if interval is None else interval
    present = []
    for unit in units:
        load = systemctl("show", "-p", "LoadState", "--value", unit, check=False)
        if load.returncode == 0 and load.stdout.strip() == "not-found":
            continue
        present.append(unit)
    if present:
        systemctl("stop", *present, check=False)
    deadline = time.monotonic() + timeout
    while True:
        running = []
        for unit in present:
            state = systemctl("is-active", unit, check=False).stdout.strip()
            if state not in ("inactive", "failed"):
                running.append(unit + ":" + (state or "unknown"))
        if not running:
            return present
        if time.monotonic() >= deadline:
            raise RuntimeError("These units are not stopped (%s); the databases were not changed" % ", ".join(running))
        sleep(interval)


def cscli(*args, check=True, timeout=60):
    result = run(["podman", "exec", module_id(), "cscli", *args], check=False, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError("cscli %s failed: %s" % (args[0] if args else "", (result.stderr or result.stdout).strip()[-400:]))
    return result


def cscli_json(*args):
    out = cscli(*args, "-o", "json").stdout.strip()
    return json.loads(out) if out and out != "null" else []


def image(name):
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(name + " is missing from the NS8 module environment")
    return value


def units():
    module = module_id()
    state = state_dir()
    journal = "".join(" --volume=%s:%s:ro" % (d, d) for d in discovery.journal_dirs())
    crowdsec = (
        "/usr/bin/podman run --rm --replace --name=%s --network=host --security-opt=label=disable"
        " --env-file=%s/crowdsec.env --volume=%s/crowdsec_config:/etc/crowdsec"
        " --volume=%s/crowdsec_data:/var/lib/crowdsec/data%s --volume=/etc/machine-id:/etc/machine-id:ro"
        " --volume=%s/events:/var/log/ns8-events:ro"
        " --entrypoint=/bin/bash --volume=%s/offline-start.sh:/offline-start.sh:ro"
        " --log-driver=journald %s /offline-start.sh"
    ) % (module, state, state, state, journal, state, state, image("GUARDIAN_ENGINE_IMAGE"))
    bouncer = (
        "/usr/bin/podman run --rm --replace --name=%s-bouncer --network=host --security-opt=label=disable"
        " --cap-drop=all --cap-add=NET_ADMIN --cap-add=NET_RAW"
        " --volume=%s/crowdsec_config/bouncer.yaml:/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml:ro"
        " --log-driver=journald %s"
    ) % (module, state, image("CROWDSEC_FIREWALL_BOUNCER_IMAGE"))
    refresh = "/usr/local/bin/runagent -m %s python3 -m cscompanion.refresh" % module
    # The journald log driver records the container output; systemd would log
    # the same lines a second time from the attached podman process.
    common = ("StartLimitIntervalSec=0\n\n[Service]\nRestart=always\nRestartSec=10\nTimeoutStopSec=40\n"
              "StandardOutput=null\n")
    return {
        module + '-sync.service': (
            '[Unit]\nDescription=Private CrowdSec sync (%s)\nStartLimitIntervalSec=0\n'
            '\n[Service]\nRestart=always\nRestartSec=5\nExecStart=/usr/local/bin/runagent -m %s python3 -m cscompanion.sync\n'
            '\n[Install]\nWantedBy=multi-user.target\n'
        ) % (module,module),
        module + '-gateway.service': (
            '[Unit]\nDescription=Private CrowdSec gateway (%s)\nStartLimitIntervalSec=0\n'
            '\n[Service]\nRestart=always\nRestartSec=5\nExecStart=/usr/local/bin/runagent -m %s python3 -m cscompanion.gateway\n'
            '\n[Install]\nWantedBy=multi-user.target\n'
        ) % (module,module),
        module + ".service": (
            "[Unit]\nDescription=Guardian engine (%s)\nAfter=network-online.target\nWants=network-online.target\n%s"
            "ExecStart=%s\nExecStop=/usr/bin/podman stop --ignore -t 20 %s\n\n[Install]\nWantedBy=multi-user.target\n"
        ) % (module, common, crowdsec, module),
        module + "-bouncer.service": (
            "[Unit]\nDescription=Guardian firewall bouncer (%s)\nAfter=network-online.target %s.service\n"
            "Wants=network-online.target\n%s"
            "ExecStart=%s\nExecStop=/usr/bin/podman stop --ignore -t 20 %s-bouncer\n\n[Install]\nWantedBy=multi-user.target\n"
        ) % (module, module, common, bouncer, module),
        module + '-feeds.service': (
            '[Unit]\nDescription=Guardian optional feed refresh (%s)\nAfter=network-online.target\n'
            '\n[Service]\nType=oneshot\nUMask=0077\nTimeoutStartSec=90\nMemoryMax=512M\nCPUQuota=50%%\n'
            'NoNewPrivileges=true\nProtectSystem=strict\nReadWritePaths=%s\nProtectHome=true\nPrivateTmp=true\n'
            'RuntimeDirectory=guardian-feeds\nRuntimeDirectoryMode=0700\nRuntimeDirectoryPreserve=yes\n'
            'PrivateDevices=true\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n'
            'CapabilityBoundingSet=CAP_NET_ADMIN CAP_SETUID CAP_SETGID CAP_KILL\n'
            'ExecStart=/usr/local/bin/runagent -m %s python3 -m cscompanion.feed_jobs\n'
        ) % (module, state, module),
        module + '-feeds.timer': (
            '[Unit]\nDescription=Guardian optional feed expiry/refresh (%s)\n'
            '\n[Timer]\nOnBootSec=20s\nOnUnitActiveSec=30s\nAccuracySec=5s\n'
            '\n[Install]\nWantedBy=timers.target\n'
        ) % module,
        module + "-refresh.service": (
            "[Unit]\nDescription=Guardian source discovery (%s)\n\n[Service]\nType=oneshot\nExecStart=%s\n"
        ) % (module, refresh),
        module + "-refresh.timer": (
            "[Unit]\nDescription=Guardian source discovery (%s)\n\n[Timer]\nOnBootSec=2min\n"
            "OnUnitActiveSec=2min\nAccuracySec=15s\n\n[Install]\nWantedBy=timers.target\n"
        ) % module,
    }


def install_units(*, feeds=True):
    """Install core independently; direct callers also install optional feed units."""
    changed = _install_units(feeds=False)
    if feeds:
        from .feed_jobs import operation_lock
        with operation_lock(state_dir(), blocking=True):
            changed = _install_feed_units_locked() or changed
    return changed


def _install_feed_units_locked():
    """Caller holds operation_lock across optional installation and activation."""
    from .feed_jobs import rollback_prepared
    if rollback_prepared(state_dir()):
        return False
    return _install_units(feeds=True)


def _install_units(*, feeds):
    optional = {module_id() + '-feeds.service', module_id() + '-feeds.timer'}
    changed = False
    for name, text in units().items():
        if (name in optional) != feeds:
            continue
        path = UNIT_DIR / name
        try:
            same = path.read_text() == text
        except FileNotFoundError:
            same = False
        if not same:
            atomic_write(path, text, 0o644)
            changed = True
    if changed:
        systemctl("daemon-reload")
    return changed


def remove_units():
    module = module_id()
    for name in (module + '-feeds.timer', module + '-feeds.service', module + '-sync.service', module + '-gateway.service', module + "-refresh.timer", module + "-refresh.service", module + "-bouncer.service", module + ".service"):
        systemctl("disable", "--now", name, check=False)
        (UNIT_DIR / name).unlink(missing_ok=True)
    systemctl("daemon-reload", check=False)


def prepare_dirs():
    state = state_dir()
    for path in (state / "crowdsec_config", state / "crowdsec_data", state / "backup", state / 'events'):
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    (state/'events/auth.jsonl').touch(mode=0o600,exist_ok=True)
    os.chmod(state/'events/auth.jsonl',0o600)
    os.chmod(state/'events',0o700)


def wait_lapi(timeout=180):
    """Wait until cscli can talk to the LAPI (local on a hub, remote on a member)."""
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        result = cscli("lapi", "status", check=False, timeout=30)
        if result.returncode == 0:
            return
        last = (result.stderr or result.stdout).strip()[-300:]
        time.sleep(3)
    raise RuntimeError("CrowdSec API is not reachable: " + last)


def wait_agent(timeout=240):
    """Wait until the agent reads its log sources.

    The journal sources start at the end of the journal ("journalctl -n 0"),
    so lines written before this point are never read.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = run(["podman", "logs", module_id()], check=False, timeout=60)
        if "Starting processing data" in result.stdout + result.stderr:
            return True
        time.sleep(3)
    raise RuntimeError("CrowdSec did not start reading its log sources")


def apply(cfg, restart=False):
    """Render configuration and bring the services to the configured state."""
    module = module_id()
    prepare_dirs()
    result = render.render_all(cfg, module, state_dir())
    install_units(feeds=False)
    systemctl("enable", module + ".service")
    if restart or result["restart"] or systemctl("is-active", "--quiet", module + ".service", check=False).returncode:
        systemctl("restart", module + ".service")
    elif result["reload"]:
        run(["podman", "kill", "--signal", "HUP", module], check=False)
    wait_lapi()
    wait_agent()
    if ensure_community(cfg):
        systemctl("restart", module + ".service")
        wait_lapi()
        wait_agent()
        restart = True
    systemctl("enable", module + "-bouncer.service")
    if restart or result["restart"] or result["bouncer"] or systemctl("is-active", "--quiet", module + "-bouncer.service", check=False).returncode:
        systemctl("restart", module + "-bouncer.service")
    systemctl("enable", "--now", module + "-refresh.timer")
    systemctl('enable','--now',module+'-gateway.service',module+'-sync.service')
    if restart:
        systemctl('restart',module+'-gateway.service',module+'-sync.service')
    apply_samba_audit(cfg, result["found"])
    # A feed failure must never prevent the independent core services starting.
    from .feed_jobs import operation_lock, require_feed_success, rollback_prepared
    with operation_lock(state_dir(), blocking=True):
        current = load_config()
        sync_allowlist(current)
        if rollback_prepared(state_dir()):
            result['feeds'] = {'state': 'rollback_prepared'}
            return result
        try:
            _install_feed_units_locked()
            result["feeds"] = apply_feed_policy(current, lock_held=True)
            require_feed_success(result["feeds"])
            systemctl("enable", "--now", module + "-feeds.timer")
        except Exception:
            raise RuntimeError('Feed policy application failed') from None
    return result


COMMUNITY_RETRY_SECONDS = 3600


def community_state():
    try:
        return json.loads((state_dir() / "community.json").read_text())
    except (FileNotFoundError, ValueError):
        return {}


def _save_community(data):
    atomic_write(state_dir() / "community.json", json.dumps(data, sort_keys=True) + "\n", 0o600)


def ensure_community(cfg):
    """Opt-in CrowdSec community blocklist. Returns True when the engine configuration changed and needs a restart.

    The upstream entry point stays offline (DISABLE_ONLINE_API); registration with the Central API happens here, once,
    and a failure (no internet, rate limit) is recorded instead of blocking the module. Switching the option off removes
    the imported entries AND the credentials: the Central API only sends changes to a known machine, so a later
    opt-in must register afresh to receive the full list again."""
    creds = state_dir() / "crowdsec_config" / render.CAPI_CREDENTIALS
    info = community_state()
    if not cfg.get("community_blocklist"):
        if creds.is_file():
            # Imported entries would otherwise stay active until they expire (days).
            for origin in ("CAPI", "lists"):
                cscli("decisions", "delete", "--origin", origin, check=False, timeout=180)
            creds.unlink()
            _save_community({})
            return True
        return False
    if creds.is_file() and creds.stat().st_size:
        if info.get("error"):
            _save_community({})
        return False
    if time.time() - info.get("failed_at", 0) < COMMUNITY_RETRY_SECONDS:
        return False
    module = module_id()
    conf = state_dir() / "crowdsec_config" / "config.yaml.local"
    atomic_write(conf, render.config_local(cfg, registering=True), 0o644)
    result = cscli("capi", "register", "-f", "/etc/crowdsec/" + render.CAPI_CREDENTIALS, check=False, timeout=90)
    if result.returncode == 0 and creds.is_file() and creds.stat().st_size:
        os.chmod(creds, 0o600)
        _save_community({})
        render.render_all(cfg, module, state_dir())
        return True
    creds.unlink(missing_ok=True)
    _save_community({"error": ((result.stderr or result.stdout) or "registration failed").strip()[-300:], "failed_at": time.time()})
    render.render_all(cfg, module, state_dir())
    return False


def community_health():
    try:
        return json.loads((state_dir() / "community-health.json").read_text())
    except (FileNotFoundError, ValueError):
        return {}


COMMUNITY_LOG_WINDOW = 6 * 3600
COMMUNITY_ERROR_THRESHOLD = 3
_CLOUD_ERROR = re.compile(r"level=error .*(api\.crowdsec\.net|central API|capi)", re.I)


def probe_community(cfg):
    """Record whether the engine reaches the Central API, read from the engine's own journal.

    Never contacts the Central API: the first version ran `cscli capi status` on every refresh run (every 2 minutes),
    and node2 started to get `API error: Forbidden` on pull, signals and metrics. Registration succeeds once;
    afterwards only the engine's log shows that the pull stopped. Several errors within the window count as an
    outage; one transient timeout does not."""
    creds = state_dir() / "crowdsec_config" / render.CAPI_CREDENTIALS
    path = state_dir() / "community-health.json"
    if not cfg.get("community_blocklist") or not (creds.is_file() and creds.stat().st_size):
        path.unlink(missing_ok=True)
        return
    now = time.time()
    result = run(["journalctl", "-t", module_id(), "--since", "-%d seconds" % COMMUNITY_LOG_WINDOW, "--no-pager",
                  "-o", "short-unix"], check=False, timeout=60)
    if result.returncode:
        return
    errors = []
    for line in result.stdout.splitlines():
        if not _CLOUD_ERROR.search(line):
            continue
        try:
            at = float(line.split(" ", 1)[0])
        except ValueError:
            continue
        if now - COMMUNITY_LOG_WINDOW <= at <= now + 60:
            errors.append((at, line))
    last_at, last_line = max(errors) if errors else (None, "")
    message = re.sub(r'^\S+ \S+ \S+: (time="[^"]*" )?', "", last_line)
    atomic_write(path, json.dumps({"ok": len(errors) < COMMUNITY_ERROR_THRESHOLD, "checked_at": now, "errors": len(errors),
                                   "last_error_at": last_at, "error": " ".join(message.split())[-300:]}, sort_keys=True) + "\n", 0o600)


def community_entries():
    """Number of active entries imported from the Central API (0 when disabled)."""
    result = cscli("decisions", "list", "--all", "--origin", "CAPI", "--limit", "0", "-o", "raw", check=False, timeout=120)
    return max(0, len(result.stdout.splitlines()) - 1) if result.returncode == 0 else None


ALLOWLIST = "ns8-companion"


def sync_allowlist(cfg):
    """Make the hub's centralized allowlist equal to the configured entries."""
    lists = cscli_json("allowlists", "list")
    if not any(item.get("name") == ALLOWLIST for item in lists or []):
        cscli("allowlists", "create", ALLOWLIST, "--description", "Managed by the NS8 Guardian")
    current = cscli_json("allowlists", "inspect", ALLOWLIST)
    present = {i.get("value") for i in (current.get("items") or [])} if isinstance(current, dict) else set()
    wanted = set(cfg["allowlist"])
    if present - wanted:
        cscli("allowlists", "remove", ALLOWLIST, *sorted(present - wanted))
    if wanted - present:
        cscli("allowlists", "add", ALLOWLIST, *sorted(wanted - present))


def route(cfg, delete=False):
    import agent
    import agent.tasks
    traefik = agent.resolve_agent_id("traefik@node")
    if not traefik:
        raise RuntimeError("The NS8 Traefik module of this node was not found")
    data = {"instance": module_id()}
    if not delete:
        data.update(url="http://127.0.0.1:%d" % render.gateway_port(), host=cfg["hub_host"],
                    # Publish only the peer sync endpoint; event ingestion stays loopback-only.
                    path="/v1/sync", http2https=True, lets_encrypt=bool(cfg["lets_encrypt"]))
    result = agent.tasks.run(agent_id=traefik, action="delete-route" if delete else "set-route", data=data)
    if result["exit_code"] and not delete:
        raise RuntimeError("Traefik route configuration failed")


# --- Samba authentication audit -------------------------------------------

SAMBA_DEFAULT = "1 auth_audit:0 auth_json_audit:0"


def samba_level(old):
    level = re.search(r"(?:^|\s)auth_json_audit:(\d+)(?:\s|$)", old)
    if level and int(level[1]) >= 2:
        return old
    return (re.sub(r"(?:^|\s)auth_json_audit:\S+", "", old).strip() + " auth_json_audit:2").strip()


def apply_samba_audit(cfg, found):
    """Raise Samba's JSON auth audit level in the running process only.

    The saved Samba environment is never changed, so removing this module or
    restarting Samba without it returns to Samba's own setting.
    """
    marker = state_dir() / "samba-levels.json"
    try:
        levels = json.loads(marker.read_text())
    except (FileNotFoundError, ValueError):
        levels = {}
    if not cfg.get("samba_audit"):
        restore_samba_audit()
        return
    for item in found.get("samba", []):
        module = item["module"]
        env = discovery.read_env(Path("/var/lib/nethserver") / module / "state" / "environment")
        old = env.get("SAMBA_LOGLEVEL", SAMBA_DEFAULT)
        new = samba_level(old)
        if new == old:
            continue
        levels.setdefault(module, old)
        atomic_write(marker, json.dumps(levels) + "\n")
        run(["runagent", "-m", module, "podman", "exec", "samba-dc", "smbcontrol", "all", "debug", new], check=False)


def restore_samba_audit():
    marker = state_dir() / "samba-levels.json"
    try:
        levels = json.loads(marker.read_text())
    except (FileNotFoundError, ValueError):
        return
    for module, level in levels.items():
        run(["runagent", "-m", module, "podman", "exec", "samba-dc", "smbcontrol", "all", "debug", level], check=False)
    marker.unlink(missing_ok=True)


# --- Optional feeds -------------------------------------------------------


def apply_feed_policy(cfg, *, lock_held=False):
    if not (state_dir() / 'feeds.db').exists():
        return {'state': 'not_configured'}
    from .feed_jobs import apply_current
    return apply_current(state_dir(), config_loader=load_config, lock_held=lock_held)


# --- Backup ----------------------------------------------------------------

def dump_database():
    """Consistent SQLite backup API copies (including private WAL journals)."""
    copied=False
    for source in (state_dir()/'crowdsec_data/crowdsec.db',state_dir()/'hybrid.db',state_dir()/'feeds.db'):
        if not source.exists(): continue
        target=state_dir()/'backup'/source.name
        target.parent.mkdir(mode=0o700,exist_ok=True)
        tmp=target.with_suffix('.tmp'); tmp.unlink(missing_ok=True)
        src=sqlite3.connect('file:%s?mode=ro'%source,uri=True,timeout=30)
        dst=sqlite3.connect(tmp)
        try: src.backup(dst)
        finally: dst.close(); src.close()
        os.chmod(tmp,0o600); os.replace(tmp,target); copied=True
    return copied


def restore_database():
    """Restore consistent snapshots. Caller must stop all writers first."""
    copied=False
    for name,target in [('crowdsec.db',state_dir()/'crowdsec_data/crowdsec.db'),('hybrid.db',state_dir()/'hybrid.db'),('feeds.db',state_dir()/'feeds.db')]:
        backup=state_dir()/'backup'/name
        if not backup.exists(): continue
        target.parent.mkdir(mode=0o700,exist_ok=True)
        for suffix in ('','-wal','-shm'): Path(str(target)+suffix).unlink(missing_ok=True)
        target.write_bytes(backup.read_bytes()); os.chmod(target,0o600); copied=True
    if (state_dir()/'hybrid.db').exists():
        # Peers may hold cursors from after this snapshot: tell them to start over.
        from .hybrid import Store
        Store(state_dir()).new_epoch()
    return copied


def services_state():
    module = module_id()
    names = (module + ".service", module + "-bouncer.service", module + "-refresh.timer", module+'-gateway.service', module+'-sync.service', module+'-feeds.timer')
    return {n: systemctl("is-active", n, check=False).stdout.strip() or "unknown" for n in names}


def shell_quote(args):
    return " ".join(shlex.quote(a) for a in args)
