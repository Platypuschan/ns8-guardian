"""Shell command text executed in the guests. Every dynamic value is validated and shlex-quoted;
secrets travel on stdin, never in argv (which `ps` and journals would expose)."""
import ipaddress
import json
import re
import shlex
import uuid

MODULE_RE = re.compile(r'guardian[0-9]{1,4}')
ACTION_RE = re.compile(r'[a-z][a-z0-9-]{0,63}')
AGENT_RE = re.compile(r'module/[a-z][a-z0-9]{0,31}')
ENDPOINT_RE = re.compile(r'http://127\.0\.0\.1:[0-9]{2,5}/v1/events')
STAMP_RE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
TEST_NET = ipaddress.ip_network('198.51.100.0/24')
GUEST_ATTACK_IP = '198.51.100.1'


def valid_module(module):
    if not isinstance(module, str) or not MODULE_RE.fullmatch(module):
        raise ValueError('not a Guardian module id')
    return module


def _action(action):
    if not ACTION_RE.fullmatch(action or ''):
        raise ValueError('invalid action name')
    return action


def api_run(agent, action, data):
    """agent: 'cluster' or 'module/<id>'."""
    _action(action)
    if agent == 'cluster':
        target = action
    elif AGENT_RE.fullmatch(agent):
        target = '%s/%s' % (agent, action)
    else:
        raise ValueError('invalid agent')
    return 'api-cli run %s --data %s' % (target, shlex.quote(json.dumps(data, separators=(',', ':'))))


def api_run_stdin(action, data, agent='cluster'):
    _action(action)
    if agent == 'cluster':
        target = action
    elif AGENT_RE.fullmatch(agent):
        target = '%s/%s' % (agent, action)
    else:
        raise ValueError('invalid agent')
    return 'api-cli run %s --data -' % target, json.dumps(data, separators=(',', ':'))


def cscli(module, *args):
    valid_module(module)
    return 'runagent -m %s podman exec %s cscli %s' % (module, module, ' '.join(shlex.quote(a) for a in args))


def alerts_cmd(module):
    return cscli(module, 'alerts', 'list', '--limit', '0', '-o', 'json')


def nft_table_cmd():
    return 'nft list table ip guardian'


def boot_id_cmd():
    return 'cat /proc/sys/kernel/random/boot_id'


def unit_names(module):
    valid_module(module)
    return [module + '.service', module + '-bouncer.service', module + '-refresh.timer',
            module + '-gateway.service', module + '-sync.service']


def unit_states_cmd(module):
    return 'for u in %s; do printf "%%s %%s\\n" "$u" "$(systemctl is-active "$u")"; done' % ' '.join(unit_names(module))


def stop_module_units(module):
    return ['systemctl stop ' + unit for unit in reversed(unit_names(module))]


def send_event(endpoint, token, ip, event_id, occurred_at):
    if not ENDPOINT_RE.fullmatch(endpoint):
        raise ValueError('event endpoint must be the local loopback gateway')
    ipaddress.ip_address(ip)
    uuid.UUID(event_id)
    if not STAMP_RE.fullmatch(occurred_at):
        raise ValueError('bad timestamp')
    body = json.dumps({'schema_version': 1, 'id': event_id, 'occurred_at': occurred_at,
                       'event': 'authentication_failed', 'source_ip': ip}, separators=(',', ':'))
    cmd = "curl -sS -o /dev/null -w '%%{http_code}' --config - -H 'Content-Type: application/json' -d %s %s" % (shlex.quote(body), endpoint)
    return cmd, 'header = "Authorization: Bearer %s"\n' % token.replace('"', '')


def attacker_links(names):
    return ['gv%sh' % names.run_id, 'gv%sc' % names.run_id]


def attacker_ns(names):
    return 'glab-' + names.run_id


def attacker_setup(names, addresses):
    ns = attacker_ns(names)
    host, peer = attacker_links(names)
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if ip not in TEST_NET or str(ip) == GUEST_ATTACK_IP:
            raise ValueError('%s is not an allowed synthetic attacker address' % address)
    cmds = [
        'ip netns add %s' % ns,
        'ip link add %s type veth peer name %s' % (host, peer),
        'ip link set %s netns %s' % (peer, ns),
        'ip addr add %s/24 dev %s' % (GUEST_ATTACK_IP, host),
        'ip link set %s up' % host,
        'ip -n %s link set %s up' % (ns, peer),
        'ip -n %s link set lo up' % ns,
        'firewall-cmd --zone=public --add-interface=%s' % host,
    ]
    cmds += ['ip -n %s addr add %s/24 dev %s' % (ns, a, peer) for a in addresses]
    return cmds


def attacker_teardown(names):
    ns = attacker_ns(names)
    host = attacker_links(names)[0]
    return ['firewall-cmd --zone=public --remove-interface=%s' % host, 'ip netns del %s' % ns, 'ip link del %s' % host]


PROBE_PY = ('import socket,sys\n'
            's=socket.socket()\ns.settimeout(3)\ns.bind((sys.argv[1],0))\n'
            'try:\n s.connect((sys.argv[2],443))\n print("open")\n'
            'except socket.timeout:\n print("blocked")\n'
            'except ConnectionRefusedError:\n print("refused")\n')


def probe_reachable(names, source_ip):
    ipaddress.ip_address(source_ip)
    return 'ip netns exec %s timeout 10 python3 -c %s %s %s' % (
        attacker_ns(names), shlex.quote(PROBE_PY), source_ip, GUEST_ATTACK_IP)


def reachability(returncode, output):
    """True = TCP handshake completed, False = SYN silently dropped, None = the probe itself failed."""
    word = output.strip()
    if returncode == 0 and word == 'open':
        return True
    if returncode == 0 and word == 'blocked':
        return False
    return None


def restore_module_data(module_uuid, path, snapshot, node):
    uuid.UUID(module_uuid)
    if path != 'guardian/' + module_uuid:
        raise ValueError('unexpected backup path')
    if not re.fullmatch(r'[0-9a-f]{8,64}', snapshot or ''):
        raise ValueError('unexpected snapshot id')
    return {'path': path, 'snapshot': snapshot, 'node': int(node), 'replace': True}


STATE_SCRIPT = r'''
import json, sqlite3, sys
db = sqlite3.connect("file:%s/hybrid.db?mode=ro" % sys.argv[1], uri=True, timeout=15)
db.row_factory = sqlite3.Row
have = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
def rows(sql, table):
    return [dict(r) for r in db.execute(sql)] if table in have else []
meta = {r["key"]: r["value"] for r in db.execute("SELECT key,value FROM meta")} if "meta" in have else {}
print(json.dumps({
  "epoch": meta.get("epoch", ""), "hub_epoch": meta.get("hub_epoch", ""), "cursor": meta.get("cursor", ""),
  "sequence": meta.get("sequence", ""),
  "claims": rows("SELECT origin,id,value,expires_at,deleted,seq FROM claims", "claims"),
  "imports": rows("SELECT origin,id,value,expires_at,deleted,suppressed FROM imports", "imports"),
  "local_claims": rows("SELECT id,value,expires_at,deleted,pending FROM local_claims", "local_claims"),
}))
'''


def hybrid_state_script():
    return STATE_SCRIPT


def hybrid_state_cmd(module):
    valid_module(module)
    return 'python3 -I -c %s /var/lib/nethserver/%s/state' % (shlex.quote(STATE_SCRIPT), module)


def parse_hybrid_state(text):
    try:
        data = json.loads(text)
        for key in ('epoch', 'claims', 'imports', 'local_claims'):
            data[key]
        return data
    except (ValueError, KeyError, TypeError):
        raise ValueError('unparseable hybrid state probe output') from None


# -- stock CrowdSec detections driven through the real service (not the Guardian event path) ----------------------
SSH_ATTEMPTS = 12
HTTP_SCAN_PATHS = 36


def _synthetic_source(address):
    ip = ipaddress.ip_address(address)
    if ip not in TEST_NET or str(ip) == GUEST_ATTACK_IP:
        raise ValueError('%s is not an allowed synthetic attacker address' % address)
    return str(ip)


def ssh_attack_cmd(names, source_ip, attempts=SSH_ATTEMPTS):
    """Failed SSH logins against the guest's own sshd from the synthetic source (new invalid user names each time)."""
    source = _synthetic_source(source_ip)
    return ('for i in $(seq 1 %d); do ip netns exec %s timeout 20 ssh -o BatchMode=yes -o StrictHostKeyChecking=no '
            '-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 '
            '-o PreferredAuthentications=password,keyboard-interactive -b %s labattacker$i@%s true >/dev/null 2>&1 || true; sleep 1; done'
            % (int(attempts), attacker_ns(names), source, GUEST_ATTACK_IP))


HTTP_SCAN_PY = (
    'import socket,ssl,sys\n'
    'ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE\n'
    'paths=["/.env","/.git/config","/.env"]+["/lab-scan/page%d.php" % i for i in range(int(sys.argv[3]))]\n'
    'for path in paths:\n'
    ' try:\n'
    '  s=socket.socket(); s.settimeout(5); s.bind((sys.argv[1],0)); s.connect((sys.argv[2],443))\n'
    '  t=ctx.wrap_socket(s,server_hostname="lab.test")\n'
    '  t.sendall(("GET %s HTTP/1.1\\r\\nHost: lab.test\\r\\nConnection: close\\r\\n\\r\\n" % path).encode()); t.recv(512); t.close()\n'
    ' except OSError:\n'
    '  pass\n')


def http_scan_cmd(names, source_ip, paths=HTTP_SCAN_PATHS):
    """A path scan against the guest's Traefik (unknown host -> 404): the access log, not an application event, must ban it."""
    source = _synthetic_source(source_ip)
    # rc 124 = `timeout` cut the scan off (after the ban every request waits for its socket timeout): expected, the
    # scenario asserts the decision, nftables entry and drop afterwards. Any other non-zero rc is a real failure.
    return 'ip netns exec %s timeout 120 python3 -c %s %s %s %d; rc=$?; [ "$rc" -eq 124 ] && rc=0; exit "$rc"' % (
        attacker_ns(names), shlex.quote(HTTP_SCAN_PY), source, GUEST_ATTACK_IP, int(paths))


# -- optional feed-lifecycle fixture (disposable guests only) -----------------------------------------------------
# A controlled public-address route that lives entirely inside the guest: the HTTPS server and the probe sources sit in
# the run-owned attacker namespace, the CA anchor and hosts row exist only inside the guest and are removed again.
FEED_RANGE = ipaddress.ip_network('11.23.45.0/24')
FEED_SERVER_IP = '11.23.45.2'
FEED_HOST = 'guardian-feed-fixture.example.net'
FEED_DIR = '/run/guardian-feed-lab'
FEED_MARKER = 'guardian-feed-fixture-lab'
FEED_NAME_RE = re.compile(r'[a-z]{1,16}')
FEED_MODES = ('ok', 'error')
FEED_MAX_ENTRIES = 100000      # global stored-claim limit (feeds.MAX_ENTRIES), counted over unique entries of all feeds

FEED_SERVER_PY = r'''
import http.server, ssl, sys
from pathlib import Path
root = Path(sys.argv[1])
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        name = self.path.strip('/')
        body = root / (name + '.body')
        if not name.isalpha() or not body.exists() or (root / (name + '.mode')).exists() and (root / (name + '.mode')).read_text().strip() == 'error':
            self.send_response(503); self.send_header('Content-Length', '0'); self.end_headers(); return
        data = body.read_bytes()
        self.send_response(200); self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self, *args): pass
server = http.server.ThreadingHTTPServer(('11.23.45.2', 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(root / 'server.crt', root / 'server.key')
server.socket = context.wrap_socket(server.socket, server_side=True)
(root / 'ready').touch(); server.serve_forever()
'''


def _feed_address(address):
    ip = ipaddress.ip_address(address)
    if ip.version != 4 or ip not in FEED_RANGE:
        raise ValueError('%s is outside the owned feed fixture range %s' % (address, FEED_RANGE))
    return str(ip)


def feed_fixture_up_script(names, addresses):
    ns = attacker_ns(names)
    host, peer = attacker_links(names)
    adds = '\n'.join('ip -n %s addr add %s/32 dev %s 2>/dev/null || true' % (ns, _feed_address(a), peer)
                     for a in [FEED_SERVER_IP] + [a for a in addresses if a != FEED_SERVER_IP])
    return '''set -Eeuo pipefail
d=%(d)s
rm -rf "$d"; install -d -m 700 "$d"
%(adds)s
ip route replace %(range)s dev %(host)s
printf '%(srv)s %(fqdn)s # %(marker)s\\n' >>/etc/hosts
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Guardian disposable feed fixture CA' \\
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$d/ca.key" -out "$d/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=%(fqdn)s' -keyout "$d/server.key" -out "$d/server.csr" >/dev/null 2>&1
printf '%%s\\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' \\
  'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid,issuer' 'subjectAltName=DNS:%(fqdn)s' >"$d/extensions"
openssl x509 -req -in "$d/server.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial -days 1 -extfile "$d/extensions" -out "$d/server.crt" >/dev/null 2>&1
if command -v update-ca-certificates >/dev/null; then anchor=/usr/local/share/ca-certificates/%(marker)s.crt; else anchor=/etc/pki/ca-trust/source/anchors/%(marker)s.crt; fi
cp "$d/ca.crt" "$anchor"
if command -v update-ca-certificates >/dev/null; then update-ca-certificates >/dev/null 2>&1; else update-ca-trust extract >/dev/null 2>&1; fi
cat >"$d/server.py" <<'PY'
%(server)s
PY
: >"$d/feed.body"; : >"$d/expiry.body"
setsid nohup ip netns exec %(ns)s python3 "$d/server.py" "$d" >"$d/server.log" 2>&1 </dev/null &
echo $! >"$d/pid"
for _ in $(seq 1 60); do [[ -e "$d/ready" ]] && exit 0; sleep .5; done
cat "$d/server.log" >&2; exit 1
''' % {'d': FEED_DIR, 'adds': adds, 'range': FEED_RANGE, 'host': host, 'srv': FEED_SERVER_IP, 'fqdn': FEED_HOST,
       'marker': FEED_MARKER, 'server': FEED_SERVER_PY.strip('\n'), 'ns': ns}


def feed_fixture_down_script(names):
    host = attacker_links(names)[0]
    return '''set +e
d=%(d)s
[[ -s "$d/pid" ]] && kill "$(cat "$d/pid")" 2>/dev/null
python3 -I - <<'PY'
from pathlib import Path
p = Path('/etc/hosts'); p.write_text(''.join(l for l in p.read_text().splitlines(True) if '# %(marker)s' not in l))
PY
rm -f /usr/local/share/ca-certificates/%(marker)s.crt /etc/pki/ca-trust/source/anchors/%(marker)s.crt
if command -v update-ca-certificates >/dev/null; then update-ca-certificates --fresh >/dev/null 2>&1; else update-ca-trust extract >/dev/null 2>&1; fi
ip route del %(range)s dev %(host)s 2>/dev/null
rm -rf "$d"
exit 0
''' % {'d': FEED_DIR, 'marker': FEED_MARKER, 'range': FEED_RANGE, 'host': host}


def feed_body_cmd(name, addresses, generated=0):
    """Write the fixture body: the given owned addresses, one IPv6 line, plus `generated` public /32s from 12.0.0.0/8."""
    if not FEED_NAME_RE.fullmatch(name or ''):
        raise ValueError('invalid fixture name')
    lines = list(dict.fromkeys([_feed_address(a) for a in addresses] + ['2001:4860:abcd::2']))
    if type(generated) is not int or not 0 <= generated <= FEED_MAX_ENTRIES - len(lines):
        raise ValueError('generated entry count outside 0..%d (stored-claim limit %d includes the %d fixed lines)'
                         % (FEED_MAX_ENTRIES - len(lines), FEED_MAX_ENTRIES, len(lines)))
    program = ('import sys\nn=int(sys.argv[2])\nout=open(sys.argv[1],"w")\n'
               'out.write(sys.argv[3].replace(",","\\n")+"\\n")\n'
               'for i in range(1,n+1): out.write("12.%d.%d.%d\\n" % ((i>>16)&255,(i>>8)&255,i&255))\nout.close()\n')
    return 'python3 -I -c %s %s/%s.body %d %s && rm -f %s/%s.mode' % (
        shlex.quote(program), FEED_DIR, name, generated, shlex.quote(','.join(lines)), FEED_DIR, name)


def feed_mode_cmd(name, mode):
    if not FEED_NAME_RE.fullmatch(name or '') or mode not in FEED_MODES:
        raise ValueError('invalid fixture mode')
    return ('rm -f %s/%s.mode' % (FEED_DIR, name)) if mode == 'ok' else ('echo error >%s/%s.mode' % (FEED_DIR, name))


FEED_SAMPLER_PY = r'''
import json, os, sys, time
root, state = sys.argv[1], sys.argv[2]
def meminfo():
    for line in open('/proc/meminfo'):
        if line.startswith('MemAvailable:'): return int(line.split()[1])
def worker_rss():
    best = 0
    for pid in os.listdir('/proc'):
        if not pid.isdigit(): continue
        try:
            cmd = open('/proc/%s/cmdline' % pid, 'rb').read().replace(b'\0', b' ')
            if b'cscompanion' in cmd and b'feed' in cmd:
                for line in open('/proc/%s/status' % pid):
                    if line.startswith('VmHWM:'): best = max(best, int(line.split()[1]))
        except OSError: pass
    return best
low, rss, load, n = None, 0, 0.0, 0
while not os.path.exists(root + '/sampler.stop'):
    m = meminfo(); low = m if low is None else min(low, m)
    rss = max(rss, worker_rss()); load = max(load, os.getloadavg()[0]); n += 1
    time.sleep(1)
size = 0
for suffix in ('', '-wal', '-shm'):
    try: size += os.stat(state + '/feeds.db' + suffix).st_size
    except OSError: pass
open(root + '/sampler.json', 'w').write(json.dumps({'min_mem_available_kib': low or 0, 'max_worker_rss_kib': rss, 'samples': n,
                                                    'feeds_db_bytes': size, 'load1_max': load}))
'''


def feed_sampler_start_cmd(module):
    valid_module(module)
    return ('rm -f %s/sampler.stop %s/sampler.json; setsid nohup python3 -I -c %s %s /var/lib/nethserver/%s/state >/dev/null 2>&1 </dev/null & echo started'
            % (FEED_DIR, FEED_DIR, shlex.quote(FEED_SAMPLER_PY), FEED_DIR, module))


def feed_sampler_stop_cmd():
    return ('touch %s/sampler.stop; for _ in $(seq 1 30); do [[ -s %s/sampler.json ]] && break; sleep 1; done; cat %s/sampler.json'
            % (FEED_DIR, FEED_DIR, FEED_DIR))


FEED_ELEMENTS_PY = (
    'import json,subprocess\n'
    'd=json.loads(subprocess.run(["nft","-j","list","table","inet","guardian_feeds"],capture_output=True,text=True,check=True).stdout)\n'
    'print(sum(len(i["set"].get("elem",[])) for i in d["nftables"] if "set" in i))\n')


def feed_elements_cmd():
    return 'python3 -I -c %s' % shlex.quote(FEED_ELEMENTS_PY)
