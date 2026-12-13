#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# ONLY disposable NS8 CI guests; requires ns8-smoke's owned csc-attacker namespace.
# Full native actions + production HTTPS downloader + hardened feed worker.
set -Eeuo pipefail
module="${1:?installed module}"
hub_host="${2:?hub hostname}"
[[ "$module" =~ ^guardian[0-9]+$ ]] || exit 64
state="/var/lib/nethserver/$module/state"
fixture="$(mktemp -d /root/guardian-feed-test.XXXXXX)"
server_pid=''
anchor=''
marker="guardian-feed-fixture-$module"
refresh_trust() {
    if command -v update-ca-certificates >/dev/null; then update-ca-certificates >/dev/null 2>&1
    else update-ca-trust extract >/dev/null 2>&1; fi
}
cleanup() {
    local code=$?
    trap - EXIT
    if [[ -n "$server_pid" ]]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
    # Remove only this fixture's hosts row; preserve the rest of the guest's hosts file.
    python3 - "$marker" <<'PY'
from pathlib import Path
import sys
p=Path('/etc/hosts'); p.write_text(''.join(line for line in p.read_text().splitlines(True) if '# '+sys.argv[1] not in line))
PY
    if [[ -n "$anchor" ]]; then rm -f "$anchor"; refresh_trust || true; fi
    ip route del 11.23.45.2/32 dev csc-test 2>/dev/null || true
    ip route del 11.23.45.3/32 dev csc-test 2>/dev/null || true
    ip -n csc-attacker addr del 11.23.45.2/32 dev csc-client 2>/dev/null || true
    ip -n csc-attacker addr del 11.23.45.3/32 dev csc-client 2>/dev/null || true
    rm -rf -- "$fixture"
    exit "$code"
}
trap cleanup EXIT
json_assert() { python3 -c "import json,sys; d=json.load(sys.stdin); assert $1, d"; }
# The feed timer can hold the operation lock while a native action runs (hosted run 49162351947 hit this on
# refresh-feed). Retry only the explicit "busy" refusal; any other failure is a real failure.
action() { local data='{}' o a e; if [[ $# -ge 2 ]]; then data=$2; fi; e="$(mktemp)"; for a in 1 2 3 4 5 6 7 8; do if o="$(api-cli run "module/$module/$1" --data "$data" 2>"$e")"; then rm -f "$e"; printf '%s\n' "$o"; return 0; fi; if [[ "$a" == 8 ]] || ! grep -q 'Feed worker is busy' "$e"; then cat "$e" >&2; rm -f "$e"; return 1; fi; sleep 5; done; }
probe() {
    ip netns exec csc-attacker curl -sk --interface 11.23.45.3 --max-time 2 -o /dev/null -w '%{http_code}' \
        -H 'Content-Type: application/json' -d '{"username":"admin","password":"wrong-feed-test-password"}' \
        https://198.51.100.1/cluster-admin/api/login
}
wait_member() {
    for _ in $(seq 1 40); do nft list table ip guardian | grep -q 11.23.45.3 && return 0; sleep 1; done
    return 1
}

echo '=== native feed default: no DB and no feed firewall'
action list-feeds | json_assert 'd["feeds"] == []'
[[ ! -e "$state/feeds.db" ]]
if nft list table inet guardian_feeds >/dev/null 2>&1; then echo 'unexpected default feed table' >&2; exit 1; fi

# A controlled public-address route stays entirely inside this disposable guest.
# No public endpoint is contacted, and production SSRF/TLS checks remain enabled.
ip -n csc-attacker addr add 11.23.45.2/32 dev csc-client
ip -n csc-attacker addr add 11.23.45.3/32 dev csc-client
ip route add 11.23.45.2/32 dev csc-test
ip route add 11.23.45.3/32 dev csc-test
[[ "$(probe)" == 401 ]]
printf '11.23.45.2 guardian-feed-fixture.example.net # %s\n' "$marker" >>/etc/hosts
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Guardian disposable feed fixture CA' \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$fixture/ca.key" -out "$fixture/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=guardian-feed-fixture.example.net' \
    -keyout "$fixture/server.key" -out "$fixture/server.csr" >/dev/null 2>&1
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' \
    'extendedKeyUsage=serverAuth' 'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid,issuer' \
    'subjectAltName=DNS:guardian-feed-fixture.example.net' >"$fixture/extensions"
openssl x509 -req -in "$fixture/server.csr" -CA "$fixture/ca.crt" -CAkey "$fixture/ca.key" \
    -CAcreateserial -days 1 -extfile "$fixture/extensions" -out "$fixture/server.crt" >/dev/null 2>&1
if command -v update-ca-certificates >/dev/null; then
    anchor="/usr/local/share/ca-certificates/$marker.crt"
else
    anchor="/etc/pki/ca-trust/source/anchors/$marker.crt"
fi
cp "$fixture/ca.crt" "$anchor"; refresh_trust
printf '11.23.45.3\n2001:4860:abcd::2\n' >"$fixture/body"
# This server cannot access any production host; it is in the existing test namespace.
ip netns exec csc-attacker python3 - "$fixture" <<'PY' >"$fixture/server.log" 2>&1 &
import http.server,ssl,sys
from pathlib import Path
root=Path(sys.argv[1])
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        data=(root/'body').read_bytes()
        self.send_response(200);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
    def log_message(self,*args):pass
server=http.server.ThreadingHTTPServer(('11.23.45.2',443),Handler)
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(root/'server.crt',root/'server.key')
server.socket=context.wrap_socket(server.socket,server_side=True)
(root/'ready').touch();server.serve_forever()
PY
server_pid=$!
for _ in $(seq 1 50); do [[ -e "$fixture/ready" ]] && break; kill -0 "$server_pid"; sleep .1; done
[[ -e "$fixture/ready" ]]

echo '=== native real HTTPS download, preview only'
action configure-feed '{"id":"ci-feed","url":"https://guardian-feed-fixture.example.net/feed","enabled":true}' \
    | json_assert 'd["enabled"] and not d["enforce"]'
action refresh-feed '{"id":"ci-feed"}' | json_assert 'd["downloaded"] is True'
action inspect-address '{"address":"11.23.45.3"}' | json_assert 'any(c["kind"]=="feed" and not c["effective"] for c in d["claims"])'
if nft list table inet guardian_feeds >/dev/null 2>&1; then echo 'preview unexpectedly enforces' >&2; exit 1; fi
before="$(action list-feeds | python3 -c 'import json,sys; print(json.load(sys.stdin)["feeds"][0]["last_success"])')"
printf '127.0.0.1\n' >"$fixture/body"
action refresh-feed '{"id":"ci-feed"}' | json_assert 'd["downloaded"] is False and bool(d["error"])'
after="$(action list-feeds | python3 -c 'import json,sys; d=json.load(sys.stdin)["feeds"][0]; assert d["count"]==2; print(d["last_success"])')"
[[ "$before" == "$after" ]]
printf '11.23.45.3\n2001:4860:abcd::2\n' >"$fixture/body"

echo '=== hardened worker performs a due HTTPS download'
# No manual refresh for this new source: only the hardened service/timer can
# produce its first successful snapshot. A timer racing this explicit start is
# the same production service path, not an alternative downloader.
action configure-feed '{"id":"ci-worker","url":"https://guardian-feed-fixture.example.net/feed","enabled":true}' >/dev/null
systemctl start "$module-feeds.service"
action list-feeds | json_assert 'any(r["id"]=="ci-worker" and r["last_success"] is not None and r["count"]==2 for r in d["feeds"])'
action remove-feed '{"id":"ci-worker"}' >/dev/null

echo '=== native enforcement and hardened service'
action configure-feed '{"id":"ci-feed","enforce":true}' >/dev/null
systemctl start "$module-feeds.service"
action list-feeds | json_assert 'd["runtime"]["state"]=="applied" and d["runtime"]["verified_metadata"]'
[[ "$(probe || true)" == 000 ]]
# Feed entries must not enter the decision API or private synchronization.
runagent -m "$module" podman exec "$module" cscli decisions list -o json \
    | python3 -c 'import json,sys; assert "11.23.45.3" not in json.dumps(json.load(sys.stdin))'

echo '=== global allowlist is applied by both policy planes'
action configure-module "{\"role\":\"hub\",\"hub_host\":\"$hub_host\",\"lets_encrypt\":false,\"allowlist\":[\"192.0.2.0/24\",\"11.23.45.3\"]}" >/dev/null
[[ "$(probe)" == 401 ]]
action inspect-address '{"address":"11.23.45.3"}' | json_assert 'd["allowlisted"] and all(not c["effective"] for c in d["claims"])'
action configure-module "{\"role\":\"hub\",\"hub_host\":\"$hub_host\",\"lets_encrypt\":false,\"allowlist\":[\"192.0.2.0/24\"]}" >/dev/null

echo '=== source-specific suppression and independent local ban'
action suppress-feed '{"id":"ci-feed","address":"11.23.45.3","duration":120}' >/dev/null
action inspect-address '{"address":"11.23.45.3"}' | json_assert 'any(c["kind"]=="feed" and c["suppressed"] and not c["effective"] for c in d["claims"])'
[[ "$(probe)" == 401 ]]
runagent -m "$module" podman exec "$module" cscli decisions add --ip 11.23.45.3 --duration 10m --reason ci-independent-local >/dev/null
wait_member
action remove-feed '{"id":"ci-feed"}' >/dev/null
[[ "$(probe || true)" == 000 ]]
action list-feeds | json_assert 'd["feeds"]==[]'
if nft list table inet guardian_feeds >/dev/null 2>&1; then echo 'removed feed table remains' >&2; exit 1; fi
action unban '{"addresses":["11.23.45.3"]}' >/dev/null
for _ in $(seq 1 40); do
    if ! nft list table ip guardian | grep -q 11.23.45.3; then break; fi
    sleep 1
done
[[ "$(probe)" == 401 ]]
echo '=== native rollback preparation and lifecycle fence'
action configure-feed '{"id":"ci-rollback","url":"https://guardian-feed-fixture.example.net/feed","enabled":true,"enforce":true}' >/dev/null
action refresh-feed '{"id":"ci-rollback"}' >/dev/null
action list-feeds | json_assert 'd["runtime"]["state"]=="applied" and d["runtime"]["verified_metadata"]'
[[ "$(probe || true)" == 000 ]]
action prepare-feed-rollback '{"confirm":true}' | json_assert 'd["prepared"] and d["firewall_absent"] and d["units_removed"]'
action list-feeds | json_assert 'all(not r["enabled"] and not r["enforce"] for r in d["feeds"])'
# Exercise the real lifecycle again after preparation, not just marker presence.
action configure-module "{\"role\":\"hub\",\"hub_host\":\"$hub_host\",\"lets_encrypt\":false,\"allowlist\":[\"192.0.2.0/24\"]}" >/dev/null
systemctl is-active --quiet "$module.service"
systemctl is-active --quiet "$module-bouncer.service"
for unit in "$module-feeds.service" "$module-feeds.timer"; do
    test ! -e "/etc/systemd/system/$unit"
done
if nft list table inet guardian_feeds >/dev/null 2>&1; then echo 'rollback rearmed the feed table' >&2; exit 1; fi
echo 'native feed acceptance passed'
