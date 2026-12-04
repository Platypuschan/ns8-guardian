"""Bounded IP explanation. Policy, decisions and verified enforcement stay separate."""
import http.client
import ipaddress
import json
import time
from urllib.parse import urlencode
from . import common, render
from .sync import duration_seconds


MAX_REPLY = 1024 * 1024
QUERY_TIMEOUT = 3


class _DeadlineSocket(__import__('socket').socket):
    """Keep socket.makefile/HTTPConnection refcounts, bound every raw read."""
    def __init__(self, original, deadline):
        super().__init__(original.family, original.type, original.proto, fileno=original.detach())
        self.deadline = deadline
        self.settimeout(self._remaining())

    def _remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Local API deadline exceeded')
        return remaining

    def recv_into(self, buffer, nbytes=0, flags=0):
        self.settimeout(self._remaining())
        return super().recv_into(buffer, nbytes, flags)

    def sendall(self, data, flags=0):
        self.settimeout(self._remaining())
        return super().sendall(data, flags)


def _address(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("single literal address required")
    ip = ipaddress.ip_address(value)
    return str(ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip)


def query_decisions(address, *, port=None, key=None):
    """Only the module's allocated loopback LAPI. Never follow redirects or proxies."""
    address = _address(address)
    port = render.ports()[0] if port is None else port
    key = common.read_secret('bouncer_key') if key is None else key
    if not key:
        raise RuntimeError('Local API credential is unavailable')
    deadline = time.monotonic() + QUERY_TIMEOUT
    connection = http.client.HTTPConnection('127.0.0.1', int(port), timeout=QUERY_TIMEOUT)
    try:
        connection.connect()
        connection.sock = _DeadlineSocket(connection.sock, deadline)
        connection.request('GET', '/v1/decisions?' + urlencode({'ip': address, 'limit': 257}), headers={'X-Api-Key': key})
        reply = connection.getresponse()
        if reply.status != 200:
            raise RuntimeError('Local API query failed')
        body = reply.read(MAX_REPLY + 1)
        if len(body) > MAX_REPLY:
            raise RuntimeError('Local API reply exceeds diagnosis limit')
        declared = reply.getheader('Content-Length')
        if declared is not None and int(declared) != len(body):
            raise RuntimeError('Incomplete local API reply')
        rows = json.loads(body) if body else None
        if rows is None:
            return []
        if not isinstance(rows, list) or len(rows) > 257 or any(not isinstance(r, dict) for r in rows):
            raise RuntimeError('Unsupported local API reply')
        return rows
    except (OSError, ValueError, http.client.HTTPException):
        raise RuntimeError('Local API query is unavailable or malformed') from None
    finally:
        connection.close()


def inspect_address(state, cfg, address, *, query=None, probe=None, now=None):
    from pathlib import Path
    import sqlite3
    address = _address(address)
    now = time.time() if now is None else now
    allowed = any(ipaddress.ip_address(address) in ipaddress.ip_network(n, strict=False)
                  for n in cfg.get('allowlist', []))
    warnings = ['Host firewall enforcement cannot block original client addresses hidden by an external proxy.']
    decisions_state = 'available'
    try:
        rows = (query or query_decisions)(address) or []
    except (RuntimeError, OSError, ValueError):
        rows = []
        decisions_state = 'unknown'
        warnings.append('Current local decisions are unavailable; an empty result is not proof of no ban.')
    claims = []
    if len(rows) > 256:
        warnings.append('Decision matches are truncated at 256; further claims may exist.')
    for row in rows[:256]:
        try:
            if not isinstance(row, dict):
                raise ValueError('unsupported claim')
            value = row.get('value', '')
            if ipaddress.ip_address(address) not in ipaddress.ip_network(value, strict=False):
                warnings.append('An unrelated decision was excluded from the reply.')
                continue
            remaining = duration_seconds(str(row.get('duration', '0s')))
            if remaining <= 0:
                continue
            claims.append({'id': row.get('id'), 'origin': str(row.get('origin', ''))[:128],
                'scenario': str(row.get('scenario', ''))[:256], 'scope': str(row.get('scope', ''))[:32],
                'value': str(value)[:64], 'expires_at': now + remaining,
                'source': str(row.get('origin', ''))[:128], 'kind': 'crowdsec',
                'effective': row.get('type') == 'ban' and not allowed, 'suppressed': False})
        except (ValueError, TypeError):
            warnings.append('Malformed decision was excluded from the reply.')
    feed_enforcement = {'state': 'not_configured'}
    if (Path(state) / 'feeds.db').exists():
        from .feeds import FeedStore
        from .feed_runtime import status
        try:
            matches = FeedStore(state).query(address, allowlist=cfg.get('allowlist', []), now=now)
            for row in matches:
                claims.append({'id': row['id'], 'origin': 'feed', 'source': row['id'],
                    'kind': 'feed', 'scope': 'Range' if '/' in row['net'] else 'Ip',
                    'value': row['net'], 'scenario': '', 'expires_at': row['expires_at'],
                    'effective': row['effective'], 'suppressed': row['suppressed'],
                    'enabled': row['enabled'], 'enforce': row['enforce'], 'expired': row['expired']})
            if any(row.get('truncated') for row in matches):
                warnings.append('Feed matches are truncated at 256; further claims may exist.')
            feed_enforcement = status(state, now=now)
        except (OSError, sqlite3.Error, ValueError, RuntimeError):
            feed_enforcement = {'state': 'unknown', 'error': 'Feed diagnosis is unavailable'}
            warnings.append('Feed claims could not be read; empty claims do not prove an unblocked address.')
    try:
        enforcement = (probe or probe_bouncer)(address)
    except (OSError, RuntimeError, ValueError):
        enforcement = {'state': 'unknown', 'checked_at': now, 'error': 'Firewall probe failed'}
    counters = enforcement.pop('counters', [])
    return {'address': address, 'claims': claims, 'allowlisted': allowed,
            'decisions_state': decisions_state, 'enforcement': enforcement,
            'feed_enforcement': feed_enforcement, 'counters': counters,
            'warnings': warnings}


def probe_bouncer(address, *, runner=None, now=None):
    """Only Guardian-owned table metadata and at most eight point lookups.

    'present' proves observed membership, not end-to-end client connectivity.
    Named origin counters never imply per-IP attribution.
    """
    import re
    import subprocess
    address = _address(address)
    family, table = ('ip', 'guardian') if ipaddress.ip_address(address).version == 4 else ('ip6', 'guardian6')
    now = time.time() if now is None else now
    result = {'state': 'unknown', 'checked_at': now, 'error': '', 'counters': []}
    if runner is None:
        def runner(args):
            return subprocess.run(args, text=True, capture_output=True, timeout=2)
    try:
        metadata = runner(['nft', '-j', '-t', 'list', 'table', family, table])
        if metadata.returncode or len(metadata.stdout) > MAX_REPLY:
            raise RuntimeError('metadata unavailable')
        objects = json.loads(metadata.stdout)['nftables']
        result['counters'] = [{'source': 'bouncer', 'origin': str(o['counter'].get('name', ''))[:128],
                               'packets': int(o['counter'].get('packets', 0)), 'bytes': int(o['counter'].get('bytes', 0))}
                              for o in objects if 'counter' in o][:32]
        names = [o['set']['name'] for o in objects if 'set' in o and o['set'].get('type') in ('ipv4_addr', 'ipv6_addr')]
        hooks = {o['chain'].get('hook') for o in objects if 'chain' in o}
        if not names or len(names) > 8 or not {'input', 'forward'} <= hooks:
            return result
        for name in names:
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', name):
                return result
            found = runner(['nft', 'get', 'element', family, table, name, '{', address, '}'])
            if not found.returncode:
                result['state'] = 'present'
                return result
            if 'No such file or directory' not in found.stderr and 'Element does not exist' not in found.stderr:
                raise RuntimeError('membership unavailable')
        result['state'] = 'not_observed'
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        result.update(state='unknown', error='Guardian firewall readback is unavailable')
    return result
