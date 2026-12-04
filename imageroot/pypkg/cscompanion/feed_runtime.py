"""Independent, opt-in feed firewall. Never owns the bouncer tables."""
import hashlib
import ipaddress
import json
from pathlib import Path
import time

_DENIED = tuple(ipaddress.ip_network(n) for n in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
    '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
    '203.0.113.0/24', '224.0.0.0/3', '2001::/23', '2001:db8::/32',
    '2002::/16', '3fff::/20'))


def _plan(networks, allowlist):
    if len(networks) > 100000 or len(allowlist) > 4096:
        raise ValueError('feed/allowlist budget exceeded')
    groups = {name: [] for name in ('v4h', 'v4n', 'v6h', 'v6n', 'a4', 'a6')}
    for items, allow in ((networks, False), (allowlist, True)):
        parsed = []
        for text in items:
            if not isinstance(text, str) or '%' in text:
                raise ValueError('invalid network')
            net = ipaddress.ip_network(text, strict=False)
            if not allow:
                if (net.prefixlen < (8 if net.version == 4 else 19)
                        or not net.is_global
                        or (net.version == 6 and not net.subnet_of(ipaddress.ip_network('2000::/3')))
                        or any(net.version == bad.version and net.overlaps(bad) for bad in _DENIED)):
                    raise ValueError('non-public or overbroad feed network')
            parsed.append(net)
        for version in (4, 6):
            family = [n for n in parsed if n.version == version]
            if allow:
                groups['a' + str(version)] = [str(n) for n in ipaddress.collapse_addresses(family)]
            else:
                # Hosts stay in hash sets; only CIDRs are collapsed. Otherwise a
                # perfectly valid 100k-host feed could exceed the CIDR budget.
                groups['v' + str(version) + 'h'] = [str(n.network_address) for n in
                    sorted(set(n for n in family if n.prefixlen == n.max_prefixlen))]
                groups['v' + str(version) + 'n'] = [str(n) for n in ipaddress.collapse_addresses(
                    n for n in family if n.prefixlen != n.max_prefixlen)]
    if len(groups['v4n']) + len(groups['v6n']) > 4096:
        raise ValueError('CIDR budget exceeded')
    return groups


def _digest(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

TABLE = 'guardian_feeds'
ACK_LIMIT = 16384


def _snapshot(state, now):
    from .feeds import FeedStore
    return FeedStore(state).snapshot(now=now)


def _save(state, ack):
    state.mkdir(parents=True, exist_ok=True)
    target = state / 'feed-runtime.json'
    temporary = state / 'feed-runtime.json.tmp'
    temporary.write_text(json.dumps(ack, sort_keys=True))
    temporary.replace(target)


def _read_ack(state):
    try:
        with (Path(state) / 'feed-runtime.json').open() as stream:
            text = stream.read(ACK_LIMIT + 1)
        if len(text) > ACK_LIMIT:
            raise ValueError('oversized ACK')
        ack = json.loads(text)
        return ack if isinstance(ack, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def status(state, *, runner=None, now=None):
    now = time.time() if now is None else now
    ack = _read_ack(state)
    saved_state = ack.get('state')
    ack.update(state='unknown', verified_metadata=False)
    try:
        age = now - float(ack['checked_at'])
        expiry = ack.get('expires_next')
        kernel_expiry = ack.get('kernel_valid_until')
        if (not 0 <= age <= 300 or (expiry is not None and float(expiry) <= now)
                or (kernel_expiry is not None and float(kernel_expiry) <= now)):
            ack['state'] = 'stale'
            return ack
        # No probe for default/dryrun state. An ACK alone is never evidence.
        if (saved_state != 'applied' or kernel_expiry is None or expiry is None
                or not now < float(kernel_expiry) <= float(expiry) - _COMMAND_TIMEOUT):
            return ack
        generation = ack['metadata']['generation']
        digest = ack['applied_hash']
        if not re.fullmatch(r'g_[0-9a-f]{16}', generation) or not re.fullmatch(r'[0-9a-f]{64}', digest):
            return ack
        rows = _metadata(runner or _run)
        if rows is None:
            return ack
        verified = _verify(rows, generation, digest)
        ack.update(state='applied', verified_metadata=True, metadata=verified)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        pass
    return ack


# All writers (including cleanup) take the same lock before snapshot/readback.
# A runner is a callable (argv, *, input=None) -> CompletedProcess, never a shell.
import contextlib
import fcntl
import os
import re
import subprocess
import uuid

_SET_NAME = re.compile(r'g_[0-9a-f]{8,32}_(?:v4h|v4n|v6h|v6n|a4|a6)\Z')
_KEYS = ('v4h', 'v4n', 'v6h', 'v6n', 'a4', 'a6')
_COUNTERS = ('blocked4', 'blocked6', 'allowed4', 'allowed6')


# Reserve the entire command budget before calculating relative kernel timeouts.
# Even a command delivered at its timeout cannot extend a source's deadline.
_COMMAND_TIMEOUT = 5


def _remaining(deadline):
    milliseconds = int((deadline - time.monotonic() - _COMMAND_TIMEOUT) * 1000)
    if milliseconds <= 0:
        raise RuntimeError('source expiry too near to safely stage')
    return milliseconds


def _run(args, *, input=None):
    return subprocess.run(args, input=input, text=True, capture_output=True,
                          timeout=_COMMAND_TIMEOUT, check=False)


@contextlib.contextmanager
def _lock(state, injected):
    state.mkdir(parents=True, exist_ok=True)
    if injected:
        path = state / 'feed-runtime.lock'
    else:
        directory = Path('/run/guardian-feeds')
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = directory / 'writer.lock'
    with path.open('a') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def _call(runner, args, text=None):
    result = runner(['nft'] + args, input=text)
    if result.returncode:
        # Do not echo untrusted feed fragments, nft stderr or credentials into ACKs.
        raise RuntimeError('nft command failed (exit %s)' % result.returncode)
    return result.stdout


def _metadata(runner):
    # -t omits elements, including on nft 1.0.x. Never list ruleset/whole sets.
    result = runner(['nft', '-j', '-t', 'list', 'table', 'inet', TABLE], input=None)
    if result.returncode:
        # Only an explicit ENOENT is absence. Permission/parser failures are unknown.
        if 'No such file or directory' in result.stderr:
            return None
        raise RuntimeError('nft metadata unavailable')
    if len(result.stdout) > 262144:
        raise RuntimeError('nft metadata exceeds bound')
    rows = json.loads(result.stdout)['nftables']
    if len(rows) > 128:
        raise RuntimeError('nft object count exceeds bound')
    return rows


def _script(runner, lines):
    if lines:
        _call(runner, ['-f', '-'], '\n'.join(lines) + '\n')


def _sets(rows):
    return [row['set']['name'] for row in rows or [] if 'set' in row]


def _prune(runner, rows, keep=()):
    names = [name for name in _sets(rows) if name not in keep]
    if any(not _SET_NAME.fullmatch(name) for name in names):
        raise RuntimeError('unexpected object in owned table')
    _script(runner, ['delete set inet %s %s' % (TABLE, name) for name in names])


def _rules(generation, digest):
    lines = []
    for chain in ('input', 'forward'):
        lines.append('flush chain inet %s %s' % (TABLE, chain))
        for version in (4, 6):
            protocol = 'ip' if version == 4 else 'ip6'
            lines.append('add rule inet %s %s %s saddr @%s_a%s counter name allowed%s return comment "%s"' %
                         (TABLE, chain, protocol, generation, version, version, digest))
        for key in ('v4h', 'v4n', 'v6h', 'v6n'):
            version = key[1]
            protocol = 'ip' if version == '4' else 'ip6'
            lines.append('add rule inet %s %s %s saddr @%s_%s counter name blocked%s drop comment "%s"' %
                         (TABLE, chain, protocol, generation, key, version, digest))
    return lines


def _verify(rows, generation, digest):
    expected = {generation + '_' + key for key in _KEYS}
    sets = {row['set']['name']: row['set'] for row in rows if 'set' in row}
    if set(sets) != expected:
        raise RuntimeError('set metadata mismatch')
    for key in _KEYS:
        meta = sets[generation + '_' + key]
        if meta.get('type') != ('ipv4_addr' if '4' in key else 'ipv6_addr'):
            raise RuntimeError('set type mismatch')
        if ('interval' in meta.get('flags', [])) != (not key.endswith('h')) or 'timeout' not in meta.get('flags', []):
            raise RuntimeError('set flags mismatch')
    chains = {row['chain']['name']: row['chain'] for row in rows if 'chain' in row}
    if set(chains) != {'input', 'forward'}:
        raise RuntimeError('chain metadata mismatch')
    rules = [row['rule'] for row in rows if 'rule' in row]
    if len(rules) != 12 or any(row.get('comment') != digest for row in rules):
        raise RuntimeError('rule generation mismatch')
    for chain in ('input', 'forward'):
        meta = chains[chain]
        if meta.get('hook') != chain or meta.get('type') != 'filter' or meta.get('policy') != 'accept' or meta.get('prio') != -10:
            raise RuntimeError('hook mismatch')
        actual = [r for r in rules if r['chain'] == chain]
        for row, key in zip(actual, ('a4', 'a6', 'v4h', 'v4n', 'v6h', 'v6n')):
            version = '4' if '4' in key else '6'
            protocol = 'ip' if version == '4' else 'ip6'
            verdict = 'return' if key.startswith('a') else 'drop'
            counter = ('allowed' if key.startswith('a') else 'blocked') + version
            wanted = [{'match': {'op': '==', 'left': {'payload': {'protocol': protocol, 'field': 'saddr'}},
                                 'right': '@' + generation + '_' + key}},
                      {'counter': counter}, {verdict: None}]
            if row.get('expr') != wanted:
                raise RuntimeError('rule expression mismatch')
        if len(actual) != 6:
            raise RuntimeError('rule count mismatch')
    return {'table': TABLE, 'generation': generation, 'set_count': 6,
            'rule_count': 12, 'verification': 'metadata-only'}


def reconcile(state, allowlist, *, runner=None, now=None):
    state = Path(state)
    now = time.time() if now is None else now
    started = time.monotonic()
    with _lock(state, runner is not None):
        run = runner or _run
        saved = _read_ack(state)
        ack = {'state': 'unknown', 'desired_revision': None, 'desired_hash': None,
               'applied_revision': saved.get('applied_revision'),
               'applied_hash': saved.get('applied_hash'), 'verified_metadata': False,
               'metadata': None, 'error': None, 'checked_at': now, 'expires_next': None,
               'owns_table': bool(saved.get('owns_table') or saved.get('applied_hash'))}
        generation = None
        switched = False
        try:
            snapshot = _snapshot(state, now)
            ack['desired_revision'] = snapshot['revision']
            ack['expires_next'] = snapshot.get('expires_next')
            plan = _plan(snapshot['networks'], allowlist)
            digest = _digest(plan)
            ack['desired_hash'] = digest
            # No opt-in, no nft process at all. Persist ownership intent before
            # the first kernel write, so a crash before final ACK is recoverable.
            owns_table = bool(saved.get('owns_table') or saved.get('applied_hash'))
            ack['owns_table'] = owns_table or bool(snapshot['networks'])
            if ack['owns_table']:
                _save(state, ack)
            rows = _metadata(run) if ack['owns_table'] else None
            if not snapshot['networks']:
                if rows is not None:
                    _script(run, ['delete table inet ' + TABLE])
                if ack['owns_table'] and _metadata(run) is not None:
                    raise RuntimeError('cleanup readback mismatch')
                ack.update(state='inactive', applied_revision=None, applied_hash=None,
                           owns_table=False, verified_metadata=bool(ack['owns_table']),
                           metadata={'table_absent': True} if ack['owns_table'] else None)
            else:
                expiry = snapshot.get('expires_next')
                if expiry is None or not isinstance(expiry, (int, float)):
                    raise ValueError('active snapshot requires absolute expires_next')
                deadline = started + (expiry - now)
                _remaining(deadline)
                valid_until = expiry - _COMMAND_TIMEOUT - 0.001
                if (rows is not None and saved.get('state') == 'applied'
                        and saved.get('applied_revision') == snapshot['revision']
                        and saved.get('applied_hash') == digest
                        and saved.get('expires_next') == expiry
                        and saved.get('kernel_valid_until', 0) > now):
                    # Metadata certifies the generation, not the contents of
                    # elements against arbitrary privileged external mutations.
                    try:
                        verified = _verify(rows, saved['metadata']['generation'], digest)
                    except (ValueError, TypeError, KeyError, RuntimeError):
                        pass
                    else:
                        ack.update(state='applied', applied_revision=snapshot['revision'],
                                   applied_hash=digest, verified_metadata=True, metadata=verified,
                                   kernel_valid_until=saved['kernel_valid_until'])
                        _save(state, ack)
                        return ack
                if rows is None:
                    _script(run, ['add table inet ' + TABLE] +
                            ['add counter inet %s %s' % (TABLE, name) for name in _COUNTERS] +
                            ['add chain inet %s %s { type filter hook %s priority -10; policy accept; }' %
                             (TABLE, chain, chain) for chain in ('input', 'forward')])
                    rows = _metadata(run)
                # Preserve all referenced sets until the atomic switch. Drop crash debris first.
                referenced = set()
                for row in rows:
                    for expr in row.get('rule', {}).get('expr', []):
                        right = expr.get('match', {}).get('right')
                        if isinstance(right, str) and right.startswith('@'):
                            referenced.add(right[1:])
                _prune(run, rows, referenced)
                rows = _metadata(run)
                generation = 'g_' + uuid.uuid4().hex[:16]
                declarations = []
                for key in _KEYS:
                    declarations.append('add set inet %s %s_%s { type %s; %s }' %
                                        (TABLE, generation, key, 'ipv4_addr' if '4' in key else 'ipv6_addr',
                                         'flags timeout;' if key.endswith('h') else 'flags interval,timeout;'))
                _script(run, declarations)
                for key in _KEYS:
                    entries = plan[key]
                    for offset in range(0, len(entries), 1000):
                        ttl = _remaining(deadline)
                        # Exceptions must outlive every timed drop: even a
                        # millisecond ordering skew at expiry must not ban them.
                        _script(run, ['add element inet %s %s_%s { %s }' %
                                     (TABLE, generation, key, ', '.join(
                                         entry + ('' if key.startswith('a') else ' timeout %sms' % ttl)
                                        for entry in entries[offset:offset + 1000]))])
                _remaining(deadline)
                # One netlink transaction changes BOTH hooks and removes all old generations.
                lines = _rules(generation, digest)
                lines += ['delete set inet %s %s' % (TABLE, name) for name in _sets(rows)]
                _script(run, lines)
                switched = True
                verified = _verify(_metadata(run), generation, digest)
                ack.update(state='applied', applied_revision=snapshot['revision'],
                           applied_hash=digest, verified_metadata=True, metadata=verified,
                           kernel_valid_until=valid_until)
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
            ack.update(state='error', error=str(error)[:256], verified_metadata=False)
            if switched:
                # The commit may have succeeded but readback failed: never mislabel the old ACK current.
                ack['applied_revision'] = None
                ack['applied_hash'] = None
            elif generation:
                try:
                    _script(run, ['delete set inet %s %s_%s' % (TABLE, generation, key) for key in _KEYS])
                except (OSError, RuntimeError, subprocess.SubprocessError):
                    ack['error'] = 'nft stage failed; debris cleanup pending'
        _save(state, ack)
        return ack


def cleanup(state, *, runner=None):
    state = Path(state)
    with _lock(state, runner is not None):
        run = runner or _run
        if _metadata(run) is not None:
            _script(run, ['delete table inet ' + TABLE])
        if _metadata(run) is not None:
            raise RuntimeError('cleanup readback mismatch')
        (state / 'feed-runtime.json').unlink(missing_ok=True)


def counters(*, runner=None):
    run = runner or _run
    result = run(['nft', '-j', 'list', 'counters', 'table', 'inet', TABLE], input=None)
    if result.returncode:
        raise RuntimeError('feed counters unavailable')
    if len(result.stdout) > 16384:
        raise RuntimeError('counter metadata exceeds bound')
    rows = json.loads(result.stdout)['nftables']
    return [{'name': item['counter']['name'], 'packets': item['counter']['packets'],
             'bytes': item['counter']['bytes']} for item in rows
            if 'counter' in item and item['counter'].get('name') in _COUNTERS
            and item['counter'].get('table') == TABLE and item['counter'].get('family') == 'inet']
