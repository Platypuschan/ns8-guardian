"""Independent, bounded IP feed policy and durable source-owned snapshots.

Feeds never enter CrowdSec or sync. All times are absolute Unix seconds.
"""
import ipaddress
import contextlib
import math
from pathlib import Path
import re
import sqlite3
import time
from urllib.parse import urlsplit


def validate_url(url):
    """Strict unauthenticated HTTPS URL; no implicit arbitrary port or secrets."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise ValueError('invalid feed URL')
    if any(ord(c) <= 32 or ord(c) >= 127 for c in url) or '\\' in url:
        raise ValueError('invalid feed URL')
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValueError('invalid feed URL') from None
    if (parts.scheme != 'https' or not parts.hostname or parts.username is not None
            or parts.password is not None or port not in (None, 443)
            or '?' in url or '#' in url):
        raise ValueError('HTTPS port 443 URL required')
    host = parts.hostname
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if (len(host) > 253 or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                                     for label in host.split('.'))):
            raise ValueError('invalid feed hostname') from None
    else:
        canonical_entry(host)
    return parts


def _now(now):
    value = time.time() if now is None else now
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError('invalid time')
    return value


class FeedStore:
    """SQLite WAL store; each read is one consistent transaction, writes atomic."""
    def __init__(self, state: Path):
        self.state = Path(state)
        self.state.mkdir(parents=True, exist_ok=True)
        with self._transaction(write=True) as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS feed_meta (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL);
                INSERT OR IGNORE INTO feed_meta VALUES (1,0);
                CREATE TABLE IF NOT EXISTS feeds (
                    id TEXT PRIMARY KEY, url TEXT NOT NULL, enabled INTEGER NOT NULL,
                    enforce INTEGER NOT NULL, interval INTEGER NOT NULL, max_age INTEGER NOT NULL,
                    revision INTEGER NOT NULL, last_success REAL, expires_at REAL,
                    error TEXT NOT NULL DEFAULT '');
                CREATE TABLE IF NOT EXISTS feed_entries (
                    feed_id TEXT NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
                    net TEXT NOT NULL, PRIMARY KEY(feed_id, net));
                CREATE TABLE IF NOT EXISTS feed_suppressions (
                    feed_id TEXT NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
                    address TEXT NOT NULL, until REAL NOT NULL, PRIMARY KEY(feed_id,address));
            ''')
            # Canonical network strings are prefix keys: at most 129 possible
            # containing networks per literal. CREATE INDEX backfills legacy
            # stores in one SQLite statement; no duplicate mutable key column.
            db.execute('CREATE INDEX IF NOT EXISTS feed_entries_net ON feed_entries(net,feed_id)')

    @contextlib.contextmanager
    def _transaction(self, write=False):
        db = sqlite3.connect(self.state / 'feeds.db', timeout=5, isolation_level=None)
        try:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA foreign_keys=ON')
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _bump(db):
        db.execute('UPDATE feed_meta SET revision=revision+1 WHERE id=1')
        return db.execute('SELECT revision FROM feed_meta WHERE id=1').fetchone()[0]

    @staticmethod
    def _feed(db, feed_id):
        row = db.execute('SELECT * FROM feeds WHERE id=?', (feed_id,)).fetchone()
        if row is None:
            raise ValueError('unknown feed')
        return dict(row)

    @staticmethod
    def _describe(db, row, now):
        row = dict(row)
        row['enabled'] = bool(row['enabled'])
        row['enforce'] = bool(row['enforce'])
        row['count'] = db.execute('SELECT count(*) FROM feed_entries WHERE feed_id=?', (row['id'],)).fetchone()[0]
        row['stale'] = row['expires_at'] is None or row['expires_at'] <= now
        return row

    def configure(self, request, now=None):
        now = _now(now)
        allowed = {'id', 'url', 'enabled', 'enforce', 'interval', 'max_age'}
        if not isinstance(request, dict) or set(request) - allowed:
            raise ValueError('invalid feed configuration')
        feed_id = request.get('id')
        if not isinstance(feed_id, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,31}', feed_id):
            raise ValueError('invalid feed id')
        with self._transaction(write=True) as db:
            old = db.execute('SELECT * FROM feeds WHERE id=?', (feed_id,)).fetchone()
            config = dict(old) if old else dict(url=None, enabled=False, enforce=False, interval=14400, max_age=86400)
            config.update(request)
            validate_url(config['url'])
            for field in ('enabled', 'enforce'):
                if type(config[field]) not in (bool, int) or config[field] not in (False, True):
                    raise ValueError('invalid opt-in')
                if field in request and type(request[field]) is not bool:
                    raise ValueError('boolean opt-in required')
            for field in ('interval', 'max_age'):
                if type(config[field]) is not int:
                    raise ValueError('integer duration required')
            if not 300 <= config['interval'] <= config['max_age'] <= 604800:
                raise ValueError('invalid refresh/expiry interval')
            if old is None and db.execute('SELECT count(*) FROM feeds').fetchone()[0] >= MAX_SOURCES:
                raise ValueError('source limit')
            revision = self._bump(db)
            if old is None:
                db.execute('INSERT INTO feeds(id,url,enabled,enforce,interval,max_age,revision) VALUES(?,?,?,?,?,?,?)',
                           (feed_id, config['url'], config['enabled'], config['enforce'], config['interval'], config['max_age'], revision))
            else:
                db.execute('UPDATE feeds SET url=?,enabled=?,enforce=?,interval=?,max_age=?,revision=? WHERE id=?',
                           (config['url'], config['enabled'], config['enforce'], config['interval'], config['max_age'], revision, feed_id))
                if old['url'] != config['url']:
                    db.execute('DELETE FROM feed_entries WHERE feed_id=?', (feed_id,))
                    db.execute('DELETE FROM feed_suppressions WHERE feed_id=?', (feed_id,))
                    db.execute("UPDATE feeds SET last_success=NULL,expires_at=NULL,error='' WHERE id=?", (feed_id,))
                elif old['last_success'] is not None:
                    db.execute('UPDATE feeds SET expires_at=min(expires_at,?) WHERE id=?',
                               (old['last_success'] + config['max_age'], feed_id))
            return self._describe(db, self._feed(db, feed_id), now)

    def list_feeds(self, now=None):
        now = _now(now)
        with self._transaction() as db:
            return [self._describe(db, row, now) for row in db.execute('SELECT * FROM feeds ORDER BY id').fetchall()]

    def remove(self, feed_id):
        with self._transaction(write=True) as db:
            db.execute('DELETE FROM feeds WHERE id=?', (feed_id,))
            self._bump(db)

    def replace(self, feed_id, entries, expected_revision, now=None):
        now = _now(now)
        if not isinstance(entries, list) or not entries or len(entries) > MAX_ENTRIES:
            raise ValueError('invalid feed candidate')
        candidate = list(dict.fromkeys(canonical_entry(item) for item in entries))
        with self._transaction(write=True) as db:
            feed = self._feed(db, feed_id)
            if (type(expected_revision) is not int or expected_revision != feed['revision']
                    or feed['last_success'] is not None and now < feed['last_success']):
                raise ValueError('obsolete feed revision or refresh')
            db.execute('DELETE FROM feed_entries WHERE feed_id=?', (feed_id,))
            db.executemany('INSERT INTO feed_entries VALUES (?,?)', ((feed_id, item) for item in candidate))
            if db.execute('SELECT count(*) FROM feed_entries').fetchone()[0] > MAX_ENTRIES:
                raise ValueError('global entry limit')
            if db.execute("SELECT count(*) FROM feed_entries WHERE instr(net,'/')>0").fetchone()[0] > MAX_CIDRS:
                raise ValueError('global CIDR limit')
            self._check_expansion_budget(db, now)
            db.execute("UPDATE feeds SET last_success=?,expires_at=?,error='' WHERE id=?", (now, now + feed['max_age'], feed_id))
            self._bump(db)
            return self._describe(db, self._feed(db, feed_id), now)

    def record_error(self, feed_id, message, now=None):
        _now(now)
        # External exception strings can contain credentials, URLs or content.
        with self._transaction(write=True) as db:
            self._feed(db, feed_id)
            db.execute('UPDATE feeds SET error=? WHERE id=?', ('Feed refresh failed', feed_id))

    @staticmethod
    def _suppression_map(db, now):
        mapping = {}
        for row in db.execute('SELECT * FROM feed_suppressions WHERE until>?', (now,)):
            mapping.setdefault(row['feed_id'], []).append(ipaddress.ip_address(row['address']))
        return mapping

    @classmethod
    def _check_expansion_budget(cls, db, now):
        # Reserve a conservative upper bound for every suppression independently.
        # This stays safe when individual suppressions expire in any order, even
        # where two adjacent exclusions currently reduce the fragment count.
        suppressions = cls._suppression_map(db, now)
        entries = 0
        cidrs = 0
        for row in db.execute('SELECT feed_id,net FROM feed_entries'):
            entries += 1
            cidrs += '/' in row['net']
            for ip in suppressions.get(row['feed_id'], ()):
                net = ipaddress.ip_network(row['net'])
                if ip in net and net.prefixlen < net.max_prefixlen:
                    reserve = net.max_prefixlen - net.prefixlen
                    entries += reserve
                    cidrs += reserve
            if entries > MAX_ENTRIES or cidrs > MAX_CIDRS:
                raise ValueError('suppression expansion budget exceeded')

    def suppress(self, feed_id, address, duration, now=None):
        now = _now(now)
        if type(duration) is not int or not 1 <= duration <= 86400:
            raise ValueError('invalid suppression duration')
        if not isinstance(address, str) or '/' in address:
            raise ValueError('single public address required')
        address = canonical_entry(address)
        with self._transaction(write=True) as db:
            self._feed(db, feed_id)
            db.execute('DELETE FROM feed_suppressions WHERE until<=?', (now,))
            db.execute('''INSERT INTO feed_suppressions VALUES (?,?,?)
                          ON CONFLICT(feed_id,address) DO UPDATE SET until=excluded.until''',
                       (feed_id, address, now + duration))
            if db.execute('SELECT count(*) FROM feed_suppressions').fetchone()[0] > 32:
                raise ValueError('suppression count limit')
            self._check_expansion_budget(db, now)
            self._bump(db)

    def snapshot(self, now=None):
        now = _now(now)
        with self._transaction() as db:
            revision = db.execute('SELECT revision FROM feed_meta WHERE id=1').fetchone()[0]
            suppressions = self._suppression_map(db, now)
            rows = db.execute('''SELECT e.feed_id,e.net,f.expires_at FROM feed_entries e JOIN feeds f ON f.id=e.feed_id
                                 WHERE f.enabled=1 AND f.enforce=1 AND f.expires_at>?''', (now,))
            result = set()
            # Include even fully suppressed sources: their feed or suppression
            # expiry changes the desired policy. Read all deadlines in this same
            # SQLite snapshot, never by a separate list_feeds() transaction.
            expires_next = db.execute('''
                SELECT min(deadline) FROM (
                    SELECT expires_at AS deadline FROM feeds f
                    WHERE enabled=1 AND enforce=1 AND expires_at>?
                      AND EXISTS (SELECT 1 FROM feed_entries e WHERE e.feed_id=f.id)
                    UNION ALL
                    SELECT s.until FROM feed_suppressions s JOIN feeds f ON f.id=s.feed_id
                    WHERE f.enabled=1 AND f.enforce=1 AND f.expires_at>? AND s.until>?
                      AND EXISTS (SELECT 1 FROM feed_entries e WHERE e.feed_id=f.id)
                )''', (now, now, now)).fetchone()[0]
            for row in rows:
                net = ipaddress.ip_network(row['net'])
                fragments = [net]
                for ip in suppressions.get(row['feed_id'], ()):
                    excluded = ipaddress.ip_network(str(ip))
                    updated = []
                    for fragment in fragments:
                        if ip not in fragment:
                            updated.append(fragment)
                        elif fragment != excluded:
                            updated.extend(fragment.address_exclude(excluded))
                    fragments = updated
                for fragment in fragments:
                    result.add(str(fragment.network_address) if fragment.prefixlen == fragment.max_prefixlen else str(fragment))
            if len(result) > MAX_ENTRIES or sum('/' in net for net in result) > MAX_CIDRS:
                raise ValueError('snapshot expansion budget exceeded')
            return {'revision': revision, 'networks': sorted(result), 'expires_next': expires_next}

    def query(self, address, allowlist=(), now=None):
        now = _now(now)
        if not isinstance(address, str) or '%' in address:
            raise ValueError('invalid address')
        ip = ipaddress.ip_address(address)
        allowed = any(ip in ipaddress.ip_network(net, strict=False) for net in allowlist)
        # Probe every possible containing canonical prefix (including the
        # bare host key). Cost depends on IP width, never on stored row count;
        # retaining each source/prefix separately preserves overlap provenance.
        keys = [str(ip)] + [str(ipaddress.ip_network((ip, prefix), strict=False))
                            for prefix in range(8 if ip.version == 4 else 19, ip.max_prefixlen)]
        placeholders = ','.join('?' for _ in keys)
        with self._transaction() as db:
            rows = db.execute('''SELECT e.net,f.id,f.enabled,f.enforce,f.expires_at
                FROM feed_entries e INDEXED BY feed_entries_net JOIN feeds f ON f.id=e.feed_id
                WHERE e.net IN (''' + placeholders + ') ORDER BY f.id,e.net LIMIT 257', keys)
            matches = []
            for row in rows:
                if len(matches) == 256:
                    matches[-1]['truncated'] = True
                    break
                claim = dict(row)
                claim['enabled'] = bool(claim['enabled'])
                claim['enforce'] = bool(claim['enforce'])
                claim['expired'] = claim['expires_at'] is None or claim['expires_at'] <= now
                claim['suppressed'] = db.execute('SELECT 1 FROM feed_suppressions WHERE feed_id=? AND address=? AND until>?',
                                                 (claim['id'], str(ip), now)).fetchone() is not None
                claim['effective'] = bool(claim['enabled'] and claim['enforce'] and not claim['expired'] and not claim['suppressed'] and not allowed)
                matches.append(claim)
            return matches

MAX_BYTES = 16 * 1024 * 1024
MAX_ENTRIES = 100000
MAX_CIDRS = 4096
MAX_SOURCES = 8

# Conservative special-use exclusions, checked by intersection (not endpoints).
_DENIED4 = tuple(map(ipaddress.ip_network, (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
    '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
    '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3')))
_DENIED6 = tuple(map(ipaddress.ip_network, (
    '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20')))


def canonical_entry(value):
    """Return a public literal or network, rejecting special-use intersections."""
    if not isinstance(value, str) or not value or '%' in value or value != value.strip():
        raise ValueError('invalid IP entry')
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise ValueError('invalid IP entry') from None
    if net.prefixlen < (8 if net.version == 4 else 19):
        raise ValueError('overbroad network')
    denied = _DENIED4 if net.version == 4 else _DENIED6
    if (net.version == 6 and not net.subnet_of(ipaddress.ip_network('2000::/3'))
            or any(net.overlaps(other) for other in denied)):
        raise ValueError('special-use network')
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def parse_feed(data):
    """Parse strict UTF-8, one literal per nonempty, non-comment line."""
    if not isinstance(data, bytes) or len(data) > MAX_BYTES:
        raise ValueError('feed byte limit')
    try:
        text = data.decode('utf-8', errors='strict')
    except UnicodeError:
        raise ValueError('invalid feed encoding') from None
    entries = []
    seen = set()
    count = 0
    cidrs = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        count += 1
        if count > MAX_ENTRIES:
            raise ValueError('feed line limit')
        value = canonical_entry(line)
        if value not in seen:
            seen.add(value)
            entries.append(value)
            cidrs += '/' in value
            if cidrs > MAX_CIDRS:
                raise ValueError('CIDR limit')
    if not entries:
        raise ValueError('empty feed')
    return entries
