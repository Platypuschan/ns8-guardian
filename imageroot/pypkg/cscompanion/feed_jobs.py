"""Independent bounded feed refresh; never block discovery or engine health."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from .common import atomic_write, load_config, state_dir


@contextlib.contextmanager
def operation_lock(state, *, blocking=False):
    """Serialize manual refresh, timer and policy reconciliation, not engine work."""
    state = Path(state)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(state / 'feed-jobs.lock', os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        yield
    except BlockingIOError:
        raise RuntimeError('Feed worker is busy; retry after the current refresh') from None
    finally:
        os.close(fd)


def rollback_prepared(state):
    marker = Path(state) / 'feed-rollback-prepared'
    return marker.exists() or marker.is_symlink()


def require_feed_active(state):
    if rollback_prepared(state):
        raise RuntimeError('Feeds are disabled for rollback')


def mark_rollback_prepared(state):
    """Caller holds operation_lock; persist the fence before touching services."""
    marker = Path(state) / 'feed-rollback-prepared'
    atomic_write(marker, '{"prepared":true}\n')
    with marker.open('rb') as handle:
        os.fsync(handle.fileno())
    fd = os.open(marker.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def require_feed_success(result):
    if isinstance(result, dict) and result.get('state') in ('error', 'unknown'):
        raise RuntimeError('Feed policy application failed')


def apply_current(state, cfg=None, *, apply=None, config_loader=None, lock_held=False):
    """A settings change waits for the bounded worker before final policy ACK."""
    if apply is None:
        from .feed_runtime import reconcile
        apply = reconcile
    loader = config_loader or load_config
    with contextlib.nullcontext() if lock_held else operation_lock(state, blocking=True):
        require_feed_active(state)
        try:
            result = apply(state, loader().get('allowlist', []))
            require_feed_success(result)
            return result
        except Exception:
            raise RuntimeError('Feed policy application failed') from None


def run_once(state, cfg=None, *, store=None, fetch=None, apply=None, now=None, force_id=None, config_loader=None):
    with operation_lock(state):
        return _run_locked(Path(state), cfg, store=store, fetch=fetch, apply=apply, now=now, force_id=force_id, config_loader=config_loader)


def _run_locked(state, cfg, *, store=None, fetch=None, apply=None, now=None, force_id=None, config_loader=None):
    if rollback_prepared(state):
        if force_id is not None:
            require_feed_active(state)
        return {'refreshed': None, 'downloaded': False, 'runtime': {'state': 'rollback_prepared'}, 'error': ''}
    loader = config_loader or load_config
    frozen_clock = now is not None
    now = time.time() if now is None else now
    own_store = store is None
    if own_store and not (state / 'feeds.db').exists():
        return {'refreshed': None, 'downloaded': False, 'runtime': {'state':'not_configured'}, 'error': ''}
    if store is None:
        from .feeds import FeedStore
        store = FeedStore(state)
    if apply is None:
        from .feed_runtime import reconcile
        apply = reconcile
    fetch = fetch or fetch_entries
    try:
        runtime = apply(state, loader().get('allowlist', []), now=now)
        rows = store.list_feeds(now=now)
        if force_id is not None and not any(r['id'] == force_id and r['enabled'] for r in rows):
            raise ValueError('Feed does not exist or is disabled')
        path = state / 'feed-attempts.json'
        try:
            attempts = json.loads(path.read_text()) if path.stat().st_size <= 16384 else {}
            if not isinstance(attempts, dict): attempts = {}
        except (FileNotFoundError, ValueError):
            attempts = {}
        import math
        clean_attempts = {}
        for row in rows:
            try:
                value = float(attempts.get(row['id'], 0))
                clean_attempts[row['id']] = value if math.isfinite(value) and 0 <= value <= now else 0
            except (ValueError, TypeError):
                clean_attempts[row['id']] = 0
        attempts = clean_attempts
        due = [r for r in rows if r['enabled'] and
               (r['id'] == force_id if force_id is not None else
                ((r.get('last_success') is None or now-r['last_success'] >= r['interval']) and
                 (not attempts[r['id']] or now-attempts[r['id']] >= 300)))]
        result = {'refreshed': None, 'downloaded': False, 'runtime': runtime, 'error': ''}
        if not due:
            return result
        row = min(due, key=lambda r: (attempts[r['id']], r['id']))
        attempts[row['id']] = now
        atomic_write(path, json.dumps(attempts) + '\n')
        result['refreshed'] = row['id']
        try:
            entries = fetch(row['url'])
            completed = now if frozen_clock else time.time()
            store.replace(row['id'], entries, expected_revision=row['revision'], now=completed)
            result['downloaded'] = True
        except (RuntimeError, ValueError, OSError):
            result['error'] = 'Feed download or validation failed'
            store.record_error(row['id'], result['error'], now=now if frozen_clock else time.time())
        result['runtime'] = apply(state, loader().get('allowlist', []), now=now if frozen_clock else time.time())
        return result
    finally:
        if own_store and hasattr(store, 'close'):
            store.close()


# Code is our installed immutable stdlib-only implementation, never source from a feed.
# Loading over stdin keeps root-only module files and credentials unreadable by nobody.
_HELPER = r'''
import importlib.abc, importlib.util, json, os, sys
request=json.loads(sys.stdin.buffer.read(1024*1024))
sources=request['sources']
class Loader(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in sources:
            return importlib.util.spec_from_loader(fullname,self,is_package=(fullname=='cscompanion'))
    def create_module(self,spec): return None
    def exec_module(self,module):
        module.__file__='/nonexistent/'+module.__name__.replace('.','/')+'.py'
        exec(compile(sources[module.__name__],module.__file__,'exec'),module.__dict__)
sys.meta_path.insert(0,Loader())
assert os.geteuid()!=0, 'network helper must not be root'
from cscompanion.feed_transport import download
from cscompanion.feeds import parse_feed
entries=parse_feed(download(request['url']))
json.dump(entries,sys.stdout,separators=(',',':'))
'''


def _helper_limits():
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (256*1024*1024, 256*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU, (35, 35))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _run_helper(url, *, sources=None, timeout=40):
    if sources is None:
        root = Path(__file__).parent
        sources = {'cscompanion': ''}
        for name in ('common', 'feeds', 'feed_transport'):
            sources['cscompanion.' + name] = (root / (name + '.py')).read_text()
    payload = json.dumps({'url': url, 'sources': sources}).encode()
    if len(payload) > 1024*1024:
        raise RuntimeError('Feed helper code exceeds its input budget')
    privileges = {}
    if os.geteuid() == 0:
        import pwd
        user = pwd.getpwnam('nobody')
        privileges = {'user': user.pw_uid, 'group': user.pw_gid, 'extra_groups': ()}
    process = subprocess.Popen([sys.executable, '-I', '-B', '-c', _HELPER],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd='/', env={'PATH':'/usr/bin:/bin', 'LANG':'C.UTF-8'},
        start_new_session=True, preexec_fn=_helper_limits, **privileges)
    try:
        output, _error = process.communicate(payload, timeout=timeout)
    except BaseException:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
        finally:
            # Group signalling can fail after privilege dropping; always attempt
            # the direct child and reap without revisiting broken pipe I/O.
            try:
                process.kill()
            except OSError:
                pass
            try:
                process.wait(timeout=2)
            except (OSError, subprocess.SubprocessError):
                pass
            for pipe in (process.stdin, process.stdout, process.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
        raise RuntimeError('Feed helper exceeded its execution deadline') from None
    if process.returncode or len(output) > 8*1024*1024:
        raise RuntimeError('Feed helper failed within its security limits')
    try:
        entries = json.loads(output)
        if not isinstance(entries, list) or len(entries)>100000 or any(not isinstance(n,str) or len(n)>64 for n in entries):
            raise ValueError('unexpected helper output')
        return entries
    except (ValueError, UnicodeError):
        raise RuntimeError('Malformed feed helper output') from None


def fetch_entries(url):
    return _run_helper(url)


def main():
    run_once(state_dir())


if __name__ == '__main__':
    main()
