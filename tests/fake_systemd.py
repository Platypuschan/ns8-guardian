"""Stateful stand-in for lifecycle.systemctl used by the restore tests.

Models what the restore guard relies on: `show -p LoadState`, `stop`,
`is-active`. A unit that is installed ends up inactive after `stop` unless it is
listed in ``stuck`` (stays active) or ``slow`` (needs that many is-active reads
to become inactive). ``stop_rc`` is the exit status of every stop call."""
from types import SimpleNamespace


class FakeSystemd:
    def __init__(self, installed=None, stuck=(), slow=None, stop_rc=0, calls=None):
        self.installed, self.stuck, self.slow = installed, set(stuck), dict(slow or {})
        self.stop_rc, self.calls = stop_rc, [] if calls is None else calls
        self.stopped, self.stop_calls = set(), []

    def exists(self, unit):
        return self.installed is None or unit in self.installed

    def __call__(self, *args, check=True):
        if args[0] == 'show':
            unit = args[-1]
            return SimpleNamespace(returncode=0, stdout='loaded\n' if self.exists(unit) else 'not-found\n', stderr='')
        if args[0] == 'stop':
            self.stop_calls.append(args[1:]); self.calls.append(('stop',) + tuple(args[1:]))
            self.stopped.update(u for u in args[1:] if self.exists(u))
            return SimpleNamespace(returncode=self.stop_rc, stdout='', stderr='')
        if args[0] == 'is-active':
            unit = args[-1]
            if unit in self.stuck:
                return SimpleNamespace(returncode=0, stdout='active\n', stderr='')
            if self.slow.get(unit, 0) > 0:
                self.slow[unit] -= 1
                return SimpleNamespace(returncode=0, stdout='deactivating\n', stderr='')
            return SimpleNamespace(returncode=3, stdout='inactive\n', stderr='')
        return SimpleNamespace(returncode=0, stdout='', stderr='')
