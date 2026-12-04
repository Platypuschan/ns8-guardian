"""Opt-in REAL kernel tests: mandatory checked new user/network namespace.
Run with FEED_RUNTIME_NFT=1 and FEED_RUNTIME_PARENT_NETNS set to outer netns.
No test can execute nft in the parent network namespace.
"""
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import socket
import struct
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from cscompanion import feed_runtime as runtime


@unittest.skipUnless(os.environ.get('FEED_RUNTIME_NFT') == '1', 'isolated nft opt-in')
class NamespaceTests(unittest.TestCase):
    def setUp(self):
        parent = os.environ.get('FEED_RUNTIME_PARENT_NETNS')
        current = os.readlink('/proc/self/ns/net')
        self.assertTrue(parent and parent != current, 'refuse parent/unknown network namespace')
        print('NETNS PROOF parent=%s current=%s' % (parent, current), flush=True)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        self.commands = []
        self.snapshot = {'revision': 1, 'expires_next': 1600, 'networks': ['8.8.8.8', '8.8.9.0/24',
                         '8.8.9.128/25', '2606:4700::1111', '2606:4700:1::/48']}
        self.store_patch = patch.object(runtime, '_snapshot', side_effect=lambda *a: self.snapshot)
        self.store_patch.start()
        self.addCleanup(self.store_patch.stop)
        self.addCleanup(lambda: runtime.cleanup(self.state, runner=self.runner))

    def runner(self, args, *, input=None):
        self.commands.append((args, input))
        return subprocess.run(args, input=input, text=True, capture_output=True, timeout=30)

    def nft(self, text):
        result = self.runner(['nft', '-f', '-'], input=text)
        self.assertEqual(result.returncode, 0, result.stderr)

    def metadata(self):
        result = self.runner(['nft', '-j', '-t', 'list', 'table', 'inet', 'guardian_feeds'])
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)['nftables']

    def test_atomic_stage_switch_failure_crash_cleanup_and_expiry(self):
        self.nft('add table inet guardian\nadd table inet guardian6\n')
        ack = runtime.reconcile(self.state, ['8.8.8.8'], runner=self.runner, now=1000)
        self.assertEqual(ack['state'], 'applied', ack)
        self.assertTrue(ack['verified_metadata'])
        self.assertEqual(ack['applied_revision'], 1)
        self.assertEqual(len([v for v in self.metadata() if 'set' in v]), 6)
        self.assertEqual({x['name'] for x in runtime.counters(runner=self.runner)},
                         {'blocked4', 'blocked6', 'allowed4', 'allowed6'})
        first = ack['applied_hash']
        self.snapshot = {'revision': 2, 'expires_next': 1600, 'networks': ['9.9.9.9']}
        def fail_batch(args, *, input=None):
            if input and input.startswith('add element'):
                return subprocess.CompletedProcess(args, 1, '', 'injected aborted stage batch')
            return self.runner(args, input=input)
        failed = runtime.reconcile(self.state, [], runner=fail_batch, now=1001)
        self.assertEqual(failed['state'], 'error')
        self.assertEqual(failed['applied_hash'], first)
        self.assertFalse(failed['verified_metadata'])
        self.assertEqual(len([v for v in self.metadata() if 'set' in v]), 6)
        self.nft('add set inet guardian_feeds g_deadbeef_v4h { type ipv4_addr; }\n')
        ack = runtime.reconcile(self.state, [], runner=self.runner, now=1002)
        self.assertEqual(ack['state'], 'applied', ack)
        self.assertNotEqual(ack['applied_hash'], first)
        self.assertEqual(len([v for v in self.metadata() if 'set' in v]), 6)
        ack = runtime.reconcile(self.state, [], runner=self.runner, now=1003)
        self.assertEqual(ack['state'], 'applied', ack)
        self.snapshot = {'revision': 3, 'networks': []}
        self.assertEqual(runtime.reconcile(self.state, [], runner=self.runner, now=2000)['state'], 'inactive')
        for table in ('guardian', 'guardian6'):
            self.assertEqual(self.runner(['nft', 'list', 'table', 'inet', table]).returncode, 0)
        self.assertFalse(any('flush ruleset' in (text or '') for _, text in self.commands))
        self.assertTrue(all('-t' in args for args, _ in self.commands if 'list' in args and 'guardian_feeds' in args and 'counters' not in args))

    def packet_links(self):
        def ip(*args):
            result = subprocess.run(['ip', *args], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        ip('link', 'add', 'fa', 'type', 'veth', 'peer', 'name', 'fb')
        ip('link', 'add', 'fc', 'type', 'veth', 'peer', 'name', 'fd')
        self.addCleanup(lambda: ip('link', 'del', 'fa'))
        self.addCleanup(lambda: ip('link', 'del', 'fc'))
        for name in ('fa', 'fb', 'fc', 'fd'):
            ip('link', 'set', name, 'up')
        ip('addr', 'add', '9.9.9.1/24', 'dev', 'fa')
        ip('addr', 'add', '11.0.0.1/24', 'dev', 'fc')
        ip('-6', 'addr', 'add', '2606:4700:9::1/64', 'dev', 'fa', 'nodad')
        ip('-6', 'addr', 'add', '2606:4700:11::1/64', 'dev', 'fc', 'nodad')
        for path, value in (('/proc/sys/net/ipv4/ip_forward', '1'),
                            ('/proc/sys/net/ipv6/conf/all/forwarding', '1'),
                            ('/proc/sys/net/ipv4/conf/all/rp_filter', '0'),
                            ('/proc/sys/net/ipv4/conf/fa/rp_filter', '0')):
            Path(path).write_text(value)
        mac_d = self.mac('fd')
        ip('neigh', 'replace', '11.0.0.2', 'lladdr', mac_d, 'nud', 'permanent', 'dev', 'fc')
        ip('-6', 'neigh', 'replace', '2606:4700:11::2', 'lladdr', mac_d, 'nud', 'permanent', 'dev', 'fc')
        self.nft('add table inet probe\nadd counter inet probe seen4\nadd counter inet probe seen6\n' +
                 '\n'.join('add chain inet probe %s { type filter hook %s priority 0; policy accept; }\n'
                           'add rule inet probe %s meta nfproto ipv4 udp dport 45555 counter name seen4 drop\n'
                           'add rule inet probe %s meta nfproto ipv6 udp dport 45555 counter name seen6 drop' %
                           (chain, chain, chain, chain) for chain in ('input', 'forward')) + '\n')
        self.addCleanup(lambda: self.nft('delete table inet probe\n'))

    @staticmethod
    def mac(name):
        return json.loads(subprocess.check_output(['ip', '-j', 'link', 'show', name], text=True))[0]['address']

    @staticmethod
    def checksum(data):
        if len(data) % 2:
            data += b'\x00'
        total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        return (~total) & 65535

    def packet(self, source, chain):
        version = ipaddress.ip_address(source).version
        target = ('9.9.9.1' if chain == 'input' else '11.0.0.2') if version == 4 else (
            '2606:4700:9::1' if chain == 'input' else '2606:4700:11::2')
        src = ipaddress.ip_address(source).packed
        dst = ipaddress.ip_address(target).packed
        udp = struct.pack('!HHHH', 40000, 45555, 12, 0) + b'TEST'
        if version == 4:
            header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 32, 1, 0, 64, 17, 0, src, dst)
            header = header[:10] + struct.pack('!H', self.checksum(header)) + header[12:]
            ether = b'\x08\x00'
        else:
            pseudo = src + dst + struct.pack('!I3xB', len(udp), 17)
            udp = udp[:6] + struct.pack('!H', self.checksum(pseudo + udp) or 65535) + udp[8:]
            header = struct.pack('!IHBB16s16s', 6 << 28, len(udp), 17, 64, src, dst)
            ether = b'\x86\xdd'
        mac_a = bytes.fromhex(self.mac('fa').replace(':', ''))
        mac_b = bytes.fromhex(self.mac('fb').replace(':', ''))
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
            sock.bind(('fb', 0))
            sock.send(mac_a + mac_b + ether + header + udp)
        time.sleep(0.03)

    def seen(self, version):
        output = self.runner(['nft', '-j', 'list', 'counter', 'inet', 'probe', 'seen' + str(version)])
        self.assertEqual(output.returncode, 0, output.stderr)
        return next(row['counter']['packets'] for row in json.loads(output.stdout)['nftables'] if 'counter' in row)

    def test_packets_both_hooks_allowlist_overlap_and_hard_expiry(self):
        self.packet_links()
        allowlist = ['8.8.9.42', '2606:4700:1::42']
        self.snapshot['expires_next'] = 1008
        ack = runtime.reconcile(self.state, allowlist, runner=self.runner, now=1000)
        self.assertEqual(ack['state'], 'applied', ack)
        cases = [('8.8.8.8', False), ('8.8.9.43', False), ('8.8.9.42', True), ('1.1.1.1', True),
                 ('2606:4700::1111', False), ('2606:4700:1::43', False),
                 ('2606:4700:1::42', True), ('2606:4700:2::1', True)]
        for chain in ('input', 'forward'):
            for source, allowed in cases:
                with self.subTest(chain=chain, source=source):
                    version = ipaddress.ip_address(source).version
                    before = self.seen(version)
                    self.packet(source, chain)
                    self.assertEqual(self.seen(version) - before, int(allowed))
        counters = {row['name']: row['packets'] for row in runtime.counters(runner=self.runner)}
        self.assertEqual(counters, {'blocked4': 4, 'blocked6': 4, 'allowed4': 2, 'allowed6': 2})
        # No worker/reconcile runs during this delay: kernel expiry alone must release.
        time.sleep(3.1)
        for chain in ('input', 'forward'):
            for source in ('8.8.8.8', '8.8.9.43', '2606:4700::1111', '2606:4700:1::43'):
                version = ipaddress.ip_address(source).version
                before = self.seen(version)
                self.packet(source, chain)
                self.assertEqual(self.seen(version), before + 1, 'hard expiry failed for ' + source)
        self.assertEqual(runtime.status(self.state, now=1009)['state'], 'stale')
        # Reconciliation can only restore until the original absolute expiry, never extend it.
        self.snapshot['expires_next'] = 1600
        ack = runtime.reconcile(self.state, allowlist, runner=self.runner, now=1004)
        self.assertEqual(ack['state'], 'applied', ack)
        self.assertEqual({row['name']: row['packets'] for row in runtime.counters(runner=self.runner)}, counters)
        print('PACKETS: IPv4+IPv6 hash/CIDR overlap, input+forward allowlist return, kernel hard expiry, stable counters OK', flush=True)

    def test_unchanged_generation_fastpath_and_conservative_kernel_validity(self):
        self.snapshot['expires_next'] = 1100
        first = runtime.reconcile(self.state, [], runner=self.runner, now=1000)
        self.assertEqual(first['state'], 'applied', first)
        calls = len(self.commands)
        second = runtime.reconcile(self.state, [], runner=self.runner, now=1001)
        self.assertEqual(second['metadata']['generation'], first['metadata']['generation'])
        self.assertFalse(any(text for _, text in self.commands[calls:]), 'unchanged reconcile must not write nft')
        self.assertLessEqual(second['kernel_valid_until'], 1095)
        self.assertEqual(runtime.status(self.state, runner=self.runner, now=1096)['state'], 'stale')
        self.snapshot['expires_next'] = 1700  # legitimate refreshed source lifetime
        third = runtime.reconcile(self.state, [], runner=self.runner, now=1002)
        self.assertEqual(third['state'], 'applied', third)
        self.assertNotEqual(third['metadata']['generation'], second['metadata']['generation'])

    def test_allowlist_is_not_expired_before_block_sets(self):
        ack = runtime.reconcile(self.state, ['8.8.8.8'], runner=self.runner, now=1000)
        self.assertEqual(ack['state'], 'applied', ack)
        allow_commands = [text for _, text in self.commands
                          if text and text.startswith('add element') and '_a4 {' in text]
        self.assertEqual(len(allow_commands), 1)
        self.assertNotIn(' timeout ', allow_commands[0], 'allowlist must outlive all expiring drops')

    def test_store_source_suppression_and_absolute_expiry(self):
        self.store_patch.stop()
        from cscompanion.feeds import FeedStore
        store = FeedStore(self.state)
        now = time.time()
        for source in ('alpha', 'beta'):
            config = store.configure({'id': source, 'url': 'https://example.com/feed',
                                      'enabled': True, 'enforce': True, 'interval': 300,
                                      'max_age': 600}, now=now)
            store.replace(source, ['8.8.9.0/24'], expected_revision=config['revision'], now=now)
        store.suppress('alpha', '8.8.9.42', 300, now=now)
        self.packet_links()
        ack = runtime.reconcile(self.state, [], runner=self.runner, now=now)
        self.assertEqual(ack['state'], 'applied', ack)
        before = self.seen(4)
        self.packet('8.8.9.42', 'input')
        self.assertEqual(self.seen(4), before, 'beta must retain its independent claim')
        store.suppress('beta', '8.8.9.42', 300, now=now)
        ack = runtime.reconcile(self.state, [], runner=self.runner, now=now + 1)
        self.assertEqual(ack['state'], 'applied', ack)
        self.packet('8.8.9.42', 'input')
        self.assertEqual(self.seen(4), before + 1)
        self.packet('8.8.9.43', 'input')
        self.assertEqual(self.seen(4), before + 1, 'neighbor remains blocked')
        self.assertEqual(store.snapshot(now=now + 601)['networks'], [])
        self.assertEqual(runtime.reconcile(self.state, [], runner=self.runner, now=now + 601)['state'], 'inactive')

    def test_status_reads_live_generation_not_just_content_digest(self):
        first = runtime.reconcile(self.state, [], runner=self.runner, now=1000)
        self.assertEqual(first['state'], 'applied', first)
        saved = (self.state / 'feed-runtime.json').read_text()
        checked = runtime.status(self.state, runner=self.runner, now=1001)
        self.assertEqual(checked['state'], 'applied', checked)
        self.assertTrue(checked['verified_metadata'])
        self.snapshot['revision'] += 1
        second = runtime.reconcile(self.state, [], runner=self.runner, now=1001)
        self.assertEqual(second['applied_hash'], first['applied_hash'])
        self.assertNotEqual(second['metadata']['generation'], first['metadata']['generation'])
        (self.state / 'feed-runtime.json').write_text(saved)
        checked = runtime.status(self.state, runner=self.runner, now=1002)
        self.assertEqual(checked['state'], 'unknown', checked)
        self.assertFalse(checked['verified_metadata'])
        (self.state / 'feed-runtime.json').write_text(json.dumps(second))
        self.nft('flush chain inet guardian_feeds input\n')
        self.assertEqual(runtime.status(self.state, runner=self.runner, now=1002)['state'], 'unknown')

    def test_100k_load_update_failure_and_worker_outage_expiry(self):
        self.packet_links()
        base = time.time()
        self.snapshot = {'revision': 100, 'expires_next': base + 120,
                         'networks': [str(ipaddress.IPv4Address(0x0C000001 + i * 2)) for i in range(100000)]}
        first = runtime.reconcile(self.state, [], runner=self.runner, now=base)
        self.assertEqual(first['state'], 'applied', first)
        self.assertEqual(sum(bool(text and text.startswith('add element')) for _, text in self.commands), 100)
        self.assertTrue(all(text.count(',') < 1000 for _, text in self.commands
                            if text and text.startswith('add element')))
        before = self.seen(4)
        self.packet('12.0.0.1', 'input')
        self.assertEqual(self.seen(4), before)
        update = time.time()
        expiry = update + 20
        self.snapshot = {'revision': 101, 'expires_next': expiry,
                         'networks': [str(ipaddress.IPv4Address(0x0D000001 + i * 2)) for i in range(100000)]}
        second = runtime.reconcile(self.state, [], runner=self.runner, now=update)
        self.assertEqual(second['state'], 'applied', second)
        self.packet('12.0.0.1', 'input')
        self.assertEqual(self.seen(4), before + 1, 'old generation must no longer block')
        self.packet('13.0.0.1', 'input')
        self.assertEqual(self.seen(4), before + 1)
        batches = 0
        def fail_second_batch(args, *, input=None):
            nonlocal batches
            if input and input.startswith('add element'):
                batches += 1
                if batches == 2:
                    # A real nft transaction error, not a fabricated CompletedProcess.
                    input += 'add element inet guardian_feeds missing_set { 8.8.8.8 }\n'
            return self.runner(args, input=input)
        self.snapshot['revision'] = 102
        failed = runtime.reconcile(self.state, [], runner=fail_second_batch, now=time.time())
        self.assertEqual(failed['state'], 'error', failed)
        self.assertEqual(batches, 2)
        self.assertEqual(failed['applied_hash'], second['applied_hash'])
        self.assertEqual({row['set']['name'] for row in self.metadata() if 'set' in row},
                         {second['metadata']['generation'] + '_' + key for key in runtime._KEYS})
        self.packet('13.0.0.1', 'input')
        self.assertEqual(self.seen(4), before + 1, 'failed staging must retain old enforcement')
        # Stop all reconciliation. Only the kernel may expire these 100k entries.
        time.sleep(max(0, expiry - time.time()) + 0.1)
        self.packet('13.0.0.1', 'input')
        self.assertEqual(self.seen(4), before + 2)
        self.assertEqual(runtime.status(self.state, runner=self.runner)['state'], 'stale')
        self.assertLess(len(json.dumps(self.metadata())), 20000)
        print('100k load + 100k atomic update + real second-batch kernel failure + outage expiry PASS; seconds=%.3f' %
              (time.time() - base), flush=True)

    def test_100k_bounded_stage_smoke(self):
        self.snapshot = {'revision': 100, 'expires_next': 1600, 'networks': [str(ipaddress.IPv4Address(0x0B000001 + i * 2)) for i in range(100000)]}
        ack = runtime.reconcile(self.state, [], runner=self.runner, now=1000)
        self.assertEqual(ack['state'], 'applied', ack)
        batches = [text for _, text in self.commands if text and text.startswith('add element')]
        self.assertEqual(len(batches), 100)
        self.assertTrue(all(text.count(',') < 1000 for text in batches))
        self.assertLess(len(json.dumps(self.metadata())), 20000)
        print('100k applied; stage batches=%s; metadata bounded' % len(batches), flush=True)
