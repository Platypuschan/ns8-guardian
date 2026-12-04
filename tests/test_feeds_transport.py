"""Real loopback TLS endpoints; production resolver still sees only public IPs.

Only test socket.connect is redirected to an owned fixture. No external traffic.
"""
import contextlib
import importlib
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch


class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.tmp.name)
        cls.cert = cls.directory / 'cert.pem'
        cls.key = cls.directory / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(cls.key), '-out', str(cls.cert), '-days', '1',
                        '-subj', '/CN=feeds.example', '-addext', 'subjectAltName=DNS:feeds.example'],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.client_context = ssl.create_default_context(cafile=str(cls.cert))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @contextlib.contextmanager
    def endpoint(self, response, handshake_delay=0):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, self.key)
        self.sni = []
        context.set_servername_callback(lambda conn, name, ctx: self.sni.append(name))
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(2)
        target = listener.getsockname()
        seen = []
        stop = threading.Event()
        def serve():
            try:
                raw, _ = listener.accept()
                with raw:
                    raw.settimeout(2)
                    if handshake_delay and stop.wait(handshake_delay):
                        return
                    with context.wrap_socket(raw, server_side=True) as conn:
                        request = b''
                        while b'\r\n\r\n' not in request:
                            chunk = conn.recv(4096)
                            if not chunk:
                                return
                            request += chunk
                        seen.append(request)
                        if callable(response):
                            response(conn, stop)
                        else:
                            conn.sendall(response)
            except (OSError, ssl.SSLError):
                pass
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        original_connect = socket.socket.connect
        pins = []
        def connect(sock, address):
            pins.append(address)
            if address != ('8.8.8.8', 443):
                raise AssertionError('unvalidated connect: ' + repr(address))
            return original_connect(sock, target)
        try:
            with patch.object(socket.socket, 'connect', connect):
                yield seen, pins
        finally:
            stop.set()
            listener.close()
            thread.join(3)

    @staticmethod
    def resolver(host, port, *args, **kwargs):
        if (host, port) != ('feeds.example', 443):
            raise AssertionError((host, port))
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('8.8.8.8', 443))]

    def download(self, **kwargs):
        module = importlib.import_module('cscompanion.feed_transport')
        return module.download('https://feeds.example/ips', resolver=self.resolver,
                               ssl_context=self.client_context, **kwargs)

    def test_verified_tls_uses_original_hostname_and_pinned_connect(self):
        with self.endpoint(b'HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n8.8.8.8\n') as (seen, pins):
            with patch.dict(os.environ, {'HTTPS_PROXY': 'http://127.0.0.1:1'}):
                self.assertEqual(self.download(), b'8.8.8.8\n')
        self.assertEqual(pins, [('8.8.8.8', 443)])
        self.assertEqual(self.sni, ['feeds.example'])
        self.assertIn(b'Host: feeds.example\r\n', seen[0])
        self.assertIn(b'Accept-Encoding: identity\r\n', seen[0])

    def test_source_can_execute_without_a_package(self):
        import runpy
        module = importlib.import_module('cscompanion.feed_transport')
        standalone = runpy.run_path(module.__file__, run_name='guardian_feed_worker_transport')
        self.assertTrue(callable(standalone['download']))

    def test_complete_chunked_response_is_accepted(self):
        with self.endpoint(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n8.8.\r\n4\r\n8.8\n\r\n0\r\n\r\n'):
            self.assertEqual(self.download(), b'8.8.8.8\n')

    def test_http10_cannot_claim_chunked_framing(self):
        with self.endpoint(b'HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n8.8.8.8\n\r\n0\r\n\r\n'):
            with self.assertRaises(ValueError):
                self.download()

    def test_incomplete_or_ambiguous_http_candidates_are_rejected(self):
        responses = [
            b'HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n8.8.8.8\n',
            b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n8.8.',
            b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n8.8.8.8\n\r\n',
            b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n',
            b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 8\r\n\r\n0\r\n\r\n',
            b'HTTP/1.1 200 OK\r\nContent-Length: 8\r\nContent-Length: 8\r\n\r\n8.8.8.8\n',
            b'HTTP/1.1 200 OK\r\n\r\n8.8.8.8\n',
            b'HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n',
            b'HTTP/1.1 200 OK\r\n folded: x\r\nContent-Length: 0\r\n\r\n',
            b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nxXX0\r\n\r\n',
            b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Encoding: gzip\r\n\r\n',
        ]
        for response in responses:
            with self.subTest(response=response), self.endpoint(response), self.assertRaises(ValueError):
                self.download()

    def test_redirects_never_connect_to_location(self):
        for status in (301, 302, 303, 307, 308):
            response = ('HTTP/1.1 %d Redirect\r\nLocation: https://127.0.0.1/secret\r\nContent-Length: 0\r\n\r\n' % status).encode()
            with self.subTest(status=status), self.endpoint(response) as (_, pins):
                with self.assertRaises(ValueError):
                    self.download()
                self.assertEqual(pins, [('8.8.8.8', 443)])

    def test_byte_and_compression_limits(self):
        for headers, body in ((b'Content-Length: 9', b'123456789'),
                              (b'Transfer-Encoding: chunked', b'9\r\n123456789\r\n0\r\n\r\n'),
                              (b'Content-Encoding: gzip\r\nContent-Length: 2', b'xx'),
                              (b'Content-Encoding: br\r\nContent-Length: 0', b'')):
            with self.subTest(headers=headers), self.endpoint(b'HTTP/1.1 200 OK\r\n' + headers + b'\r\n\r\n' + body):
                with self.assertRaises(ValueError):
                    self.download(max_bytes=8)
        with patch.object(socket.socket, 'connect', side_effect=AssertionError('network')):
            for size in (0, 16777217, True):
                with self.assertRaises(ValueError):
                    self.download(max_bytes=size)

    def test_all_dns_answers_must_be_public_before_any_connect(self):
        module = importlib.import_module('cscompanion.feed_transport')
        public = self.resolver('feeds.example', 443)[0]
        for ip in ('127.0.0.1', '10.0.0.1', '100.64.0.1', '169.254.169.254', '192.0.0.9',
                   '::1', 'fc00::1', 'fe80::1', '::ffff:8.8.8.8', '2001:db8::1', '2002:808:808::1'):
            family = socket.AF_INET6 if ':' in ip else socket.AF_INET
            address = (ip, 443, 0, 0) if family == socket.AF_INET6 else (ip, 443)
            private = (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', address)
            for answers in ([private], [public, private], [private, public]):
                with self.subTest(ip=ip, answers=len(answers)), patch.object(socket.socket, 'connect', side_effect=AssertionError('network')):
                    with self.assertRaises(ValueError):
                        module.download('https://feeds.example/ips', resolver=lambda *args: answers,
                                        ssl_context=self.client_context)

    def test_dns_deadline_and_outstanding_resolvers_are_bounded(self):
        module = importlib.import_module('cscompanion.feed_transport')
        release = threading.Event()
        entered = []
        def stuck(*args):
            entered.append(True)
            release.wait(2)
            return self.resolver('feeds.example', 443)
        start = time.monotonic()
        try:
            for _ in range(3):
                with self.assertRaises(ValueError):
                    module.download('https://feeds.example/ips', timeout=.08, resolver=stuck,
                                    ssl_context=self.client_context)
            self.assertEqual(len(entered), 2)
            self.assertLess(time.monotonic() - start, .7)
        finally:
            release.set()
            # Ensure no daemon test resolver is retained by the following tests.
            for thread in threading.enumerate():
                if thread.name == 'guardian-feed-dns':
                    thread.join(1)

    def test_slow_trickle_has_absolute_not_idle_deadline(self):
        def trickle(conn, stop):
            conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n')
            for _ in range(100):
                if stop.wait(.03):
                    break
                conn.sendall(b'x')
        with self.endpoint(trickle):
            start = time.monotonic()
            with self.assertRaises(ValueError):
                self.download(timeout=.18)
            self.assertLess(time.monotonic() - start, .65)

    def test_slow_tls_handshake_and_headers_share_absolute_deadline(self):
        def headers(conn, stop):
            for char in b'HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n8.8.8.8\n':
                if stop.wait(.025):
                    break
                conn.sendall(bytes([char]))
        for response, delay in ((b'', 1), (headers, 0)):
            with self.subTest(handshake_delay=delay), self.endpoint(response, handshake_delay=delay):
                start = time.monotonic()
                with self.assertRaises(ValueError):
                    self.download(timeout=.15)
                self.assertLess(time.monotonic() - start, .6)

    def test_http_header_and_chunk_line_budgets_are_enforced(self):
        for response in (
                b'HTTP/1.1 200 OK\r\nX: ' + b'x' * 8192 + b'\r\nContent-Length: 0\r\n\r\n',
                b'HTTP/1.1 200 OK\r\n' + b''.join(('X-%d: ' % n).encode() + b'x' * 1000 + b'\r\n' for n in range(34)) + b'Content-Length: 0\r\n\r\n',
                b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;extension=ignored\r\nx\r\n0\r\n\r\n',
                b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n' + b'0' * 129 + b'\r\n',
                b'HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX: bad\x00value\r\n\r\nx'):
            with self.subTest(size=len(response)), self.endpoint(response), self.assertRaises(ValueError):
                self.download()
        with self.endpoint(b'HTTP/1.0 200 OK\r\nContent-Length: 8\r\n\r\n8.8.8.8\n'):
            self.assertEqual(self.download(), b'8.8.8.8\n')

    def test_hostname_verification_cannot_be_disabled_or_replaced(self):
        module = importlib.import_module('cscompanion.feed_transport')
        insecure = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        with patch.object(socket.socket, 'connect', side_effect=AssertionError('network')):
            with self.assertRaises(ValueError):
                module.download('https://feeds.example/ips', resolver=self.resolver, ssl_context=insecure)
        with self.endpoint(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'):
            with self.assertRaises(ValueError):
                module.download('https://other.example/ips', resolver=lambda *args: self.resolver('feeds.example', 443),
                                ssl_context=self.client_context)

    def test_untrusted_certificate_is_rejected(self):
        module = importlib.import_module('cscompanion.feed_transport')
        with self.endpoint(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'):
            with self.assertRaises(ValueError):
                module.download('https://feeds.example/ips', resolver=self.resolver)


if __name__ == '__main__':
    unittest.main()
