"""Pinned HTTPS downloader. No proxies, redirects, cookies or decompression.

Resolver injection uses socket.getaddrinfo's signature and result format. Even
injected results must all be public and port 443. SSL contexts must verify peers
and hostnames. Tests redirect socket.connect only to their own TLS fixture.
"""
import ipaddress
import math
import queue
import re
import socket
import ssl
import threading
import time

from urllib.parse import urlsplit

MAX_BYTES = 16 * 1024 * 1024


def validate_url(url):
    """Standalone equivalent of the configuration URL policy."""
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
    try:
        ipaddress.ip_address(parts.hostname)
    except ValueError:
        if (len(parts.hostname) > 253 or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                                               for label in parts.hostname.split('.'))):
            raise ValueError('invalid feed hostname') from None
    else:
        _public_address(parts.hostname)
    return parts


def _public_address(value):
    if not isinstance(value, str) or '%' in value:
        raise ValueError('non-public DNS answer')
    ip = ipaddress.ip_address(value)
    if not ip.is_global or ip.is_multicast:
        raise ValueError('non-public DNS answer')
    denied = ('192.0.0.0/24', '192.88.99.0/24') if ip.version == 4 else (
        '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20')
    if (ip.version == 6 and ip not in ipaddress.ip_network('2000::/3')
            or any(ip in ipaddress.ip_network(net) for net in denied)):
        raise ValueError('non-public DNS answer')
    return ip

# Blocking libc DNS cannot be cancelled. Bound outstanding daemon resolvers so
# repeated deadlines cannot accumulate unbounded threads. A stuck pair fails
# closed until they finish; the parent worker is additionally process-bounded.
_DNS_SLOTS = threading.BoundedSemaphore(2)


class DownloadError(ValueError):
    """Rejected URL, DNS, TLS or HTTP candidate; contains no remote content."""


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise DownloadError('feed deadline exceeded')
    return remaining


def _resolve(host, deadline, resolver):
    if not _DNS_SLOTS.acquire(timeout=_remaining(deadline)):
        raise DownloadError('feed DNS capacity exceeded')
    result = queue.Queue(maxsize=1)
    def work():
        try:
            result.put((True, resolver(host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM, socket.IPPROTO_TCP)))
        except Exception:
            result.put((False, None))
        finally:
            _DNS_SLOTS.release()
    threading.Thread(target=work, daemon=True, name='guardian-feed-dns').start()
    try:
        ok, addresses = result.get(timeout=_remaining(deadline))
    except queue.Empty:
        raise DownloadError('feed DNS deadline exceeded') from None
    if not ok or not addresses or len(addresses) > 64:
        raise DownloadError('feed DNS failed')
    pins = []
    for family, kind, proto, _, address in addresses:
        if family not in (socket.AF_INET, socket.AF_INET6) or kind != socket.SOCK_STREAM or proto not in (0, socket.IPPROTO_TCP):
            raise DownloadError('invalid DNS answer')
        if len(address) != (2 if family == socket.AF_INET else 4) or address[1] != 443:
            raise DownloadError('invalid DNS destination')
        try:
            ip = _public_address(address[0])
        except ValueError:
            raise DownloadError('non-public DNS answer') from None
        if ip.version != (4 if family == socket.AF_INET else 6) or (family == socket.AF_INET6 and address[2:] != (0, 0)):
            raise DownloadError('invalid DNS destination')
        pin = (family, (str(ip), 443) if ip.version == 4 else (str(ip), 443, 0, 0))
        if pin not in pins:
            pins.append(pin)
    return pins


class _Reader:
    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline
        self.buffer = bytearray()

    def _recv(self, size):
        self.sock.settimeout(_remaining(self.deadline))
        data = self.sock.recv(size)
        _remaining(self.deadline)
        if not data:
            raise DownloadError('incomplete HTTP response')
        return data

    def exact(self, count):
        data = bytearray()
        if self.buffer:
            take = min(count, len(self.buffer))
            data += self.buffer[:take]
            del self.buffer[:take]
        while len(data) < count:
            data += self._recv(min(65536, count - len(data)))
        return bytes(data)

    def line(self, limit=8192):
        while True:
            index = self.buffer.find(b'\r\n')
            if index >= 0:
                if index + 2 > limit:
                    raise DownloadError('HTTP line limit')
                result = bytes(self.buffer[:index])
                del self.buffer[:index + 2]
                return result
            if len(self.buffer) >= limit:
                raise DownloadError('HTTP line limit')
            self.buffer += self._recv(min(4096, limit - len(self.buffer)))


def _body(reader, max_bytes):
    status = reader.line()
    if not re.fullmatch(rb'HTTP/1\.[01] 200(?: [\x20-\x7e]*)?', status):
        raise DownloadError('HTTP status rejected')
    headers = {}
    size = 0
    while True:
        line = reader.line()
        size += len(line) + 2
        if size > 32768:
            raise DownloadError('HTTP header limit')
        if not line:
            break
        name, sep, value = line.partition(b':')
        if not sep or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise DownloadError('invalid HTTP header')
        value = value.strip(b' \t')
        if any(c < 32 and c != 9 or c == 127 for c in value):
            raise DownloadError('invalid HTTP header')
        name = name.lower()
        if name in headers:
            raise DownloadError('duplicate HTTP header')
        headers[name] = value
    if headers.get(b'content-encoding', b'identity').lower() != b'identity':
        raise DownloadError('compressed feed rejected')
    if b'transfer-encoding' in headers:
        if (status.startswith(b'HTTP/1.0 ') or headers[b'transfer-encoding'].lower() != b'chunked'
                or b'content-length' in headers):
            raise DownloadError('ambiguous HTTP framing')
        data = bytearray()
        chunks = 0
        while True:
            line = reader.line(128)
            # Extensions are unnecessary for feeds and increase parser ambiguity.
            if not re.fullmatch(rb'[0-9a-fA-F]{1,8}', line):
                raise DownloadError('invalid HTTP chunk')
            count = int(line, 16)
            chunks += 1
            if len(data) + count > max_bytes or chunks > 100000:
                raise DownloadError('feed byte or chunk limit')
            if count == 0:
                # Reject trailers rather than silently accepting security-relevant
                # framing/encoding metadata supplied after processing the body.
                if reader.line() != b'':
                    raise DownloadError('HTTP trailers rejected')
                return bytes(data)
            data += reader.exact(count)
            if reader.exact(2) != b'\r\n':
                raise DownloadError('incomplete HTTP chunk')
    length = headers.get(b'content-length', b'')
    if not re.fullmatch(rb'[0-9]{1,10}', length):
        raise DownloadError('explicit HTTP framing required')
    count = int(length)
    if count > max_bytes:
        raise DownloadError('feed byte limit')
    return reader.exact(count)


def download(url, *, timeout=30, max_bytes=16777216, resolver=None, ssl_context=None):
    """Download a fully framed feed under one absolute DNS/connect/TLS/read budget."""
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout) or timeout <= 0 or timeout > 300):
        raise DownloadError('invalid feed timeout')
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_BYTES:
        raise DownloadError('invalid feed byte limit')
    deadline = time.monotonic() + timeout
    parts = validate_url(url)
    context = ssl_context if ssl_context is not None else ssl.create_default_context()
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise DownloadError('verified TLS context required')
    pins = _resolve(parts.hostname, deadline, resolver or socket.getaddrinfo)
    # Exactly one resolution. Connect numeric addresses directly; TLS retains the
    # configured host for SNI and certificate checking. No getaddrinfo on connect.
    for family, address in pins:
        try:
            with socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP) as raw:
                raw.settimeout(_remaining(deadline))
                raw.connect(address)
                raw.settimeout(_remaining(deadline))
                with context.wrap_socket(raw, server_hostname=parts.hostname) as sock:
                    sock.settimeout(_remaining(deadline))
                    host = ('[' + parts.hostname + ']') if ':' in parts.hostname else parts.hostname
                    path = parts.path or '/'
                    sock.sendall(('GET ' + path + ' HTTP/1.1\r\nHost: ' + host +
                                  '\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n').encode('ascii'))
                    return _body(_Reader(sock, deadline), max_bytes)
        except DownloadError:
            raise
        except (OSError, ssl.SSLError):
            # A failed connection may try another already validated numeric pin.
            _remaining(deadline)
    raise DownloadError('feed connection or TLS failed')
