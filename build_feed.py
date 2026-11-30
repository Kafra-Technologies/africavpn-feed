"""Turn VPN Gate's public server list into a compact feed of SSTP servers."""
import base64
import binascii
import hashlib
import ipaddress
import socket
import ssl
import time
import uuid
from dataclasses import dataclass


@dataclass(frozen=True)
class Server:
    host: str
    port: int
    country: str
    score: int
    mbps: float


def _is_public_ipv4(host: str) -> bool:
    try:
        return ipaddress.IPv4Address(host).is_global
    except ValueError:
        return False


def _tcp_remote(config: str) -> tuple[str, int] | None:
    """Return (host, port) from the `remote` line when the config is TCP, else None."""
    is_tcp = False
    remote = None
    for line in config.splitlines():
        words = line.split()
        if words[:2] == ["proto", "tcp"]:
            is_tcp = True
        elif len(words) >= 3 and words[0] == "remote" and remote is None:
            remote = (words[1], words[2])
    if not is_tcp or remote is None:
        return None
    host, port_text = remote
    try:
        port = int(port_text)
    except ValueError:
        return None
    return host, port


def _parse_row(line: str) -> Server | None:
    fields = line.split(",")
    if len(fields) < 15:
        return None
    country = fields[6]
    if len(country) != 2 or not (country.isascii() and country.isalpha()):
        return None
    try:
        score = int(fields[2])
        speed = int(fields[4])
        config = base64.b64decode(fields[-1], validate=True).decode("utf-8")
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    remote = _tcp_remote(config)
    if remote is None:
        return None
    host, port = remote
    if not _is_public_ipv4(host) or not 1 <= port <= 65535:
        return None
    return Server(host=host, port=port, country=country, score=score,
                  mbps=round(speed / 1_000_000, 1))


def parse_csv(text: str) -> list[Server]:
    servers = []
    seen = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("*", "#")):
            continue
        server = _parse_row(line)
        if server is None or (server.host, server.port) in seen:
            continue
        seen.add((server.host, server.port))
        servers.append(server)
    return servers


@dataclass(frozen=True)
class Check:
    ok: bool
    fingerprint: str
    ms: int


FAILED = Check(ok=False, fingerprint="", ms=0)


def hello_bytes(host: str) -> bytes:
    """The SSTP opening request: an HTTP-like duplex POST, no login and no traffic."""
    guid = str(uuid.uuid4()).upper()
    return (
        "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Content-Length: 18446744073709551615\r\n"
        f"SSTPCORRELATIONID: {{{guid}}}\r\n\r\n"
    ).encode()


def _read_first_line(tls: ssl.SSLSocket, limit: int = 256) -> str:
    data = b""
    while b"\r\n" not in data and len(data) < limit:
        chunk = tls.recv(limit - len(data))
        if not chunk:
            break
        data += chunk
    return data.split(b"\r\n", 1)[0].decode("latin-1")


def sstp_check(host: str, port: int, timeout: float = 6.0) -> Check:
    """Send the SSTP opening request over TLS and see whether the server accepts it."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw) as tls:
                tls.settimeout(timeout)
                tls.sendall(hello_bytes(host))
                first_line = _read_first_line(tls)
                certificate = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return FAILED
    if not first_line.startswith("HTTP/1.1 200") or not certificate:
        return FAILED
    ms = round((time.monotonic() - started) * 1000)
    return Check(ok=True, fingerprint=hashlib.sha256(certificate).hexdigest(), ms=ms)
