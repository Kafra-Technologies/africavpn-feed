"""Turn VPN Gate's public server list into a compact feed of SSTP servers."""
import argparse
import base64
import binascii
import collections
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import sys
import time
import urllib.request
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

VPNGATE_URL = "https://www.vpngate.net/api/iphone/"
EXCLUDED_COUNTRIES = frozenset({"RU"})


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
    country = country.upper()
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


def _seconds_left(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("check ran out of time")
    return left


def read_first_line(recv: Callable[[int, float], bytes], deadline: float, limit: int = 256) -> str:
    """Read up to the first CRLF. `recv(size, seconds)` must not wait longer than `seconds`.

    Raises TimeoutError (an OSError) once `deadline` (a time.monotonic() value) has passed,
    however slowly the bytes arrive.
    """
    data = b""
    while b"\r\n" not in data and len(data) < limit:
        chunk = recv(limit - len(data), _seconds_left(deadline))
        _seconds_left(deadline)
        if not chunk:
            break
        data += chunk
    return data.split(b"\r\n", 1)[0].decode("latin-1")


def sstp_check(host: str, port: int, timeout: float = 6.0) -> Check:
    """Send the SSTP opening request over TLS and see whether the server accepts it.

    The connect, the handshake and the read share one deadline of `timeout` seconds.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    started = time.monotonic()
    deadline = started + timeout

    try:
        with socket.create_connection((host, port), timeout=_seconds_left(deadline)) as raw:
            raw.settimeout(_seconds_left(deadline))
            with context.wrap_socket(raw) as tls:
                def recv(size: int, seconds: float) -> bytes:
                    tls.settimeout(seconds)
                    return tls.recv(size)

                tls.settimeout(_seconds_left(deadline))
                tls.sendall(hello_bytes(host))
                first_line = read_first_line(recv, deadline)
                certificate = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return FAILED
    if not first_line.startswith("HTTP/1.1 200") or not certificate:
        return FAILED
    ms = round((time.monotonic() - started) * 1000)
    return Check(ok=True, fingerprint=hashlib.sha256(certificate).hexdigest(), ms=ms)


def fetch_csv(url: str = VPNGATE_URL, timeout: float = 60.0) -> str:
    """Download VPN Gate's list; one retry, then the last error is raised."""
    request = urllib.request.Request(url, headers={"User-Agent": "curl"})

    def download() -> str:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read().decode("utf-8", "replace")

    try:
        return download()
    except OSError:
        return download()


def build_feed(servers: list[Server], check: Callable[[str, int], Check], now: datetime,
               max_per_country: int = 30, excluded: frozenset[str] = EXCLUDED_COUNTRIES) -> dict:
    candidates = [s for s in servers if s.country not in excluded]
    with ThreadPoolExecutor(max_workers=24) as pool:
        checks = list(pool.map(lambda s: check(s.host, s.port), candidates))
    passed = [(s, c) for s, c in zip(candidates, checks) if c.ok]

    fingerprints = collections.Counter(c.fingerprint for _, c in passed)
    cert = fingerprints.most_common(1)[0][0] if fingerprints else ""
    same_cert = [(s, c) for s, c in passed if c.fingerprint == cert]

    same_cert.sort(key=lambda sc: (sc[0].country, -sc[0].score))
    per_country = collections.Counter()
    kept = []
    for server, result in same_cert:
        if per_country[server.country] < max_per_country:
            per_country[server.country] += 1
            kept.append({"h": server.host, "p": server.port, "c": server.country,
                         "s": server.score, "m": server.mbps, "ms": result.ms})

    return {
        "v": 1,
        "generated_at": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cert": cert,
        "servers": kept,
    }


def write_if_healthy(feed: dict, path: Path, min_servers: int = 10) -> bool:
    """Write the feed atomically, but only when it lists at least `min_servers` servers."""
    if len(feed["servers"]) < min_servers:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(feed, separators=(",", ":")))
    os.replace(temporary, path)
    return True


def main(argv: list[str] | None = None, fetch: Callable[[], str] = fetch_csv,
         check: Callable[[str, int], Check] = sstp_check) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="where to write servers.json")
    args = parser.parse_args(argv)

    try:
        servers = parse_csv(fetch())
    except Exception as error:  # a dead or odd upstream publishes nothing
        print(f"could not fetch the list: {error!r}")
        servers = []
    feed = build_feed(servers, check, datetime.now(timezone.utc))
    written = write_if_healthy(feed, args.out)
    print(f"listed {len(servers)}, passed {len(feed['servers'])}, "
          f"written {'yes' if written else 'no'}")

    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a") as handle:
            handle.write(f"healthy={'true' if written else 'false'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
