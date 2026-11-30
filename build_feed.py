"""Turn VPN Gate's public server list into a compact feed of SSTP servers."""
import base64
import binascii
import ipaddress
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
