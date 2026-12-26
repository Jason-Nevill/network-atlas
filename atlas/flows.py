"""Traffic for each device from NetFlow v5, which most routers and firewalls can send (pfSense: softflowd), and from this computer's own cards."""
import asyncio
import ipaddress
import re
import socket
import struct
from pathlib import Path


def read_v5(data):
    """[(source, destination, bytes)] of a NetFlow v5 packet."""
    if len(data) < 24 or data[:2] != b"\x00\x05":
        return []
    count = min(struct.unpack("!H", data[2:4])[0], (len(data) - 24) // 48)
    return [(socket.inet_ntoa(r[:4]), socket.inet_ntoa(r[4:8]), struct.unpack("!I", r[20:24])[0]) for r in (data[24 + i * 48:72 + i * 48] for i in range(count))]


class Collector(asyncio.DatagramProtocol):
    def __init__(self, allowed):
        self.allowed, self.bits = allowed, {}

    def datagram_received(self, data, address):
        if not ipaddress.ip_address(address[0]).is_private:  # a router may send from another address than the one that was scanned
            return
        for source, destination, size in read_v5(data):
            for ip, place in ((destination, 0), (source, 1)):
                if self.allowed(ip):
                    self.bits.setdefault(ip, [0, 0])[place] += size * 8


def own_counters(names):
    """[(card, rx bits, tx bits, speed, up)] of this computer. Linux only."""
    try:
        lines = Path("/proc/net/dev").read_text().splitlines()[2:]
    except OSError:
        return []
    result = []
    for line in lines:
        name, _, numbers = line.partition(":")
        fields, name = numbers.split(), name.strip()
        if name in names and re.fullmatch(r"[\w.-]+", name):
            try:
                speed = int(Path(f"/sys/class/net/{name}/speed").read_text()) * 1e6
            except (OSError, ValueError):
                speed = 0
            result.append((name, int(fields[0]) * 8, int(fields[8]) * 8, speed if 0 < speed < 1e12 else None, True))
    return result
