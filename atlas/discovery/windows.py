"""ARP on Windows, which gives programs no raw access to the network card. Two functions of the system, usable without rights, take its place:
SendARP asks for the hardware address of a neighbour, and the neighbour table says who has answered lately."""
import ctypes
import ipaddress
import socket
import struct
import time
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor

from ..classifier import normalize_mac

UNREACHABLE, INCOMPLETE, PROBE, DELAY, STALE, REACHABLE, PERMANENT = range(7)  # NL_NEIGHBOR_STATE
UNDECIDED = (INCOMPLETE, PROBE, DELAY, STALE)
Entry = namedtuple("Entry", "ip mac card state")


class Row(ctypes.Structure):
    """MIB_IPNET_ROW2"""
    _fields_ = [("address", ctypes.c_uint32 * 7), ("card", ctypes.c_uint32), ("luid", ctypes.c_uint64), ("mac", ctypes.c_uint8 * 32), ("mac_size", ctypes.c_uint32), ("state", ctypes.c_uint32),
                ("flags", ctypes.c_uint8), ("since", ctypes.c_uint32)]


def library():
    return ctypes.WinDLL("iphlpapi")


def read_row(row):
    """An Entry, or None for a row without a hardware address."""
    address = bytes(row.address)
    family = struct.unpack("=H", address[:2])[0]
    mac = normalize_mac(bytes(row.mac[:6]).hex()) if row.mac_size == 6 else None
    if not mac or family not in (2, 23):
        return None
    return Entry(str(ipaddress.ip_address(address[4:8] if family == 2 else address[8:24])), mac, str(row.card), row.state)


def table():
    """The neighbours that Windows knows, IPv4 and IPv6. [Entry]"""
    rows = part(2)
    try:
        return rows + part(23)
    except OSError:  # a computer without IPv6
        return rows


def part(family):
    lib, place = library(), ctypes.c_void_p()
    code = lib.GetIpNetTable2(family, ctypes.byref(place))
    if code == 1168:  # nothing known yet
        return []
    if code:
        raise OSError(code, "the neighbour table could not be read")
    try:
        count = ctypes.c_uint32.from_address(place.value).value
        return [e for e in map(read_row, (Row * count).from_address(place.value + 8)) if e]
    finally:
        lib.FreeMibTable(place)


def ask(ip, own_ip="0.0.0.0"):
    """The hardware address of a neighbour, or None. Takes a few seconds if nobody answers. Windows may answer from memory: see settled()."""
    number = lambda text: ctypes.c_uint32(struct.unpack("=I", socket.inet_aton(text))[0])  # noqa: E731
    mac, size = (ctypes.c_uint32 * 2)(), ctypes.c_uint32(6)
    code = library().SendARP(number(ip), number(own_ip), ctypes.byref(mac), ctypes.byref(size))
    return normalize_mac(bytes(mac)[:6].hex()) if code == 0 and size.value == 6 else None


def poke(addresses, own_ip):
    """A tiny packet to each. Before Windows trusts an old entry of its table again, it asks the device."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wire:
        wire.bind((own_ip, 0))
        for ip in addresses:
            try:
                wire.sendto(b"\0", (ip, 9))  # the port for things to be thrown away
            except OSError:
                continue


def settled(wanted, seconds=10):
    """Those of the wanted that have really answered lately: {ip: mac}. Waits while Windows is still asking. Somebody who left stays in the table for a while, but not as reachable."""
    wanted, until = set(wanted), time.monotonic() + seconds
    if not wanted:
        return {}
    while True:
        rows = [e for e in table() if e.ip in wanted]
        here = {e.ip: e.mac for e in rows if e.state == REACHABLE}
        if time.monotonic() >= until or not any(e.state in UNDECIDED and e.ip not in here for e in rows):
            return here
        time.sleep(0.5)


def arp_sweep(card, own, workers=128):
    """Like sweep.arp_sweep: {ip: ([mac], None)}. {} if nobody at all answers, as in a VPN, which has no hardware addresses."""
    hosts, own_ip = [ip for ip in map(str, own.network.hosts()) if ip != str(own.ip)], str(own.ip)
    with ThreadPoolExecutor(workers) as pool:
        answered = [ip for ip, mac in zip(hosts, pool.map(lambda ip: ask(ip, own_ip), hosts)) if mac]
    if not answered:
        return {}
    poke(answered, own_ip)
    found = {ip: ([mac], None) for ip, mac in settled(answered).items()}
    return {**found, own_ip: ([card.mac] if card.mac else [], 0.0)} if found else {}
