"""Stage 1: who is there? ARP for the networks this computer is on, ICMP and a few TCP ports for all others."""
import asyncio
import ipaddress
import os
import re
import select
import socket
import struct
import time

from ..classifier import normalize_mac
from .net import LINUX, MAC_OS, WINDOWS, run_async

KNOCK = (443, 80, 22, 445, 53, 8080, 3389)  # tried where neither ARP nor ping answers
ETH_ARP = 0x0806


def can_sniff():
    """Raw access to the network card: Linux with CAP_NET_RAW."""
    if not LINUX:
        return False
    try:
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_ARP)).close()
        return True
    except OSError:
        return False


# ---------------------------------------------------------------- ARP

def arp_request(own_mac, own_ip, ip):
    mac = bytes.fromhex(own_mac.replace(":", ""))
    return b"\xff" * 6 + mac + struct.pack("!HHHBBH", ETH_ARP, 1, 0x0800, 6, 4, 1) + mac + socket.inet_aton(own_ip) + b"\0" * 6 + socket.inet_aton(ip)


def read_arp(frame):
    """(ip, mac) of the sender of an ARP packet, or None. Works for requests, answers and announcements."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x06" or frame[14:20] != b"\x00\x01\x08\x00\x06\x04":
        return None
    mac, ip = normalize_mac(frame[22:28].hex()), socket.inet_ntoa(frame[28:32])
    return (ip, mac) if mac and ip != "0.0.0.0" else None


def arp_sweep(card, own, rounds=2, wait=1.0, pace=0.0015):
    """Asks every address of the network for its hardware address. Even devices that ignore ping must answer this. {ip: ([macs], ms)}"""
    found, sent = {}, {}
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_ARP)) as wire:
        wire.bind((card.name, ETH_ARP))
        wire.setblocking(False)

        def listen(until):
            while (left := until - time.monotonic()) > 0:
                if not select.select([wire], [], [], left)[0]:
                    return
                try:
                    pair = read_arp(wire.recv(2048))
                except OSError:
                    return
                if pair and ipaddress.ip_address(pair[0]) in own.network and pair[1] != card.mac:
                    macs, _ = found.setdefault(pair[0], ([], round((time.monotonic() - sent[pair[0]]) * 1000, 2) if pair[0] in sent else None))
                    if pair[1] not in macs:
                        macs.append(pair[1])  # a second one: two network cards, or two computers that both claim the address

        for _ in range(rounds):
            for ip in map(str, own.network.hosts()):
                if ip not in found and ip != str(own.ip):
                    try:
                        wire.send(arp_request(card.mac, str(own.ip), ip))
                    except OSError:
                        time.sleep(0.02)
                    sent[ip] = time.monotonic()
                    listen(time.monotonic() + pace)
            listen(time.monotonic() + wait)
    found[str(own.ip)] = ([card.mac], 0.0)
    return found


# ---------------------------------------------------------------- ICMP

def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


def echo(ident, number):
    body = b"network-atlas"
    return struct.pack("!BBHHH", 8, 0, checksum(struct.pack("!BBHHH", 8, 0, 0, ident, number) + body), ident, number) + body


def icmp_sweep(addresses, rounds=2, wait=1.0, pace=0.0008):
    """Pings many addresses through one socket. {ip: ms}. PermissionError without CAP_NET_RAW."""
    found, sent, wanted, ident = {}, {}, set(addresses), os.getpid() & 0xFFFF
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as wire:
        wire.setblocking(False)

        def listen(until):
            while (left := until - time.monotonic()) > 0:
                if not select.select([wire], [], [], left)[0]:
                    return
                try:
                    packet, (ip, _) = wire.recvfrom(1024)
                except OSError:
                    return
                part = packet[(packet[0] & 15) * 4:]
                if len(part) >= 8 and part[0] == 0 and struct.unpack("!H", part[4:6])[0] == ident and ip in wanted and ip not in found:
                    found[ip] = round((time.monotonic() - sent.get(ip, time.monotonic())) * 1000, 2)

        for number in range(rounds):
            for ip in addresses:
                if ip not in found:
                    try:
                        sent[ip] = time.monotonic()
                        wire.sendto(echo(ident, number), (ip, 0))
                    except OSError:
                        pass  # no route, or the buffer is full: the second round tries again
                    listen(time.monotonic() + pace)
            listen(time.monotonic() + wait)
    return found


async def ping(ip, wait=1):
    """One ping with the tool of the system: milliseconds, or None."""
    argv = ["ping", "-n", "1", "-w", str(wait * 1000), ip] if WINDOWS else ["ping", "-n", "-c", "1", "-W", str(wait * 1000 if MAC_OS else wait), ip]
    out = await run_async(argv, wait + 3)
    if not re.search(r"ttl[=:]", out, re.I):  # Windows also reports success for "destination unreachable"
        return None
    ms = re.search(r"[=<]\s*([\d.,]+)\s*ms", out)
    return float(ms.group(1).replace(",", ".")) if ms else 1.0


async def ping_all(addresses, workers=64):
    """{ip: ms} for those that answer. Through one raw socket where that is allowed, else with the ping tool."""
    addresses = list(addresses)
    if not addresses:
        return {}
    try:
        return await asyncio.to_thread(icmp_sweep, addresses)
    except OSError:
        gate = asyncio.Semaphore(workers)

        async def one(ip):
            async with gate:
                return ip, await ping(ip)
        return {ip: ms for ip, ms in await asyncio.gather(*map(one, addresses)) if ms is not None}


# ---------------------------------------------------------------- TCP

async def connect(ip, port, wait=0.8):
    """Milliseconds until the port opens, or None."""
    begin = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), wait)
    except (OSError, asyncio.TimeoutError):
        return None
    took = round((time.perf_counter() - begin) * 1000, 1)
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1)
    except (OSError, asyncio.TimeoutError):
        pass
    return took


async def knock(addresses, workers=128):
    """Which of the silent addresses open or refuse a common port? {ip: ms}"""
    gate = asyncio.Semaphore(workers)

    async def one(ip):
        for port in KNOCK:
            async with gate:
                ms = await connect(ip, port)
            if ms is not None:
                return ip, ms
        return ip, None
    return {ip: ms for ip, ms in await asyncio.gather(*map(one, addresses)) if ms is not None}
