"""Stage 3: what do devices say about themselves? mDNS, UPnP, NetBIOS and DHCP, asked for and overheard."""
import asyncio
import csv
import ctypes
import ipaddress
import re
import socket
import struct
from pathlib import Path

from ..classifier import normalize_mac
from . import windows
from .fingerprint import fetch
from .net import WINDOWS, gateway
from .sweep import read_arp

MDNS = ("224.0.0.251", 5353)
SSDP = ("239.255.255.250", 1900)
ALL_SERVICES = "_services._dns-sd._udp.local"
ASK = ("_googlecast._tcp", "_airplay._tcp", "_ipp._tcp", "_hap._tcp", "_smb._tcp", "_companion-link._tcp", "_device-info._tcp", "_workstation._tcp", "_esphomelib._tcp", "_home-assistant._tcp", "_printer._tcp", "_raop._tcp",
       "_spotify-connect._tcp", "_androidtvremote2._tcp", "_matter._tcp", "_shelly._tcp", "_hue._tcp", "_sonos._tcp")


# ---------------------------------------------------------------- DNS messages

def dns_name(data, at):
    """(name, position after it). Names may point to earlier parts of the message; a loop is an error."""
    labels, after, jumps = [], None, 0
    while True:
        size = data[at]
        if size == 0:
            return ".".join(labels), after if after is not None else at + 1
        if size & 0xC0 == 0xC0:
            after = at + 2 if after is None else after
            at, jumps = struct.unpack("!H", data[at:at + 2])[0] & 0x3FFF, jumps + 1
            if jumps > 20:
                raise ValueError("loop")
            continue
        if len(data) < at + 1 + size or len(labels) > 40:
            raise ValueError("cut off")
        labels.append(data[at + 1:at + 1 + size].decode("utf-8", "replace").replace(".", "\uff0e"))
        at += 1 + size


def dns_query(names, kind=12):
    question = b"".join(b"".join(bytes([len(p)]) + p for p in name.encode().split(b".")) + b"\0" + struct.pack("!HH", kind, 0x8001) for name in names)  # 0x8000: please answer directly
    return struct.pack("!HHHHHH", 0, 0, len(names), 0, 0, 0) + question


def read_mdns(data):
    """What an mDNS answer says about its sender: {names, services, facts}. {} for questions and rubbish."""
    try:
        _, flags, questions, *counts = struct.unpack("!HHHHHH", data[:12])
        if not flags & 0x8000:
            return {}
        at, services, facts, name = 12, set(), {}, ""
        for _ in range(questions):
            _, at = dns_name(data, at)
            at += 4
        for _ in range(min(sum(counts), 200)):
            owner, at = dns_name(data, at)
            kind, _, _, size = struct.unpack("!HHIH", data[at:at + 10])
            at += 10
            body, start = data[at:at + size], at
            at += size
            part = re.search(r"(_[A-Za-z0-9-]+\._(?:tcp|udp))\.local$", owner)
            if kind == 12:  # PTR: a list of services, or the name of one
                target, _ = dns_name(data, start)
                hit = re.search(r"(_[A-Za-z0-9-]+\._(?:tcp|udp))\.local$", target)
                if hit and hit.group(1) != "_dns-sd._udp":
                    services.add(hit.group(1))
            elif kind in (1, 28) and owner.endswith(".local"):
                name = name or owner[:-6]
            elif kind == 33 and part:  # SRV: the name of the computer behind the service
                target, _ = dns_name(data, start + 6)
                services.add(part.group(1))
                name = name or (target[:-6] if target.endswith(".local") else "")
            elif kind == 16 and part:  # TXT: key=value
                pairs, i = {}, 0
                while i < len(body):
                    key, _, value = body[i + 1:i + 1 + body[i]].decode("utf-8", "replace").partition("=")
                    pairs[key.lower()] = value
                    i += 1 + body[i]
                service = part.group(1)
                if service == "_googlecast._tcp" and pairs.get("md"):
                    facts.update(model=pairs["md"], friendly=pairs.get("fn", ""))
                elif service in ("_device-info._tcp", "_airplay._tcp", "_companion-link._tcp") and (pairs.get("model") or pairs.get("rpmd")):
                    facts["hardware"] = pairs.get("model") or pairs["rpmd"]
                elif service in ("_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp") and pairs.get("ty"):
                    facts.update(model=pairs["ty"], brand=pairs.get("usb_mfg") or pairs["ty"].split(" ")[0])
                elif service == "_hap._tcp" and pairs.get("md"):
                    facts["model"] = pairs["md"]
        apple = facts.pop("hardware", "")
        if apple:
            what = next((n for prefix, n in (("MacBook", "MacBook"), ("Macmini", "Mac mini"), ("iMac", "iMac"), ("Mac", "Mac"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("AppleTV", "Apple TV"), ("AudioAccessory", "HomePod"), ("Watch", "Apple Watch"))
                         if apple.startswith(prefix)), "")
            facts.setdefault("model", f"{what} ({apple})" if what else apple)
            if what:
                facts["brand"] = "Apple"
        return {k: v for k, v in {"names": {"mdns": name.replace("\uff0e", ".")} if name else {}, "services": sorted(services), "facts": {k: v for k, v in facts.items() if v}}.items() if v}
    except (ValueError, IndexError, struct.error):
        return {}


# ---------------------------------------------------------------- UPnP

def read_ssdp(data):
    """The headers of an answer or an announcement."""
    lines = data.decode("utf-8", "replace").split("\r\n")
    if not re.match(r"HTTP/1\.\d 200|NOTIFY ", lines[0]):
        return {}
    return {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:]) if v}


def upnp_kind(text):
    hit = re.search(r"urn:[\w.-]+:device:(\w+):\d", text or "")
    return hit.group(1) if hit else "dial" if "dial-multiscreen" in (text or "") else ""


def read_description(page):
    """The description file of a UPnP device. Read with patterns: a foreign file never reaches an XML parser."""
    def field(name):
        hit = re.search(rf"<{name}>([^<]{{1,200}})</{name}>", page)
        return re.sub(r"&amp;", "&", hit.group(1)).strip() if hit else ""
    kinds = {upnp_kind(k) for k in re.findall(r"<deviceType>([^<]{1,120})</deviceType>", page)} - {""}
    facts = {"brand": field("manufacturer"), "model": field("modelName")}
    return {"names": {"upnp": field("friendlyName")} if field("friendlyName") else {}, "services": sorted(kinds), "facts": {k: v for k, v in facts.items() if v}}


# ---------------------------------------------------------------- NetBIOS

NBSTAT = struct.pack("!HHHHHH", 0x4E41, 0, 1, 0, 0, 0) + b"\x20" + b"CK" + b"A" * 30 + b"\0" + struct.pack("!HH", 0x21, 1)


def read_netbios(data):
    """The computer name and the hardware address from a node status answer."""
    try:
        at = 12 + 34 + 10  # header, name, type to length
        count, names = data[at], []
        for i in range(count):
            entry = data[at + 1 + i * 18:at + 19 + i * 18]
            names.append((entry[:15].decode("ascii", "replace").strip(), entry[15], entry[16] >> 7))
        mac = normalize_mac(data[at + 1 + count * 18:at + 7 + count * 18].hex())
        name = next((n for n, suffix, group in names if suffix == 0 and not group and n), "")
        return {"names": {"netbios": name}, "mac": mac} if name else {}
    except (IndexError, struct.error):
        return {}


# ---------------------------------------------------------------- DHCP

def read_dhcp(data):
    """What a device says when it asks for an address: its hardware address, name and system."""
    if len(data) < 244 or data[0] != 1 or data[236:240] != b"\x63\x82\x53\x63":
        return {}
    mac, at, options = normalize_mac(data[28:34].hex()), 240, {}
    while at + 1 < len(data) and data[at] != 255:
        if data[at] == 0:
            at += 1
            continue
        options[data[at]] = data[at + 2:at + 2 + data[at + 1]]
        at += 2 + data[at + 1]
    if not mac or options.get(53, b"")[:1] not in (b"\x01", b"\x03", b"\x08"):
        return {}
    text = lambda n: options.get(n, b"").decode("utf-8", "replace").strip("\0 ")  # noqa: E731
    wanted = options.get(50) or (data[12:16] if data[12:16] != b"\0" * 4 else b"")
    return {"mac": mac, "ip": socket.inet_ntoa(wanted) if len(wanted) == 4 else None, "names": {"dhcp": text(12).split(".")[0]} if text(12) else {},
            "facts": {k: v for k, v in {"dhcp_vendor": text(60), "dhcp_options": ",".join(map(str, options.get(55, b"")))}.items() if v}}


def read_frame(frame):
    """An overheard Ethernet frame: ('arp', {...}) or ('dhcp', {...}), or None."""
    pair = read_arp(frame)
    if pair:
        return "arp", {"ip": pair[0], "mac": pair[1]}
    if len(frame) > 42 and frame[12:14] == b"\x08\x00" and frame[23] == 17:
        udp = 14 + (frame[14] & 15) * 4
        if frame[udp:udp + 4] == b"\x00\x44\x00\x43":  # from a client to a server
            said = read_dhcp(frame[udp + 8:])
            return ("dhcp", said) if said else None
    return None


def read_leases(path):
    """Names from the lease file of a DHCP server: dnsmasq (also Pi-hole), Kea (CSV) or ISC. [{mac, ip, names}]"""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    rows = []
    if text.startswith("address,hwaddr"):
        rows = [(r.get("hwaddr"), r.get("address"), r.get("hostname")) for r in csv.DictReader(text.splitlines())]
    elif re.search(r"^lease ", text, re.M):
        for ip, body in re.findall(r"^lease (\S+) \{(.*?)^\}", text, re.M | re.S):
            mac, name = re.search(r"hardware ethernet ([^;]+);", body), re.search(r'client-hostname "([^"]*)"', body)
            rows.append((mac and mac.group(1), ip, name and name.group(1)))
    else:
        rows = [(p[1], p[2], p[3]) for p in (line.split() for line in text.splitlines()) if len(p) >= 4]
    return [{"mac": normalize_mac(mac), "ip": ip, "names": {"leases": name.rstrip(".").split(".")[0]}} for mac, ip, name in rows if normalize_mac(mac) and name and name != "*"]


# ---------------------------------------------------------------- the network side

class Ear(asyncio.DatagramProtocol):
    def __init__(self, heard):
        self.heard = heard

    def datagram_received(self, data, address):
        self.heard(data[:9000], address[0])

    def error_received(self, error):
        pass


def multicast_socket(group, port, own_ips):
    wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    wire.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        wire.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    try:
        wire.bind(("", port))
    except OSError:
        wire.close()
        raise
    wire.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1 if port == 5353 else 2)
    for ip in own_ips:
        try:
            wire.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(ip))
        except OSError:
            continue
    wire.setblocking(False)
    return wire


class Listener:
    """Listens as long as the program runs. `heard(source, dict with ip or mac)` is called for everything that makes sense."""

    def __init__(self, heard, allowed=lambda ip: True, sniff=True):
        self.heard, self.allowed, self.sniff = heard, allowed, sniff
        self.mdns = self.ssdp = self.dhcp = self.table = None
        self.raw, self.asked, self.tasks = [], {}, set()
        self.running = []

    async def start(self, cards):
        loop, own = asyncio.get_running_loop(), [str(i.ip) for c in cards for i in c.networks]
        self.own = own
        for name, (group, port), reader in (("mdns", MDNS, self.on_mdns), ("ssdp", SSDP, self.on_ssdp)):
            try:
                transport, _ = await loop.create_datagram_endpoint(lambda r=reader: Ear(r), sock=multicast_socket(group, port, own))
                setattr(self, name, transport)
                self.running.append(name)
            except OSError:
                pass  # another program holds the port alone
        if self.sniff:
            for card in cards:
                try:
                    wire = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
                    self.filter(wire)
                    wire.bind((card.name, 3))
                    wire.setblocking(False)
                except OSError:
                    continue
                loop.add_reader(wire.fileno(), self.on_frame, wire)
                self.raw.append(wire)
            if self.raw:
                self.running += ["arp", "dhcp"]
        elif WINDOWS and cards:
            self.table = asyncio.create_task(self.watch_table())
            self.running.append("arp")
            await self.hear_dhcp(cards)

    async def hear_dhcp(self, cards):
        """Windows: requests for an address go to everybody, so an ordinary socket hears them. Only on the card that leads to the router:
        on the others Windows itself may hand out addresses, to virtual machines or as a hotspot, and needs the port.
        Unlike on Unix, a socket bound to the address of one card gets the broadcasts of its network there (Microsoft KB 156317)."""
        router = await asyncio.to_thread(gateway)
        own = next((str(i.ip) for c in cards for i in c.networks if router and ipaddress.ip_address(router) in i.network), None)
        if own:
            try:
                self.dhcp, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: Ear(self.on_dhcp), local_addr=(own, 67))
                self.running.append("dhcp")
            except OSError:
                pass  # this computer is a DHCP server

    def on_dhcp(self, data, ip):
        said = read_dhcp(data) if ip == "0.0.0.0" or self.allowed(ip) else {}
        if not said:
            return
        self.heard("dhcp", said)
        if said["ip"] and said["ip"] not in self.own and self.allowed(said["ip"]) and len(self.tasks) < 20:
            task = asyncio.create_task(self.greet(said["ip"]))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)

    @staticmethod
    async def greet(ip, wait=3):
        """Asks somebody who has just got an address for the hardware address. That puts the device into the table below."""
        await asyncio.sleep(wait)
        try:
            await asyncio.to_thread(windows.ask, ip)
        except OSError:
            pass

    async def watch_table(self, pause=5):
        """Windows: whoever this computer has had to do with stands in its neighbour table. An old entry that is there when the program starts says nothing about today.
        A reachable one does: that device has answered within the last minute."""
        before = None
        while True:
            try:
                rows = [e for e in await asyncio.to_thread(windows.table) if e.state in (windows.PROBE, windows.DELAY, windows.STALE, windows.REACHABLE) and ":" not in e.ip]
            except OSError:
                rows = []
            else:
                for e in rows:
                    if (e.state == windows.REACHABLE or before is not None and (e.ip, e.mac) not in before) and e.ip not in self.own and self.allowed(e.ip):
                        self.heard("arp", {"ip": e.ip, "mac": e.mac})
                before = {(e.ip, e.mac) for e in rows}
            await asyncio.sleep(pause)

    @staticmethod
    def filter(wire):
        """The kernel hands over only ARP and DHCP requests. The rest of the traffic never reaches this program."""
        code = [(0x28, 0, 0, 12), (0x15, 7, 0, 0x0806), (0x15, 0, 7, 0x0800), (0x30, 0, 0, 23), (0x15, 0, 5, 17), (0xB1, 0, 0, 14), (0x48, 0, 0, 16), (0x15, 0, 2, 67), (0x06, 0, 0, 2048), (0x06, 0, 0, 2048), (0x06, 0, 0, 0)]
        code = b"".join(struct.pack("HBBI", *line) for line in code)
        buffer = ctypes.create_string_buffer(code)
        wire.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HL", len(code) // 8, ctypes.addressof(buffer)))  # SO_ATTACH_FILTER

    def stop(self):
        for wire in self.raw:
            asyncio.get_running_loop().remove_reader(wire.fileno())
            wire.close()
        if self.table:
            self.table.cancel()
        for transport in (self.mdns, self.ssdp, self.dhcp):
            if transport:
                transport.close()

    def on_frame(self, wire):
        for _ in range(50):
            try:
                said = read_frame(wire.recv(2048))
            except OSError:
                return
            if said and said[1].get("ip") not in self.own and (said[0] == "dhcp" or self.allowed(said[1]["ip"])):
                self.heard(*said)

    def on_mdns(self, data, ip):
        said = read_mdns(data) if ip not in self.own and self.allowed(ip) else {}
        if said:
            self.heard("mdns", {"ip": ip, **said})

    def on_ssdp(self, data, ip):
        headers = read_ssdp(data) if ip not in self.own and self.allowed(ip) else {}
        if not headers:
            return
        services = [s for s in (upnp_kind(headers.get("st") or headers.get("nt")), "hue-bridgeid" if "hue-bridgeid" in headers else "") if s]
        if services:
            self.heard("upnp", {"ip": ip, "services": services})
        place, now = headers.get("location", ""), asyncio.get_running_loop().time()
        if place and now - self.asked.get(place, -9e9) > 3600 and len(self.tasks) < 20:
            if len(self.asked) > 2000:
                self.asked.clear()
            self.asked[place] = now
            task = asyncio.create_task(self.describe(ip, place))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)

    async def describe(self, ip, place):
        said = read_description(await asyncio.to_thread(fetch, ip, place))
        if any(said.values()):
            self.heard("upnp", {"ip": ip, **said})

    def ask(self, transport, message, to):
        """Sends out of every network card."""
        wire = transport and transport.get_extra_info("socket")
        for ip in self.own if wire else ():
            try:
                wire.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
                transport.sendto(message, to)
            except OSError:
                continue

    async def query(self, addresses, seconds=4):
        """Asks everybody to introduce themselves. The answers arrive at the ears above."""
        self.ask(self.mdns, dns_query([ALL_SERVICES]), MDNS)
        for start in range(0, len(ASK), 6):
            self.ask(self.mdns, dns_query([f"{s}.local" for s in ASK[start:start + 6]]), MDNS)
        for what in ("ssdp:all", "upnp:rootdevice"):
            self.ask(self.ssdp, f"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {what}\r\n\r\n".encode(), SSDP)
        loop = asyncio.get_running_loop()

        def named(data, ip):
            if ip not in addresses:
                return
            if data[:2] == NBSTAT[:2]:
                said = read_netbios(data)
                if said:
                    self.heard("netbios", {"ip": ip, "names": said["names"]})
            else:
                self.on_mdns(data, ip)
        try:
            transport, _ = await loop.create_datagram_endpoint(lambda: Ear(named), local_addr=("0.0.0.0", 0))
        except OSError:
            transport = None
        # Devices in other networks do not hear multicast, but they answer when asked directly.
        try:
            for ip in addresses if transport else ():
                for question, port in ((NBSTAT, 137), (dns_query([ALL_SERVICES]), 5353)):
                    try:
                        transport.sendto(question, (ip, port))
                    except OSError:  # no way to this one; the others are asked all the same
                        continue
                await asyncio.sleep(0.002)
            await asyncio.sleep(seconds)
        finally:
            if transport:
                transport.close()


async def dns_names(addresses, workers=16):
    """Names from the DNS server of the network: {ip: name}"""
    gate = asyncio.Semaphore(workers)

    async def one(ip):
        async with gate:
            try:
                name = (await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip), 5))[0]
                return ip, "" if name == ip else name.split(".")[0][:60]
            except (OSError, asyncio.TimeoutError):
                return ip, ""
    return {ip: name for ip, name in await asyncio.gather(*map(one, addresses)) if name}
