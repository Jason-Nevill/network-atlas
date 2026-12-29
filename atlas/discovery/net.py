"""The networks this computer is on, and which ranges may be scanned."""
import asyncio
import ipaddress
import json
import platform
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from ..classifier import normalize_mac
from . import windows

WINDOWS = platform.system() == "Windows"
LINUX = platform.system() == "Linux"
MAC_OS = platform.system() == "Darwin"
MAX_ADDRESSES = 4096  # a /20; larger ranges are refused
VIRTUAL = re.compile(r"lo$|lo\d|docker|br-[0-9a-f]{12}|veth|virbr|tailscale|wg|tun|zt|fwbr|fwpr|fwln|tap|cni|flannel|podman")


@dataclass
class Card:
    """A network card of this computer."""
    name: str
    mac: str = None
    networks: list = field(default_factory=list)  # IPv4Interface: own address and network


def run(argv, timeout=10):
    """Output of a system tool, or '' if it is missing or fails."""
    try:
        flags = {"creationflags": 0x08000000} if WINDOWS else {}  # no console window
        return subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout, **flags).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


async def run_async(argv, timeout):
    """The same without blocking. Kills the tool when it takes too long."""
    try:
        process = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    except OSError:
        return ""
    try:
        out, _ = await asyncio.wait_for(process.communicate(), timeout)
        return out.decode("utf-8", "replace")
    except (asyncio.TimeoutError, asyncio.CancelledError) as stop:
        try:
            process.kill()
        except ProcessLookupError:
            pass
        await process.wait()
        if isinstance(stop, asyncio.CancelledError):
            raise
        return ""


def targets(texts):
    """Checked networks. Public addresses are refused: this tool is for your own network."""
    nets = []
    for text in texts:
        try:
            net = ipaddress.ip_network(text.strip(), strict=False)
        except ValueError:
            raise ValueError(f"'{text}' is not an address range such as 192.0.2.0/24") from None
        if net.version != 4:
            raise ValueError(f"{net}: name IPv4 ranges. IPv6 addresses are found through them")
        if net.num_addresses > MAX_ADDRESSES:
            raise ValueError(f"{net} is too large, a /20 is the most")
        if not net.is_private or net.is_loopback or net.is_link_local:
            raise ValueError(f"{net} is not a private network. Network Atlas scans only your own network.")
        if net not in nets:
            nets.append(net)
    return nets


def cards():
    """The network cards of this computer that belong to real networks."""
    found = {}
    if LINUX:
        try:
            for item in json.loads(run(["ip", "-j", "addr"]) or "[]"):
                if not VIRTUAL.match(item.get("ifname", "")):
                    found[item["ifname"]] = Card(item["ifname"], normalize_mac(item.get("address")),
                                                 [ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}") for a in item.get("addr_info", []) if a.get("family") == "inet"])
        except (ValueError, KeyError):
            return []
    elif WINDOWS:
        out = run(["powershell", "-NoProfile", "-Command", "Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { $_.InterfaceIndex.ToString() + ' ' + $_.IPAddress + '/' + $_.PrefixLength }; "
                   "Get-NetAdapter | ForEach-Object { $_.InterfaceIndex.ToString() + ' is ' + $_.MacAddress }"], 30)
        macs = dict(re.findall(r"^(\d+) is (\S+)", out, re.M))
        for index, pair in re.findall(r"^(\d+) (\d\S+)", out, re.M):
            found.setdefault(index, Card(index, normalize_mac(macs.get(index)))).networks.append(ipaddress.ip_interface(pair))
    else:
        name = ""
        for line in run(["ifconfig"]).splitlines():
            head = re.match(r"(\w+):", line)
            name = head.group(1) if head else name
            hit = re.search(r"inet (\S+) netmask 0x([0-9a-f]+)", line)
            if hit and not VIRTUAL.match(name):
                found.setdefault(name, Card(name)).networks.append(ipaddress.ip_interface(f"{hit.group(1)}/{bin(int(hit.group(2), 16)).count('1')}"))
    return [c for c in found.values() if any(usable(i.network) for i in c.networks)]


def usable(net):
    return net.is_private and not net.is_loopback and not net.is_link_local and 2 < net.num_addresses <= MAX_ADDRESSES


def own_networks():
    return list(dict.fromkeys(i.network for c in cards() for i in c.networks if usable(i.network)))


def gateway():
    if WINDOWS:
        out = run(["powershell", "-NoProfile", "-Command", "(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric)[0].NextHop"], 30)
    elif MAC_OS:
        out = "".join(re.findall(r"gateway: (\S+)", run(["route", "-n", "get", "default"])))
    else:
        out = "".join(re.findall(r"default via (\S+)", run(["ip", "-4", "route"]))[:1])
    try:
        return str(ipaddress.ip_address(out.strip()))
    except ValueError:
        return None


def neighbours(wanted=()):
    """What this computer has learned about its neighbours: {IPv4: mac}. Works on every system, without rights.
    Windows remembers those who left for a long time, so there only the wanted that have just answered count."""
    if WINDOWS:
        try:
            return windows.settled(wanted)
        except OSError:
            pass  # the tool below knows less, but something
    table = Path("/proc/net/arp")
    text = table.read_text() if table.exists() else run(["arp", "-a"] if WINDOWS else ["arp", "-an"])
    pairs = {}
    for line in text.splitlines():
        ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        mac = re.search(r"\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b", line)
        value = normalize_mac(mac.group(1)) if ip and mac else None
        if value:
            pairs[ip.group(1)] = value
    return pairs


def neighbours6(card_names):
    """{mac: [IPv6 addresses]}. A greeting to all devices of the network fills the table first."""
    if WINDOWS:
        return neighbours6_windows(card_names)
    if not LINUX:
        return {}
    for name in card_names:
        run(["ping", "-6", "-n", "-c", "2", "-i", "0.5", "-W", "1", f"ff02::1%{name}"], 5)
    found = {}
    try:
        table = json.loads(run(["ip", "-6", "-j", "neigh"]) or "[]")
    except ValueError:
        return {}
    for item in table:
        try:
            mac, address = normalize_mac(item.get("lladdr")), str(ipaddress.ip_address(item["dst"]))
            if mac and item.get("dev") in card_names and "FAILED" not in item.get("state", []):
                found.setdefault(mac, []).append(address)
        except (AttributeError, KeyError, TypeError, ValueError):  # an entry that says nothing useful
            continue
    return found


def neighbours6_windows(card_names):
    for name in card_names:
        run(["ping", "-6", "-n", "2", "-w", "1000", f"ff02::1%{name}"], 5)
    found = {}
    try:
        for e in windows.table():
            if e.card in card_names and ":" in e.ip and e.state in (windows.PROBE, windows.DELAY, windows.STALE, windows.REACHABLE) and not ipaddress.ip_address(e.ip).is_multicast:
                found.setdefault(e.mac, []).append(e.ip)
    except OSError:
        return {}
    return found
