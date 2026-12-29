"""The parsers with messages as they come over the wire, and rubbish that must not hurt."""
import asyncio
import ipaddress
import json
import random
import socket
import struct

import pytest

from atlas.discovery import fingerprint, net, passive, sweep
from atlas.flows import Collector, read_v5

MAC = "3C:EC:EF:11:22:33"
RAW = bytes.fromhex(MAC.replace(":", ""))


def label(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def record(owner, kind, body):
    return label(owner) + struct.pack("!HHIH", kind, 1, 120, len(body)) + body


def answer(*records):
    return struct.pack("!HHHHHH", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)


def txt(*pairs):
    return b"".join(bytes([len(p)]) + p.encode() for p in pairs)


# ---------------------------------------------------------------- networks

def test_only_private_networks_may_be_scanned():
    assert net.targets(["10.1.2.3/24"]) == [ipaddress.ip_network("10.1.2.0/24")]
    for bad in ("8.8.8.0/24", "10.0.0.0/8", "127.0.0.0/24", "169.254.0.0/24", "fd00::/120", "hello"):
        with pytest.raises(ValueError):
            net.targets([bad])


# ---------------------------------------------------------------- stage 1

def test_arp_question_and_answer():
    question = sweep.arp_request(MAC, "192.0.2.1", "192.0.2.9")
    assert question[:6] == b"\xff" * 6 and question[-4:] == socket.inet_aton("192.0.2.9")
    assert sweep.read_arp(question) == ("192.0.2.1", MAC)
    assert sweep.read_arp(question[:30]) is None
    assert sweep.read_arp(sweep.arp_request(MAC, "0.0.0.0", "192.0.2.9")) is None  # a probe without an address of its own


def test_echo_has_a_valid_checksum():
    assert sweep.checksum(sweep.echo(77, 1)) == 0


def test_connect_and_knock():
    async def go():
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        opened, closed = await sweep.connect("127.0.0.1", port), await sweep.connect("127.0.0.1", 1)
        server.close()
        return opened, closed
    opened, closed = asyncio.run(go())
    assert opened is not None and closed is None


# ---------------------------------------------------------------- stage 2

NMAP = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.9" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.2p1" extrainfo="protocol 2.0" ostype="Linux"/></port>
<port protocol="tcp" portid="8006"><state state="open"/><service name="http" method="probed" product="Proxmox Virtual Environment REST API" version="3.0" tunnel="ssl"/></port>
<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" method="table" hostname="TANK"/></port>
<port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port></ports>
<os><osmatch name="Linux 5.0 - 6.2" accuracy="96"/><osmatch name="Something else" accuracy="88"/></os></host></nmaprun>"""


def test_nmap_result():
    result = fingerprint.read_nmap(NMAP)
    assert result["ports"][22] == ("ssh", "OpenSSH 9.2p1 (protocol 2.0)")
    assert result["ports"][8006] == ("proxmox", "Proxmox Virtual Environment REST API 3.0")
    assert 80 not in result["ports"] and result["os"] == "Linux 5.0 - 6.2" and set(result["names"].values()) == {"TANK"}


def test_an_uncertain_guess_of_the_system_becomes_what_the_guesses_share():
    guesses = "".join(f'<osmatch name="{n}" accuracy="{a}"><osclass osfamily="{f}"/></osmatch>' for n, a, f in (("HP P2000 NAS", 93, "embedded"), ("Linux 5.0", 93, "Linux"), ("Linux 2.6", 92, "Linux")))
    assert fingerprint.read_nmap(NMAP[:NMAP.index("<os>")] + f"<os>{guesses}</os></host></nmaprun>")["os"] == "Linux"


def test_a_weak_guess_of_the_system_is_not_used():
    assert fingerprint.read_nmap(NMAP.replace('"96"', '"85"'))["os"] == "Linux"  # what the service said itself


@pytest.mark.parametrize("text", ["", "<nmaprun>", "<nmaprun/>", '<nmaprun><host><status state="down"/></host></nmaprun>'])
def test_nmap_without_a_result(text):
    assert fingerprint.read_nmap(text) is None


def test_nmap_command():
    command = fingerprint.nmap_command("/usr/bin/nmap", "192.0.2.9", (12345,))
    assert {"-sV", "-O", "--osscan-guess"} <= set(command) and command[-1] == "192.0.2.9"
    assert "12345" in command[command.index("-p") + 1].split(",")
    assert "-O" not in fingerprint.nmap_command("nmap", "192.0.2.9", raw=False)


def test_pages_are_only_read_from_the_device_itself():
    assert fingerprint.fetch("192.0.2.9", "http://198.51.100.1/x") == ""
    assert fingerprint.fetch("192.0.2.9", "file:///etc/passwd") == ""
    assert fingerprint.StayHere("192.0.2.9").redirect_request(None, None, 302, "", {}, "http://198.51.100.1/") is None


# ---------------------------------------------------------------- stage 3

def test_mdns_chromecast():
    said = passive.read_mdns(answer(
        record("_googlecast._tcp.local", 12, label("abc._googlecast._tcp.local")),
        record("abc._googlecast._tcp.local", 33, struct.pack("!HHH", 0, 0, 8009) + label("living-room.local")),
        record("abc._googlecast._tcp.local", 16, txt("md=Chromecast Ultra", "fn=Living Room"))))
    assert said == {"names": {"mdns": "living-room"}, "services": ["_googlecast._tcp"], "facts": {"model": "Chromecast Ultra", "friendly": "Living Room"}}


def test_mdns_list_of_services_and_apple_model():
    said = passive.read_mdns(answer(record("_services._dns-sd._udp.local", 12, label("_ssh._tcp.local")), record("x._device-info._tcp.local", 16, txt("model=MacBookPro18,3"))))
    assert said["services"] == ["_ssh._tcp"] and said["facts"] == {"model": "MacBook (MacBookPro18,3)", "brand": "Apple"}


def test_mdns_question_says_nothing_about_the_sender():
    assert passive.read_mdns(passive.dns_query(["_ssh._tcp.local"])) == {}


def test_dns_pointer_loop():
    with pytest.raises(ValueError):
        passive.dns_name(b"\0" * 12 + b"\xc0\x0c", 12)


def test_ssdp_and_description():
    assert passive.read_ssdp(b"HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.9/d.xml\r\nST: upnp:rootdevice\r\n\r\n")["location"] == "http://192.0.2.9/d.xml"
    assert passive.read_ssdp(b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n") == {}
    page = "<root><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType><friendlyName>TV &amp; Radio</friendlyName><manufacturer>Samsung</manufacturer><modelName>QE55</modelName></device></root>"
    assert passive.read_description(page) == {"names": {"upnp": "TV & Radio"}, "services": ["MediaRenderer"], "facts": {"brand": "Samsung", "model": "QE55"}}


def test_netbios():
    names = b"\x02" + b"TANK".ljust(15) + b"\x00\x04\x00" + b"WORKGROUP".ljust(15) + b"\x00\x84\x00" + RAW
    assert passive.read_netbios(b"\0" * 56 + names) == {"names": {"netbios": "TANK"}, "mac": MAC}


def dhcp(kind=3):
    options = b"\x35\x01" + bytes([kind]) + b"\x0c\x0cAnnas-iPhone" + b"\x3c\x08MSFT 5.0" + b"\x32\x04" + socket.inet_aton("192.0.2.77") + b"\x37\x03\x01\x03\x06\xff"
    return b"\x01\x01\x06\x00" + b"\0" * 24 + RAW + b"\0" * 202 + b"\x63\x82\x53\x63" + options


def test_dhcp():
    said = passive.read_dhcp(dhcp())
    assert said == {"mac": MAC, "ip": "192.0.2.77", "names": {"dhcp": "Annas-iPhone"}, "facts": {"dhcp_vendor": "MSFT 5.0", "dhcp_options": "1,3,6"}}
    assert passive.read_dhcp(dhcp(kind=7)) == {}  # somebody says goodbye
    udp = b"\x00\x44\x00\x43\x00\x00\x00\x00" + dhcp()
    frame = b"\xff" * 6 + RAW + b"\x08\x00" + b"\x45" + b"\0" * 8 + b"\x11" + b"\0" * 10 + udp
    assert passive.read_frame(frame) == ("dhcp", said)


@pytest.mark.parametrize("text", [
    "1800000000 3c:ec:ef:11:22:33 192.0.2.5 tank 01:3c\n1800000000 3c:ec:ef:11:22:34 192.0.2.6 * *\n",
    "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname\n192.0.2.5,3c:ec:ef:11:22:33,,3600,1,1,0,0,tank.home\n",
    'lease 192.0.2.5 {\n  hardware ethernet 3c:ec:ef:11:22:33;\n  client-hostname "tank";\n}\n'])
def test_lease_files(tmp_path, text):
    (tmp_path / "leases").write_text(text)
    assert passive.read_leases(tmp_path / "leases") == [{"mac": MAC, "ip": "192.0.2.5", "names": {"leases": "tank"}}]


def test_netflow():
    flow = socket.inet_aton("192.0.2.5") + socket.inet_aton("192.0.2.1") + b"\0" * 12 + struct.pack("!I", 1500) + b"\0" * 24
    assert read_v5(b"\x00\x05\x00\x01" + b"\0" * 20 + flow) == [("192.0.2.5", "192.0.2.1", 1500)]
    assert read_v5(b"\x00\x05\x00\x09" + b"\0" * 20 + flow) == [("192.0.2.5", "192.0.2.1", 1500)]  # promises more than it has
    assert read_v5(b"\x00\x09" + b"\0" * 40) == []


def test_netflow_is_counted_for_known_networks_only():
    flow = socket.inet_aton("192.0.2.5") + socket.inet_aton("8.8.8.8") + b"\0" * 12 + struct.pack("!I", 1000) + b"\0" * 24
    collector = Collector(lambda ip: ip.startswith("192.0.2."))
    collector.datagram_received(b"\x00\x05\x00\x01" + b"\0" * 20 + flow, ("10.1.2.3", 5000))
    collector.datagram_received(b"\x00\x05\x00\x01" + b"\0" * 20 + flow, ("8.8.4.4", 5000))
    assert collector.bits == {"192.0.2.5": [0, 8000]}


def test_rubbish_does_not_hurt():
    dice = random.Random(1)
    good = [answer(record("a._googlecast._tcp.local", 16, txt("md=x")), record("_ssh._tcp.local", 12, label("b._ssh._tcp.local"))), dhcp(), b"\0" * 56 + b"\x01" + b"A" * 24, sweep.arp_request(MAC, "192.0.2.1", "192.0.2.2")]
    for _ in range(4000):
        data = bytearray(dice.choice(good))
        for _ in range(dice.randrange(1, 6)):
            data[dice.randrange(len(data))] = dice.randrange(256)
        data = bytes(data[:dice.randrange(1, len(data) + 1)])
        for reader in (passive.read_mdns, passive.read_ssdp, passive.read_netbios, passive.read_dhcp, passive.read_frame, read_v5):
            reader(data)


def test_an_address_without_a_way_does_not_end_the_questions(monkeypatch):
    class Wire:
        asked, closed = [], False

        def sendto(self, _data, to):
            if to[0] == "192.0.2.1":
                raise OSError("network is unreachable")
            self.asked.append(to)

        def close(self):
            self.closed = True

    async def go():
        async def endpoint(*_a, **_k):
            return wire, None
        monkeypatch.setattr(asyncio.get_running_loop(), "create_datagram_endpoint", endpoint)
        await passive.Listener(lambda *_: None).query(["192.0.2.1", "192.0.2.2"], 0)
    wire = Wire()
    asyncio.run(go())
    assert wire.asked == [("192.0.2.2", 137), ("192.0.2.2", 5353)] and wire.closed


def test_a_strange_neighbour_entry_is_skipped(monkeypatch):
    table = [{"lladdr": "3c:ec:ef:00:00:01", "dev": "eth0"}, {"lladdr": "3c:ec:ef:00:00:02", "dev": "eth0", "dst": "nonsense"}, "text", {"lladdr": "3c:ec:ef:00:00:03", "dev": "eth0", "dst": "2001:db8::3"}]
    monkeypatch.setattr(net, "LINUX", True)
    monkeypatch.setattr(net, "WINDOWS", False)
    monkeypatch.setattr(net, "run", lambda argv, *_: json.dumps(table) if argv[0] == "ip" else "")
    assert net.neighbours6(["eth0"]) == {"3C:EC:EF:00:00:03": ["2001:db8::3"]}
