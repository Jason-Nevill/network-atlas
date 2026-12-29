"""The Windows side with a stand-in for its system library, so that it runs everywhere. What only a real Windows can show is not proven here."""
import asyncio
import ctypes
import ipaddress
import re
import socket
from pathlib import Path
from types import SimpleNamespace

import pytest

from atlas.config import Settings
from atlas.discovery import net, passive, sweep, windows
from atlas.engine import Engine
from atlas.oui import OuiDatabase
from helpers import by_ip, new_store
from test_discovery import dhcp

A, B, OWN = "3C:EC:EF:00:00:01", "3C:EC:EF:00:00:02", "3C:EC:EF:00:00:99"
CARD = net.Card("12", OWN, [ipaddress.ip_interface("192.0.2.9/28")])


def row(ip, mac, state, card=12):
    address = ipaddress.ip_address(ip)
    raw = (b"\x02\x00\0\0" + address.packed if address.version == 4 else b"\x17\x00\0\0\0\0\0\0" + address.packed).ljust(28, b"\0")
    made = windows.Row(card=card, mac_size=6 if mac else 0, state=state)
    ctypes.memmove(made.address, raw, 28)
    ctypes.memmove(made.mac, bytes.fromhex((mac or "").replace(":", "")), 6 if mac else 0)
    return made


class Library:
    """iphlpapi.dll: `rows` is the table, `lives` answers questions."""

    def __init__(self, rows=(), lives=None, code=0):
        self.rows, self.lives, self.code, self.freed, self.kept = list(rows), lives or {}, code, 0, None

    def GetIpNetTable2(self, family, place):
        if self.code:
            return self.code
        rows = [r for r in self.rows if bytes(r.address)[0] == family]
        body = bytes(ctypes.c_uint32(len(rows))) + b"\0" * 4 + b"".join(map(bytes, rows))
        self.kept = (ctypes.c_uint64 * (len(body) // 8 + 1)).from_buffer_copy(body.ljust((len(body) // 8 + 1) * 8, b"\0"))
        place._obj.value = ctypes.addressof(self.kept)
        return 0

    def FreeMibTable(self, _place):
        self.freed += 1

    def SendARP(self, to, _source, mac, _size):
        answer = self.lives.get(socket.inet_ntoa(bytes(to)))
        if not answer:
            return 67
        ctypes.memmove(mac._obj, bytes.fromhex(answer.replace(":", "")), 6)
        return 0


@pytest.fixture
def system(monkeypatch):
    def use(*a, **k):
        lib = Library(*a, **k)
        monkeypatch.setattr(windows, "library", lambda: lib)
        monkeypatch.setattr(windows, "poke", lambda *_: None)
        monkeypatch.setattr(net, "WINDOWS", True)
        return lib
    return use


def test_the_row_has_the_size_windows_uses():
    assert ctypes.sizeof(windows.Row) == 88 and windows.Row.luid.offset == 32 and windows.Row.mac.offset == 40 and windows.Row.state.offset == 76


def test_the_table(system):
    lib = system([row("192.0.2.1", A, windows.REACHABLE), row("192.0.2.2", None, windows.INCOMPLETE), row("fe80::1", B, windows.STALE, 7)])
    assert windows.table() == [("192.0.2.1", A, "12", windows.REACHABLE), ("fe80::1", B, "7", windows.STALE)] and lib.freed == 2
    system(code=1168)
    assert windows.table() == []
    system(code=5)
    with pytest.raises(OSError):
        windows.table()


def test_a_question(system):
    system(lives={"192.0.2.1": A})
    assert windows.ask("192.0.2.1", "192.0.2.9") == A and windows.ask("192.0.2.2") is None


def test_the_sweep_leaves_out_who_is_only_remembered(system, monkeypatch):
    monkeypatch.setattr(windows.time, "sleep", lambda _: None)
    system([row("192.0.2.1", A, windows.REACHABLE), row("192.0.2.2", B, windows.UNREACHABLE)], {"192.0.2.1": A, "192.0.2.2": B})
    assert windows.arp_sweep(CARD, CARD.networks[0]) == {"192.0.2.1": ([A], None), "192.0.2.9": ([OWN], 0.0)}
    system()
    assert windows.arp_sweep(CARD, CARD.networks[0]) == {}  # a VPN


def test_waits_while_windows_is_still_asking(system, monkeypatch):
    lib = system([row("192.0.2.1", A, windows.DELAY), row("192.0.2.3", B, windows.PROBE)])
    monkeypatch.setattr(windows.time, "sleep", lambda _: setattr(lib, "rows", [row("192.0.2.1", A, windows.REACHABLE), row("192.0.2.3", B, windows.UNREACHABLE)]))
    assert net.neighbours(["192.0.2.1", "192.0.2.3"]) == {"192.0.2.1": A}
    lib.rows = [row("192.0.2.1", A, windows.STALE)]
    monkeypatch.setattr(windows.time, "sleep", lambda _: None)
    assert windows.settled(["192.0.2.1"], 0.01) == {}


def test_without_the_table_the_old_way_works(system, monkeypatch):
    system(code=5)
    monkeypatch.setattr(net, "run", lambda *_: "  192.0.2.1    3c-ec-ef-00-00-01     dynamic\n")
    monkeypatch.setattr(net, "Path", lambda _: SimpleNamespace(exists=lambda: False))
    assert net.neighbours(["192.0.2.1"]) == {"192.0.2.1": A}


def test_ipv6_neighbours(system, monkeypatch):
    asked = []
    monkeypatch.setattr(net, "run", lambda argv, *_: asked.append(argv) or "")
    system([row("2001:db8::1", A, windows.STALE), row("fe80::1", A, windows.REACHABLE), row("fe80::2", B, windows.REACHABLE, 7), row("ff02::1", "33:33:00:00:00:01", windows.PERMANENT), row("192.0.2.1", A, windows.REACHABLE)])
    assert net.neighbours6(["12"]) == {A: ["2001:db8::1", "fe80::1"]} and asked[0][-1] == "ff02::1%12"


def test_cards_have_a_hardware_address(system, monkeypatch):
    system()
    monkeypatch.setattr(net, "LINUX", False)
    monkeypatch.setattr(net, "run", lambda *_: "12 192.0.2.9/28\n7 192.0.2.40/28\n1 127.0.0.1/8\n12 is 3C-EC-EF-00-00-99\n3 is \n")
    monkeypatch.setattr(net, "usable", lambda network: not network.is_loopback)  # the addresses of examples do not count as private everywhere
    assert [(c.name, c.mac) for c in net.cards()] == [("12", OWN), ("7", None)]


def listener(allowed=lambda ip: ip.startswith("192.0.2.")):
    heard = []
    ears = passive.Listener(lambda *a: heard.append(a), allowed, sniff=False)
    ears.own = ["192.0.2.9"]
    return ears, heard


def test_new_neighbours_are_noticed_and_old_ones_are_not(system):
    lib = system([row("192.0.2.1", A, windows.STALE), row("192.0.2.9", OWN, windows.REACHABLE), row("198.51.100.1", B, windows.REACHABLE)])
    ears, heard = listener()

    async def go():
        task = asyncio.create_task(ears.watch_table(0.01))
        await asyncio.sleep(0.05)
        assert heard == []
        lib.rows.append(row("192.0.2.2", B, windows.STALE))
        await asyncio.sleep(0.05)
        assert set(map(str, heard)) == {str(("arp", {"ip": "192.0.2.2", "mac": B}))}
        lib.code = 5  # a failure does not end the watch
        await asyncio.sleep(0.05)
        assert not task.done()
        task.cancel()
    asyncio.run(go())


def test_who_answers_when_the_program_starts_is_there(system):
    system([row("192.0.2.1", A, windows.REACHABLE), row("192.0.2.2", B, windows.STALE)])
    ears, heard = listener()

    async def go():
        task = asyncio.create_task(ears.watch_table(9))
        await asyncio.sleep(0.05)
        task.cancel()
    asyncio.run(go())
    assert heard == [("arp", {"ip": "192.0.2.1", "mac": A})]


def test_nobody_wanted_nothing_asked(system):
    system(code=5)
    assert windows.settled([]) == {}


def test_a_dhcp_request_names_the_device_and_asks_for_it(monkeypatch):
    ears, heard = listener()
    asked = []

    async def greet(ip):
        asked.append(ip)
    monkeypatch.setattr(ears, "greet", greet)

    async def go():
        ears.on_dhcp(dhcp(), "203.0.113.5")
        assert heard == []
        ears.on_dhcp(dhcp(), "0.0.0.0")
        await asyncio.sleep(0)
    asyncio.run(go())
    assert heard[0][0] == "dhcp" and heard[0][1]["names"] == {"dhcp": "Annas-iPhone"} and asked == ["192.0.2.77"]


@pytest.mark.parametrize("router, address", [("192.0.2.1", "192.0.2.9"), ("198.51.100.1", None), (None, None)])
def test_dhcp_is_heard_only_on_the_card_with_the_router(monkeypatch, router, address):
    ears, _ = listener()
    monkeypatch.setattr(passive, "gateway", lambda: router)
    used = []

    async def go():
        async def endpoint(_make, local_addr):
            used.append(local_addr)
            return None, None
        monkeypatch.setattr(asyncio.get_running_loop(), "create_datagram_endpoint", endpoint)
        await ears.hear_dhcp([CARD])
    asyncio.run(go())
    assert used == ([(address, 67)] if address else []) and ears.running == (["dhcp"] if address else [])


@pytest.mark.parametrize("vpn", [False, True])
def test_a_scan_on_windows(system, monkeypatch, tmp_path, vpn):
    """With hardware addresses nobody is pinged in vain. Where there are none, ping and the ports decide as before."""
    system([] if vpn else [row("192.0.2.1", A, windows.REACHABLE)], {} if vpn else {"192.0.2.1": A})
    asked = []

    async def ping_all(addresses):
        asked.extend(addresses)
        return {"192.0.2.2": 3.0} if vpn else {}

    async def knock(_addresses):
        return {}
    monkeypatch.setattr(sweep, "can_sniff", lambda: False)
    monkeypatch.setattr(sweep, "ping_all", ping_all)
    monkeypatch.setattr(sweep, "knock", knock)
    monkeypatch.setattr(net, "run", lambda *_: "")
    store = new_store(tmp_path)
    engine = Engine(store, Settings(nmap=False), OuiDatabase())
    engine.cards, engine.nets = [CARD], [CARD.networks[0].network]
    found = asyncio.run(engine.sweep())
    assert {f["ip"]: f["mac"] for f in found} == ({"192.0.2.2": None} if vpn else {"192.0.2.1": A, "192.0.2.9": OWN})
    assert len(asked) == (14 if vpn else 2)
    store.merge(found, False, True)
    assert set(by_ip(store)) == {f["ip"] for f in found}


def test_the_installer_opens_the_firewall_only_after_the_program_runs():
    script = Path(__file__).resolve().parent.parent / "install.ps1"
    if not script.is_file():
        pytest.skip("the installer is not here")
    text = script.read_text(encoding="utf-8")
    assert text.index("did not start within a minute") < text.index("New-NetFirewallRule") and text.count("New-NetFirewallRule @rule") == 1 and text.count("DisplayName = ") == 2
    assert re.search(r'Profile = "Private", "Domain"', text) and "Program = $program" in text
