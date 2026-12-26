"""SNMP v2c and v3: switches, access points and routers tell what hangs on which port, who their neighbours are and how much they carry.

Standard tables only, so it works across makers: IF-MIB, BRIDGE-MIB, Q-BRIDGE-MIB, LLDP-MIB, IP-MIB, and CISCO-CDP-MIB where it exists.
"""
import re
import socket
from dataclasses import dataclass

from ..classifier import normalize_mac

SYS = {"sys_descr": "1.3.6.1.2.1.1.1.0", "sys_name": "1.3.6.1.2.1.1.5.0", "services": "1.3.6.1.2.1.1.7.0", "forwarding": "1.3.6.1.2.1.4.1.0"}
IF_NAME, IF_DESCR, IF_STATUS, IF_SPEED = "1.3.6.1.2.1.31.1.1.1.1", "1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.2.2.1.8", "1.3.6.1.2.1.31.1.1.1.15"
IF_IN, IF_OUT, IF_IN32, IF_OUT32 = "1.3.6.1.2.1.31.1.1.1.6", "1.3.6.1.2.1.31.1.1.1.10", "1.3.6.1.2.1.2.2.1.10", "1.3.6.1.2.1.2.2.1.16"
BRIDGE_PORT, FDB, QFDB = "1.3.6.1.2.1.17.1.4.1.2", "1.3.6.1.2.1.17.4.3.1.2", "1.3.6.1.2.1.17.7.1.2.2.1.2"
ARP, LLDP_REMOTE, LLDP_LOCAL, CDP = "1.3.6.1.2.1.4.22.1.2", "1.0.8802.1.1.2.1.4.1.1", "1.0.8802.1.1.2.1.3.7.1", "1.3.6.1.4.1.9.9.23.1.2.1.1"
MOST = 20000  # rows of one table


@dataclass(frozen=True)
class Access:
    """Either a community (v2c) or a user (v3)."""
    community: str = ""
    user: str = ""
    auth: str = ""
    auth_key: str = ""
    priv: str = ""
    priv_key: str = ""

    def __repr__(self):  # never in a log
        return f"Access({'v3' if self.user else 'v2c'})"


class Session:
    """A thin layer over pysnmp: get and walk with plain Python values."""

    def __init__(self, access):
        from pysnmp.hlapi.v3arch import asyncio as h
        self.h, self.engine = h, h.SnmpEngine()
        if access.user:
            auth = {"": h.usmNoAuthProtocol, "MD5": h.usmHMACMD5AuthProtocol, "SHA": h.usmHMACSHAAuthProtocol, "SHA256": h.usmHMAC192SHA256AuthProtocol, "SHA512": h.usmHMAC384SHA512AuthProtocol}
            priv = {"": h.usmNoPrivProtocol, "DES": h.usmDESPrivProtocol, "AES": h.usmAesCfb128Protocol, "AES256": h.usmAesCfb256Protocol}
            if access.auth.upper() not in auth or access.priv.upper() not in priv:
                raise ValueError("SNMP v3: use MD5, SHA, SHA256 or SHA512 and DES, AES or AES256")
            self.data = h.UsmUserData(access.user, access.auth_key or None, access.priv_key or None, authProtocol=auth[access.auth.upper()], privProtocol=priv[access.priv.upper()])
        else:
            self.data = h.CommunityData(access.community, mpModel=1)

    async def target(self, ip, port=161):
        return await self.h.UdpTransportTarget.create((ip, port), timeout=2, retries=1)

    @staticmethod
    def plain(value):
        name = type(value).__name__
        if name in ("OctetString", "DisplayString", "Opaque"):
            return bytes(value)
        if name == "IpAddress":
            return socket.inet_ntoa(bytes(value))
        try:
            return int(value)
        except (ValueError, TypeError):
            return str(value)

    async def get(self, target, oids):
        error, status, _, rows = await self.h.get_cmd(self.engine, self.data, target, self.h.ContextData(), *(self.h.ObjectType(self.h.ObjectIdentity(o)) for o in oids), lookupMib=False)
        if error or status:
            return None
        return [None if type(v).__name__ in ("NoSuchObject", "NoSuchInstance", "EndOfMibView") else self.plain(v) for _, v in rows]

    async def walk(self, target, root):
        """{rest of the OID: value}"""
        found = {}
        async for error, status, _, rows in self.h.bulk_walk_cmd(self.engine, self.data, target, self.h.ContextData(), 0, 25, self.h.ObjectType(self.h.ObjectIdentity(root)), lexicographicMode=False, lookupMib=False):
            if error or status:
                break
            for oid, value in rows:
                oid = str(oid)
                if oid.startswith(root + "."):
                    found[oid[len(root) + 1:]] = self.plain(value)
            if len(found) >= MOST:
                break
        return found

    def close(self):
        self.engine.close_dispatcher()


def text(value):
    return value.decode("utf-8", "replace").strip("\0 ") if isinstance(value, bytes) else str(value or "")


def mac_of(value):
    return normalize_mac(value.hex()) if isinstance(value, bytes) and len(value) == 6 else None


def mac_from_oid(parts):
    return normalize_mac("".join(f"{int(p) & 255:02x}" for p in parts))


def shape(raw):
    """Turns the walked tables of one device into: {sys, role, ports, seen: {mac: port}, neighbours, arp}. Pure, so that it can be tested without a switch."""
    names = {i: text(v) for i, v in raw.get("if_descr", {}).items()} | {i: text(v) for i, v in raw.get("if_name", {}).items() if text(v)}
    to_if = {port: str(index) for port, index in raw.get("bridge_port", {}).items()}
    seen = {}
    for rest, port in raw.get("qfdb", {}).items():
        parts = rest.split(".")
        if len(parts) >= 7 and port:
            seen[mac_from_oid(parts[-6:])] = str(port)
    for rest, port in raw.get("fdb", {}).items():
        if len(rest.split(".")) == 6 and port:
            seen.setdefault(mac_from_oid(rest.split(".")), str(port))
    seen = {mac: names.get(to_if.get(port, port), f"port {port}") for mac, port in seen.items() if mac}
    neighbours = {}
    for rest, value in raw.get("lldp", {}).items():  # column.time.local port.index
        parts = rest.split(".")
        if len(parts) == 4:
            entry = neighbours.setdefault(".".join(parts[1:]), {"port": parts[2]})
            entry[{"4": "chassis_type", "5": "chassis", "7": "remote_port", "8": "remote_port_name", "9": "name", "10": "descr"}.get(parts[0], "other")] = value
    result = []
    ports_of_lldp, local = raw.get("lldp_local", {}), {}  # 2: kind of the id, 3: id, 4: description
    for rest, value in ports_of_lldp.items():
        column, _, number = rest.partition(".")
        if column == "3":
            readable = ports_of_lldp.get(f"2.{number}", 5) in (1, 5, 7)  # alias, interface name, local; the others are addresses in bytes
            local[number] = text(value) if readable else text(ports_of_lldp.get(f"4.{number}"))
    for entry in neighbours.values():
        result.append({"port": local.get(entry["port"]) or names.get(to_if.get(entry["port"], entry["port"]), f"port {entry['port']}"), "mac": mac_of(entry.get("chassis")) if entry.get("chassis_type") == 4 else None,
                       "name": text(entry.get("name")), "remote_port": text(entry.get("remote_port_name") or "")})
    cisco = {}
    for rest, value in raw.get("cdp", {}).items():  # column.interface.index
        parts = rest.split(".")
        if len(parts) == 3:
            cisco.setdefault((parts[1], parts[2]), {})[parts[0]] = value
    for (index, _), entry in cisco.items():
        address = entry.get("4")
        result.append({"port": names.get(index, f"port {index}"), "mac": None, "name": text(entry.get("6")).split(".")[0], "remote_port": text(entry.get("7")),
                       "ip": socket.inet_ntoa(address) if isinstance(address, bytes) and len(address) == 4 else None})
    ports = []
    for index, name in names.items():
        rx, tx = raw.get("if_in", {}).get(index, raw.get("if_in32", {}).get(index)), raw.get("if_out", {}).get(index, raw.get("if_out32", {}).get(index))
        if isinstance(rx, int) and isinstance(tx, int) and not re.match(r"lo\d*$|null|vlan-?1$", name, re.I):
            speed = raw.get("if_speed", {}).get(index)
            ports.append((name, rx * 8, tx * 8, speed * 1e6 if isinstance(speed, int) and speed else None, raw.get("if_status", {}).get(index) == 1))
    arp = {}
    for rest, value in raw.get("arp", {}).items():  # interface.a.b.c.d
        if mac_of(value):
            arp[".".join(rest.split(".")[-4:])] = mac_of(value)
    descr, services = text(raw.get("sys_descr")), raw.get("services") or 0
    wireless = re.search(r"access point|\b(uap|u6|u7|eap\d|aironet)|wi-?fi|wireless", descr, re.I)
    role = "ap" if wireless else "switch" if len(seen) > 0 and raw.get("forwarding") != 1 else "router" if raw.get("forwarding") == 1 and arp and not (services & 64 and not seen) else ""
    return {"name": text(raw.get("sys_name")).split(".")[0], "descr": descr, "role": role, "ports": ports, "seen": seen, "neighbours": result, "arp": arp}


async def read(ip, access, port=161, everything=True):
    """Everything one device has to tell, or None if it does not speak SNMP with us. `everything=False`: only the counters."""
    session = Session(access)
    try:
        target = await session.target(ip, port)
        head = await session.get(target, list(SYS.values()))
        if head is None:
            return None
        raw = dict(zip(SYS, head))
        tables = {"if_name": IF_NAME, "if_descr": IF_DESCR, "if_status": IF_STATUS, "if_speed": IF_SPEED, "if_in": IF_IN, "if_out": IF_OUT}
        if everything:
            tables |= {"bridge_port": BRIDGE_PORT, "fdb": FDB, "qfdb": QFDB, "arp": ARP, "lldp": LLDP_REMOTE, "lldp_local": LLDP_LOCAL, "cdp": CDP}
        for name, root in tables.items():
            raw[name] = await session.walk(target, root)
        if not raw["if_in"]:  # old devices only have the short counters
            raw["if_in32"], raw["if_out32"] = await session.walk(target, IF_IN32), await session.walk(target, IF_OUT32)
        return shape(raw)
    finally:
        session.close()
