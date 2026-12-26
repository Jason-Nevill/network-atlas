"""What the program remembers: merges findings into devices, keeps their identity, judges their state."""
import ipaddress
import json
import re
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path

from sqlalchemy import Integer, and_, cast, delete, func, or_, select, update

from . import rules
from .classifier import DeviceClassifier, Host, normalize_mac
from .db import Address, Device, Event, Fact, Interface, Port, Sample, Scan, Traffic, connect

FAILS_UNTIL_DOWN = 3
KEEP_DAYS = 30
NAME_ORDER = ("file", "guest", "dhcp", "leases", "controller", "snmp", "mdns", "netbios", "upnp", "dns", "page")


def clean(text, limit=80):
    """Text from the network, without control characters and of a sane length."""
    return re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]+", " ", str(text or "")).strip()[:limit]


# A web page is often called after the program and not after the device.
EMPTY_TITLE = re.compile(r"\W*(loading|login|log in|sign in|welcome|home|index|dashboard|untitled|document|error|not found|forbidden|unauthorized|bad request|redirect|moved|\d{3}\b|it works|default page|apache2|test page|web ?ui|admin)\b.*", re.I | re.S)


def title_name(title):
    if EMPTY_TITLE.fullmatch(title):
        return ""
    return re.sub(r"\s+[-|\u2013:]\s+(proxmox (virtual environment|backup server|mail gateway)|log ?in|sign in|dashboard|home)$", "", title, flags=re.I).strip()


def found_name(device):
    names = dict(device.names or {})
    names["page"] = title_name(names.get("page", ""))
    return next((names[source] for source in NAME_ORDER if names.get(source)), "")


def shown_name(device):
    return device.label or found_name(device) or " ".join(filter(None, (device.brand, device.model))) or device.ip or device.mac or "unnamed"


def home_address(ip):
    """The address in its normal form if it is a private IPv4 address of a device, else None. Guests and controllers can report anything, and whatever is stored here is later pinged and scanned."""
    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    return str(address) if address.version == 4 and address.is_private and not (address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast) else None


def is_v1(path):
    """Is this the database of version 1? Its samples name the device in another column."""
    try:
        with closing(sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True)) as db:
            return "device" in {c[1] for c in db.execute("PRAGMA table_info(samples)")}
    except sqlite3.Error:
        return False


class Store:
    def __init__(self, path, oui, clock=time.time, tell=None):
        self.engine, self.session = connect(path)
        self.classifier = DeviceClassifier(oui)
        self.clock = clock
        self.tell = tell or (lambda topic, title, text: None)
        self.lock = threading.RLock()  # one writer at a time; readers are not held up

    # ---------------------------------------------------------------- small helpers

    def fact(self, name, value=None):
        with self.lock, self.session.begin() as db:
            if value is None:
                db.execute(delete(Fact).where(Fact.name == name))
            else:
                db.merge(Fact(name=name, value=str(value)))

    def facts_now(self):
        with self.session() as db:
            return dict(db.execute(select(Fact.name, Fact.value)).all())

    def note(self, db, device, level, text):
        db.add(Event(at=self.clock(), device_id=device and device.id, level=level, text=clean(text, 300)))

    def judge(self, db, device, gateway=None):
        """Runs the classifier over everything that is known about the device."""
        if gateway is None:
            row = db.get(Fact, "gateway")
            gateway = row.value if row else ""
        ports = {p.number: " ".join(filter(None, (p.service, p.product))) for p in db.scalars(select(Port).where(Port.device_id == device.id))}
        result = self.classifier.classify(Host(mac=device.mac, names=device.names or {}, services=tuple(device.services or ()), ports=ports, os=device.os_guess or "", facts=device.facts or {},
                                               gateway=bool(gateway) and device.ip == gateway, guest=device.guest_type, role=device.role, kind=device.user_kind or ""))
        device.is_randomized_mac, device.vendor, device.category, device.kind = result.is_randomized_mac, result.vendor[:120], result.category, result.kind
        device.brand, device.model, device.os, device.confidence, device.reason, device.evidence = result.brand, result.model, result.os, result.confidence, result.reason[:1000], result.evidence

    def address(self, db, device, ip, mac, now):
        row = db.get(Address, (device.id, ip, mac or ""))
        if row:
            row.last_seen = now
        else:
            db.add(Address(device_id=device.id, ip=ip, mac=mac or "", version=ipaddress.ip_address(ip).version, first_seen=now, last_seen=now))

    # ---------------------------------------------------------------- findings

    def merge(self, found, first=False, whole=False):
        """Takes over what a scan or a listener found. `found`: dicts with ip and, if known, mac, network, ms, names, ports, services, facts, os, ipv6.

        A device keeps its identity when its IP address changes, as long as its hardware address is known. `whole`: this was a full look at the networks.
        Returns the ids of new devices and of those that look different than before.
        """
        now, new, changed, back = self.clock(), [], [], []
        with self.lock, self.session.begin() as db:
            first = first or not db.scalar(select(func.count(Device.id)))
            gateway = db.get(Fact, "gateway")
            gateway = gateway.value if gateway else ""
            for item in found:
                item = {**item, "mac": normalize_mac(item.get("mac"))}
                ip, mac = item["ip"], item["mac"]
                row = None
                if mac:
                    same = db.scalars(select(Device).where(Device.mac == mac).order_by(Device.id)).all()
                    row = next((d for d in same if d.ip == ip), None) or next(iter(same), None)
                    # One hardware address on several IP addresses is one computer with several addresses, or a router: keep them apart.
                    if row and row.ip and row.ip != ip and any(o is not item and normalize_mac(o.get("mac")) == mac and o["ip"] == row.ip for o in found):
                        row = None
                holder = db.scalar(select(Device).where(Device.ip == ip))
                also = [m for m in map(normalize_mac, item.get("also", ())) if m]
                if holder and holder.mac and holder.mac in also:  # several cards answer for this address: stay with the one we know
                    also, mac, row = [m for m in (mac, *also) if m != holder.mac], holder.mac, holder
                if not row and holder and (not holder.mac or not mac or holder.mac == mac):
                    row = holder
                if holder and holder is not row:  # somebody else has this address now
                    holder.ip, holder.status, holder.changed = None, "down", now
                    db.flush()
                if row is None:
                    row = Device(ip=ip, mac=mac, network=item.get("network"), first_seen=now, last_seen=now, changed=now, since=now, status="up", known=first, names={}, services=[], facts={}, evidence=[],
                                 vendor="", category=rules.UNKNOWN, kind="generic", guest_type="", role="", os_guess="", fails=0)
                    db.add(row)
                    db.flush()
                    new.append(row)
                else:
                    if row.ip and row.ip != ip:
                        self.note(db, row, "info", f"moved from {row.ip} to {ip}")
                    row.ip, row.mac, row.network = ip, mac or row.mac, item.get("network") or row.network
                    # It answered. A warning stays: a scan does not say that the missing service is back.
                    row.last_seen = now
                    if row.status in ("down", "off"):
                        if row.status == "down" and not row.hidden:
                            self.note(db, row, "good", "is back")
                            back.append(row)
                        row.status, row.fails, row.changed, row.since = "up", 0, now, now
                if item.get("ms") is not None:
                    row.ms = item["ms"]
                self.address(db, row, ip, mac, now)
                for other in also:
                    self.also_answers(db, row, other, quiet=first)
                for v6 in item.get("ipv6", ()):
                    self.address(db, row, v6, mac, now)
                if self.enrich(db, row, item, now, quiet=row in new) or row in new:
                    changed.append(row)
                self.judge(db, row, gateway)
            if new and not first:
                for row in new:
                    self.note(db, row, "new", "new device on the network" + (", with a random hardware address" if row.is_randomized_mac else ""))
            if whole:
                db.merge(Fact(name="scanned", value=str(now)))
            fresh = [f"{shown_name(d)} ({d.ip}, {d.mac or 'hardware address not visible'}{', random' if d.is_randomized_mac else ''}, {d.category})" for d in new]
            returned = [(d.critical, f"{shown_name(d)} ({d.ip}) is back") for d in back]
            ids = [d.id for d in new], [d.id for d in changed]
        if fresh and not first:
            self.tell("new", f"{len(fresh)} new on the network", "\n".join(fresh[:10]) + (f"\nand {len(fresh) - 10} more" if len(fresh) > 10 else ""))
        self.tell_states(returned)
        return ids

    def also_answers(self, db, row, mac, quiet=False):
        """Two hardware addresses for one IP address. Harmless with two network cards, but also what an address conflict or a man in the middle looks like. Said once."""
        known = [m for m in (row.facts or {}).get("also_mac", "").split(" ") if m]
        if mac == row.mac or mac in known or len(known) >= 8:
            return
        row.facts = {**(row.facts or {}), "also_mac": " ".join([*known, mac])}
        if not quiet:
            owner = db.scalar(select(Device).where(Device.mac == mac, Device.id != row.id).limit(1))
            text = f"{row.ip} is also answered by {mac}" + (f" ({shown_name(owner)})" if owner else "") + ": a second network card, an address conflict or ARP spoofing"
            self.note(db, row, "warn", text)
            self.tell("critical" if row.critical else "new", "Two hardware addresses for one address", f"{shown_name(row)}: {text}")

    def claimed(self, ip, mac):
        """Somebody was heard with `mac` at `ip`. True when another device that is there right now holds this address."""
        with self.lock, self.session.begin() as db:
            holder = db.scalar(select(Device).where(Device.ip == ip))
            if not holder or not holder.mac or holder.mac == mac or holder.status in ("down", "off") or (holder.last_seen or 0) < self.clock() - 300:
                return False
            self.also_answers(db, holder, mac)
            return True

    def enrich(self, db, row, item, now, quiet=False):
        """Adds names, services, facts and ports. Returns whether the open ports changed."""
        names = {k: clean(v, 60) for k, v in (item.get("names") or {}).items() if clean(v, 60)}
        if names:
            row.names = {**(row.names or {}), **names}
        if item.get("services"):
            row.services = sorted({*(row.services or ()), *(clean(s, 60) for s in item["services"])})[:60]
        if item.get("facts"):
            row.facts = {**(row.facts or {}), **{k: clean(v, 200) for k, v in item["facts"].items() if clean(v, 200)}}
        if item.get("os"):
            row.os_guess = clean(item["os"], 120)
        if item.get("role"):
            row.role = item["role"]
        if "ports" not in item:
            return False
        have = {p.number: p for p in db.scalars(select(Port).where(Port.device_id == row.id))}
        added = []
        for number, info in item["ports"].items():
            number = int(number)
            service, product = info if isinstance(info, (tuple, list)) else (info, "")
            port = have.get(number)
            if port:
                port.last_seen = now
                port.service, port.product = clean(service, 40) or port.service, clean(product, 120) or port.product
            else:
                # A port that is silent now stays known: that it is missing is what the watch must report.
                db.add(Port(device_id=row.id, number=number, service=clean(service, 40), product=clean(product, 120), first_seen=now, last_seen=now))
                added.append(number)
                if not quiet and row.fingerprinted:
                    self.note(db, row, "info", f"new open port {number}" + (f" ({clean(service, 40)})" if service else ""))
        db.flush()
        return bool(added)

    def due_for_nmap(self, max_age, limit=None):
        """New or changed devices, and those that were last looked at long ago: [(id, ip, known ports)]."""
        now = self.clock()
        with self.session() as db:
            result = []
            for row in db.scalars(select(Device).where(Device.ip.is_not(None), Device.hidden.is_(False), Device.status.in_(("up", "warn"))).order_by(Device.fingerprinted.is_not(None), Device.id)):
                ports = sorted(db.scalars(select(Port.number).where(Port.device_id == row.id)))
                if row.fingerprinted is None or now - row.fingerprinted > max_age or row.fingerprint != self.looks(row, ports):
                    result.append((row.id, row.ip, ports))
            return result[:limit]

    @staticmethod
    def looks(row, ports):
        return f"{row.mac}|{','.join(map(str, ports))}"[:400]

    def fingerprinted(self, device_id, ip, result):
        """The result of nmap for one device. `result` is None when it did not answer nmap."""
        now = self.clock()
        with self.lock, self.session.begin() as db:
            row = db.get(Device, device_id)
            if not row or row.ip != ip:  # moved in the meantime: this says nothing about it
                return
            if result:
                self.enrich(db, row, result, now, quiet=True)
                self.judge(db, row)
            row.fingerprinted = now
            row.fingerprint = self.looks(row, sorted(db.scalars(select(Port.number).where(Port.device_id == row.id))))

    def hear(self, mac=None, ip=None, **heard):
        """Something a device said by itself (DHCP, mDNS, UPnP...). Only adds to devices that are known. Returns whether it was one."""
        mac = normalize_mac(mac)
        with self.lock, self.session.begin() as db:
            row = db.scalar(select(Device).where(Device.mac == mac).order_by(Device.id)) if mac else None
            row = row or (db.scalar(select(Device).where(Device.ip == ip)) if ip else None)
            if not row or (mac and row.mac and row.mac != mac):
                return False
            before = (row.names, row.services, row.facts)
            self.enrich(db, row, heard, self.clock())
            if before != (row.names, row.services, row.facts):
                self.judge(db, row)
            return True

    def rejudge(self):
        """After a new list of makers or a new gateway."""
        with self.lock, self.session.begin() as db:
            for row in db.scalars(select(Device)):
                self.judge(db, row)

    # ---------------------------------------------------------------- guests of a hypervisor

    def guests(self, source, guests):
        """Places virtual machines and containers under their host. `guests` is everything that exists there now."""
        now = self.clock()
        with self.lock, self.session.begin() as db:
            guests = [{**g, "ips": ips, "ip": next(iter(ips), None)} for g in guests for ips in [list(filter(None, map(home_address, g.get("ips") or [g.get("ip")])))]]
            here = {g["key"] for g in guests}
            for row in db.scalars(select(Device).where(Device.guest_key.startswith(source + "/", autoescape=True))).all():
                if row.guest_key not in here:
                    self.forget(db, row)  # deleted; whoever uses its address later is found as a new device
            db.flush()
            for g in guests:
                host = db.scalar(select(Device).where(Device.ip == g["node_ip"])) if g.get("node_ip") else None
                row = db.scalar(select(Device).where(Device.guest_key == g["key"]))
                macs, address = [normalize_mac(m) for m in g.get("macs", [])], g.get("ip")
                holder = db.scalar(select(Device).where(Device.ip == address)) if address else None
                # Behind a router a hardware address is never seen. Then the guest's own word counts, which the hypervisor asked for a moment ago, unless the
                # guest is known already and the device has been at that address without a break since before the guest started: then it cannot be the guest.
                before = holder and row and holder is not row and not holder.mac and holder.status != "down" and (holder.since or 0) < g.get("started", 0)
                if holder and (before or (holder.mac and macs and holder.mac not in macs) or holder.guest_key not in (None, g["key"])):
                    holder = address = None  # another device or another guest answers there
                seen = None
                if not holder and g["running"] and macs:  # a virtual machine often does not tell its address, but its hardware address gives it away
                    holder = seen = db.scalar(select(Device).where(Device.mac.in_(macs), Device.ip.is_not(None), or_(Device.guest_key.is_(None), Device.guest_key == g["key"])).limit(1))
                if row and holder and holder is not row:
                    # The same guest, first known without its address. What the user set stays.
                    holder.label, holder.user_kind = holder.label or row.label, holder.user_kind or row.user_kind
                    holder.hidden, holder.known, holder.critical = holder.hidden or row.hidden, holder.known or row.known, holder.critical or row.critical
                    self.forget(db, row, holder)
                    db.flush()
                row = holder or row
                if not row:
                    row = Device(first_seen=now, last_seen=now, changed=now, since=now, status="up", names={}, services=[], facts={}, evidence=[], known=True, fails=0, vendor="", os_guess="", role="")
                    db.add(row)
                ip = row.ip or address
                if ip and g.get("ip") and ip not in (g.get("ips") or [g["ip"]]) and address:  # it has another address now, and nobody else is there
                    ip = address
                    self.note(db, row, "info", f"moved from {row.ip} to {g['ip']}")
                row.guest_key, row.guest_type, row.names, row.ip = g["key"], g["kind"], {**(row.names or {}), "guest": clean(g["name"], 60)}, ip
                row.mac = row.mac or next(iter(macs), None)
                if row.parent_by != "user" and host and host is not row:
                    row.parent_id, row.parent_by, row.parent_port = host.id, "guest", ""
                if not g["running"]:  # its address may belong to somebody else by now
                    row.status, row.ip, row.fails, row.ms = "off", None, 0, None
                elif not ip or row.status == "off":
                    row.status = "up"
                db.flush()
                self.judge(db, row)
                if g["running"] and g.get("rx") is not None and g.get("tx") is not None:
                    self.count(db, row, "guest", "all cards", g["rx"] * 8, g["tx"] * 8, now)

    def forget(self, db, device, heir=None):
        db.execute(update(Device).where(Device.parent_id == device.id).values(parent_id=heir and heir.id))
        db.delete(device)

    # ---------------------------------------------------------------- where devices are connected

    def place(self, links):
        """links: [(mac or None, ip or None, parent device id, port, source)]. What the user or the hypervisor said is not touched."""
        with self.lock, self.session.begin() as db:
            for mac, ip, parent, port, source in links:
                mac = normalize_mac(mac)
                rows = db.scalars(select(Device).where(Device.mac == mac)).all() if mac else db.scalars(select(Device).where(Device.ip == ip)).all()
                for row in rows:
                    if row.id == parent or row.parent_by in ("user", "guest") or self.circle(db, row.id, parent):
                        continue
                    row.parent_id, row.parent_by, row.parent_port = parent, source, clean(port, 60)

    @staticmethod
    def circle(db, device, parent):
        seen = {device}
        while parent is not None:
            if parent in seen:
                return True
            seen.add(parent)
            parent = db.scalar(select(Device.parent_id).where(Device.id == parent))
        return False

    # ---------------------------------------------------------------- traffic

    def count(self, db, device, source, name, rx, tx, now, speed=None, up=True):
        """Counters in bits. The rate comes from the difference to the last reading; after a restart of the device there is none."""
        row = db.scalar(select(Interface).where(Interface.device_id == device.id, Interface.source == source, Interface.name == clean(name, 60)))
        if not row:
            row = Interface(device_id=device.id, source=source, name=clean(name, 60))
            db.add(row)
        row.speed, row.up = speed, up
        if row.counted and now > row.counted and rx >= row.rx_count and tx >= row.tx_count:
            row.rx, row.tx = (rx - row.rx_count) / (now - row.counted), (tx - row.tx_count) / (now - row.counted)
            db.flush()
            db.add(Traffic(interface_id=row.id, at=now, rx=row.rx, tx=row.tx))
        else:
            row.rx = row.tx = None
        row.rx_count, row.tx_count, row.counted = rx, tx, now

    def guest_counters(self, readings):
        """readings: [(guest key, rx bytes, tx bytes)]"""
        now = self.clock()
        with self.lock, self.session.begin() as db:
            for key, rx, tx in readings:
                device = db.scalar(select(Device).where(Device.guest_key == key))
                if device:
                    self.count(db, device, "guest", "all cards", rx * 8, tx * 8, now)

    def knows(self, mac):
        with self.session() as db:
            return db.scalar(select(Device.id).where(Device.mac == mac).limit(1)) is not None

    def network_gear(self, wanted=()):
        """Devices to ask by SNMP: the named ones, or without names the network equipment that the user knows. [(id, ip)]
        Never a device that has just joined: it would only have to call itself a switch to be sent the community."""
        with self.session() as db:
            return [tuple(r) for r in db.execute(select(Device.id, Device.ip).where(Device.ip.is_not(None), Device.status != "off", Device.ip.in_(wanted) if wanted else and_(Device.known, Device.category.in_((rules.ROUTER, rules.SWITCH, rules.AP)))))]

    def outline(self):
        with self.session() as db:
            return [{"id": d.id, "mac": d.mac, "ip": d.ip, "name": found_name(d)} for d in db.scalars(select(Device))]

    def counters(self, device_id, source, readings):
        """readings: [(name, rx bits, tx bits, speed, up)]"""
        now = self.clock()
        with self.lock, self.session.begin() as db:
            device = db.get(Device, device_id)
            for name, rx, tx, speed, up in readings if device else ():
                self.count(db, device, source, name, rx, tx, now, speed, up)

    # ---------------------------------------------------------------- watching

    def to_watch(self):
        with self.session() as db:
            rows = db.scalars(select(Device).where(Device.ip.is_not(None), Device.hidden.is_(False))).all()
            ports = {}
            for device_id, number in db.execute(select(Port.device_id, Port.number)):
                ports.setdefault(device_id, []).append(number)
            return [{"id": d.id, "ip": d.ip, "ports": ports.get(d.id, [])} for d in rows]

    def record(self, checked, results):
        """results: for each checked device (milliseconds or None, silent ports). Down after three rounds without an answer."""
        now, messages = self.clock(), []
        # When nothing at all answers, this computer has lost its network. That is one problem, not one for each device.
        if len(checked) > 1 and all(ms is None for ms, _ in results):
            self.fact("blind", now)
            return []
        with self.lock, self.session.begin() as db:
            db.execute(delete(Fact).where(Fact.name == "blind"))
            for item, (ms, silent) in zip(checked, results):
                # The checks took a while. A scan or the user may have changed the device since: then this result says nothing about it.
                row = db.get(Device, item["id"])
                if not row or row.hidden or row.ip != item["ip"]:
                    continue
                names = dict(db.execute(select(Port.number, Port.service).where(Port.device_id == row.id)).all())
                silent = [p for p in silent if p in names]
                fails = 0 if ms is not None and not silent else row.fails + 1
                status = "up" if fails == 0 else row.status if fails < FAILS_UNTIL_DOWN else "down" if ms is None else "warn"
                if status != row.status:
                    text = {"up": "is back", "down": "does not answer", "warn": "answers, but not on " + ", ".join(f"{names[p] or 'port'} ({p})" for p in silent[:5])}[status]
                    self.note(db, row, {"up": "good", "down": "bad", "warn": "warn"}[status], text)
                    messages.append((row.critical, f"{shown_name(row)} ({row.ip}) {text}"))
                    if row.status == "down":
                        row.since = now
                    row.changed = now
                row.status, row.fails, row.ms = status, fails, ms
                if ms is not None:
                    row.last_seen = now
                db.add(Sample(device_id=row.id, at=now, up=ms is not None, ms=ms))
            old = now - KEEP_DAYS * 86400
            for table in (Sample, Event, Traffic):
                db.execute(delete(table).where(table.at < old))
            db.execute(delete(Scan).where(Scan.started < old))
            db.merge(Fact(name="watched", value=str(now)))
        self.tell_states(messages)
        return [text for _, text in messages]

    def tell_states(self, messages):
        """messages: [(is it on the watchlist, text)]"""
        for critical, title in ((True, "Watchlist"), (False, "Changes")):
            texts = [t for c, t in messages if bool(c) is critical]
            if texts:
                self.tell("critical" if critical else "state", title, "\n".join(texts[:10]) + (f"\nand {len(texts) - 10} more" if len(texts) > 10 else ""))

    # ---------------------------------------------------------------- the user

    def edit(self, device_id, change):
        """What the user says wins over what a scan finds."""
        with self.lock, self.session.begin() as db:
            row = db.get(Device, device_id)
            if not row:
                raise KeyError(device_id)
            if "label" in change:
                row.label = clean(change["label"], 60) or None
            if "notes" in change:
                row.notes = clean(change["notes"], 500)
            if "kind" in change:
                if change["kind"] is not None and change["kind"] not in rules.KIND_CATEGORY:
                    raise ValueError("unknown kind")
                row.user_kind = change["kind"]
            for flag in ("known", "critical", "hidden"):
                if flag in change:
                    setattr(row, flag, bool(change[flag]))
            if "forget_port" in change:  # a service that was removed on purpose; a scan finds it again if it is still there
                port = db.get(Port, (device_id, change["forget_port"]))
                if not port:
                    raise ValueError("no such port")
                db.delete(port)
            if "parent" in change:
                parent = change["parent"]
                if parent is not None and not db.get(Device, parent):
                    raise ValueError("unknown parent")
                if self.circle(db, device_id, parent):
                    raise ValueError("a device cannot be below itself")
                row.parent_id, row.parent_by, row.parent_port = parent, "user", ""
            db.flush()
            self.judge(db, row)

    def remove(self, device_id):
        with self.lock, self.session.begin() as db:
            row = db.get(Device, device_id)
            if not row:
                raise KeyError(device_id)
            self.forget(db, row)

    def know_all(self):
        with self.lock, self.session.begin() as db:
            return db.execute(update(Device).where(Device.known.is_(False)).values(known=True)).rowcount

    # ---------------------------------------------------------------- the scans themselves

    def begin_scan(self, trigger):
        with self.lock, self.session.begin() as db:
            scan = Scan(started=self.clock(), trigger=trigger, problems=[])
            db.add(scan)
            db.flush()
            return scan.id

    def end_scan(self, scan_id, found, new, problems):
        with self.lock, self.session.begin() as db:
            scan = db.get(Scan, scan_id)
            scan.finished, scan.found, scan.new, scan.problems = self.clock(), found, new, [clean(p, 200) for p in problems][:20]

    # ---------------------------------------------------------------- for the page

    def picture(self):
        now = self.clock()
        with self.session() as db:
            facts = dict(db.execute(select(Fact.name, Fact.value)).all())
            slot = cast((now - Sample.at) / 1800, Integer)
            history = {}
            for device, n, up, ms in db.execute(select(Sample.device_id, slot, func.avg(Sample.up), func.avg(Sample.ms)).where(Sample.at > now - 86400).group_by(Sample.device_id, slot)):
                if 0 <= n < 48:
                    history.setdefault(device, {})[n] = [round(float(up), 3), ms and round(ms, 1)]
            uptime = dict(db.execute(select(Sample.device_id, func.avg(Sample.up)).where(Sample.at > now - 7 * 86400).group_by(Sample.device_id)).all())
            fresh = set(db.scalars(select(Event.device_id).where(Event.level == "new", Event.at > now - 86400)))
            ports, addresses, cards = {}, {}, {}
            for p in db.scalars(select(Port).order_by(Port.number)):
                ports.setdefault(p.device_id, []).append({"port": p.number, "service": p.service, "product": p.product})
            for a in db.scalars(select(Address).order_by(Address.last_seen.desc())):
                addresses.setdefault(a.device_id, []).append({"ip": a.ip, "mac": a.mac, "version": a.version, "first_seen": a.first_seen, "last_seen": a.last_seen})
            for i in db.scalars(select(Interface).order_by(Interface.id)):
                cards.setdefault(i.device_id, []).append({"id": i.id, "source": i.source, "name": i.name, "speed": i.speed, "up": i.up, "rx": i.rx, "tx": i.tx})
            devices = []
            for d in db.scalars(select(Device).order_by(Device.id)):
                past = history.get(d.id, {})
                devices.append({
                    "id": d.id, "name": shown_name(d), "label": d.label, "names": d.names or {}, "ip": d.ip, "mac": d.mac, "is_randomized_mac": d.is_randomized_mac, "vendor": d.vendor, "network": d.network,
                    "addresses": addresses.get(d.id, [])[:20], "category": d.category, "kind": d.kind, "user_kind": d.user_kind, "brand": d.brand, "model": d.model, "os": d.os, "confidence": d.confidence, "reason": d.reason,
                    "evidence": d.evidence or [], "services": d.services or [], "ports": ports.get(d.id, []), "notes": d.notes, "known": d.known, "critical": d.critical, "hidden": d.hidden, "parent": d.parent_id,
                    "parent_by": d.parent_by, "parent_port": d.parent_port, "guest": d.guest_type, "status": d.status, "ms": d.ms, "new": d.id in fresh or not d.known, "first_seen": d.first_seen, "last_seen": d.last_seen,
                    "changed": d.changed, "fingerprinted": d.fingerprinted, "uptime": uptime.get(d.id), "history": [past.get(n) for n in range(47, -1, -1)], "interfaces": cards.get(d.id, [])})
            events = [{"id": e.id, "at": e.at, "device": e.device_id, "level": e.level, "text": e.text} for e in db.scalars(select(Event).order_by(Event.at.desc(), Event.id.desc()).limit(200))]
            scans = [{"id": s.id, "started": s.started, "finished": s.finished, "trigger": s.trigger, "found": s.found, "new": s.new, "problems": s.problems} for s in db.scalars(select(Scan).order_by(Scan.id.desc()).limit(10))]
        number = lambda name: float(facts[name]) if name in facts else None  # noqa: E731
        return {"now": now, "gateway": facts.get("gateway"), "scanned": number("scanned"), "watched": number("watched"), "blind": "blind" in facts, "devices": devices, "events": events, "scans": scans}

    def traffic(self, hours=24, slots=96):
        """Every counting interface with its course over time, busiest first."""
        now, width = self.clock(), hours * 3600 / slots
        with self.session() as db:
            slot = cast((now - Traffic.at) / width, Integer)
            course = {}
            for card, n, rx, tx in db.execute(select(Traffic.interface_id, slot, func.avg(Traffic.rx), func.avg(Traffic.tx)).where(Traffic.at > now - hours * 3600).group_by(Traffic.interface_id, slot)):
                if 0 <= n < slots:
                    course.setdefault(card, {})[n] = [round(rx), round(tx)]
            rows = [{"id": i.id, "device": i.device_id, "source": i.source, "name": i.name, "speed": i.speed, "up": i.up, "rx": i.rx, "tx": i.tx,
                     "course": [course.get(i.id, {}).get(n) for n in range(slots - 1, -1, -1)]} for i in db.scalars(select(Interface))]
        return sorted(rows, key=lambda r: -((r["rx"] or 0) + (r["tx"] or 0)))

    # ---------------------------------------------------------------- version 1

    def import_v1(self, path):
        """Takes over devices, corrections, history and events from a database of version 1. Only into an empty database. Returns the number of devices."""
        with closing(sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True)) as old, self.lock, self.session.begin() as db:
            old.row_factory = sqlite3.Row
            if db.scalar(select(func.count(Device.id))) or not is_v1(path):
                return 0
            facts = dict(old.execute("SELECT name, value FROM facts").fetchall())
            if facts.get("gateway"):
                db.merge(Fact(name="gateway", value=facts["gateway"]))
            columns = {c[1] for c in old.execute("PRAGMA table_info(devices)")}
            rows = [dict(r) for r in old.execute("SELECT * FROM devices")]
            for r in rows:
                names = {k: v for k, v in (("guest" if r["guest_key"] else "dns", clean(r["found_name"], 60)), ("page", clean(r["title"], 60))) if v}
                row = Device(id=r["id"], ip=r["ip"], mac=normalize_mac(r["mac"]), network=r["network"], names=names, label=r["name"], user_kind=r["kind"] if r["kind"] in rules.KIND_CATEGORY else None,
                             guest_key=r["guest_key"], guest_type=("container" if r["found_kind"] == "container" else "vm") if r["guest_key"] else "", known=True, hidden=bool(r["hidden"]),
                             status=r["status"] if r["status"] != "new" else "up", fails=r["fails"], ms=r["ms"], first_seen=r["first_seen"], last_seen=r["last_seen"], changed=r["changed"],
                             since=r["since"] if "since" in columns and r["since"] else r["first_seen"], services=[], facts={}, evidence=[], vendor="", role="", os_guess="")
                db.add(row)
                db.flush()
                for number, service in json.loads(r["ports"]).items():
                    db.add(Port(device_id=r["id"], number=int(number), service=clean(service, 40), first_seen=r["first_seen"], last_seen=r["last_seen"] or r["first_seen"]))
                if r["ip"]:
                    db.add(Address(device_id=r["id"], ip=r["ip"], mac=normalize_mac(r["mac"]) or "", version=4, first_seen=r["first_seen"], last_seen=r["last_seen"] or r["first_seen"]))
            db.flush()
            ids = {r["id"] for r in rows}
            for r in rows:
                if r["parent"] in ids:
                    row = db.get(Device, r["id"])
                    row.parent_id, row.parent_by = r["parent"], "guest" if r["guest_key"] else "user"
            samples = [{"device_id": s["device"], "at": s["at"], "up": bool(s["up"]), "ms": s["ms"]} for s in old.execute("SELECT * FROM samples") if s["device"] in ids]
            if samples:
                db.execute(Sample.__table__.insert(), samples)
            for e in old.execute("SELECT * FROM events"):
                if e["device"] in ids:
                    db.add(Event(at=e["at"], device_id=e["device"], level=e["level"], text=e["text"]))
            db.flush()
            for row in db.scalars(select(Device)):
                self.judge(db, row, facts.get("gateway") or "")
            return len(rows)

