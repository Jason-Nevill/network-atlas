"""Runs the scans in stages, the watch, the ears and the plugins side by side. Nothing here blocks the web page.

  1  who is there?            ARP, ICMP, a knock on common ports          sweep.py
  2  what do they say?        mDNS, UPnP, NetBIOS, DNS, web pages, ports   passive.py, fingerprint.py
  3  who hangs where?         Proxmox, UniFi, OPNsense, pfSense, SNMP      plugins/, topology.py
  4  what runs there?         nmap for new and changed devices             fingerprint.py

Between the scans: a check of every device each minute, traffic counters, and ears that notice a new device the moment it speaks.
"""
import asyncio
import ipaddress
import sys

from . import topology
from .config import env, read_names, yes
from .discovery import fingerprint, net, passive, sweep, windows
from .flows import Collector, own_counters
from .plugins import proxmox, sense, snmp, unifi


def tls():
    return env("TLS_CA") or env("PVE_CA") or None


class Engine:
    def __init__(self, store, settings, oui):
        self.store, self.settings, self.oui = store, settings, oui
        self.nets, self.cards = [], []
        self.progress, self.version = None, 0
        self.news = asyncio.Condition()
        self.scanning, self.due = asyncio.Lock(), asyncio.Event()
        self.trigger = "schedule"
        self.raw = sweep.can_sniff()
        self.has_nmap = bool(settings.nmap and fingerprint.nmap_path())
        self.ears = passive.Listener(self.heard, self.mine, sniff=self.raw)
        self.mail = asyncio.Queue(2000)
        self.met, self.said_early = {}, {}
        self.far, self.gear = {}, {}
        self.flows = None
        self.problems = []
        self.tasks = []

    # ---------------------------------------------------------------- start and stop

    async def start(self):
        self.cards = await asyncio.to_thread(net.cards)
        self.nets = net.targets(self.settings.networks) if self.settings.networks else await asyncio.to_thread(net.own_networks)
        if not self.nets:
            raise ValueError("No private network found. Name one, for example: --network 192.0.2.0/24")
        if self.settings.passive:
            await self.ears.start([c for c in self.cards if any(i.network.overlaps(n) for i in c.networks for n in self.nets)])
        if self.settings.netflow_port:
            _, self.flows = await asyncio.get_running_loop().create_datagram_endpoint(lambda: Collector(self.mine), local_addr=("0.0.0.0", self.settings.netflow_port))
        for work in (self.scan_loop, self.watch_loop, self.traffic_loop, self.mail_loop, self.maker_loop):
            self.tasks.append(asyncio.create_task(self.forever(work)))

    async def stop(self):
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        self.ears.stop()

    @staticmethod
    async def forever(work):
        while True:
            try:
                await work()
            except asyncio.CancelledError:
                raise
            except Exception as error:  # noqa: BLE001 - one bad round must not end the program
                print(f"{work.__name__}: {type(error).__name__}: {error}", file=sys.stderr)
                await asyncio.sleep(30)

    def mine(self, ip):
        try:
            address = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return False
        return any(address in n for n in self.nets)

    async def announce(self):
        """Wakes every open page."""
        async with self.news:
            self.version += 1
            self.news.notify_all()

    async def step(self, number, text, done=0, total=0):
        self.progress = {"stage": number, "of": 4, "text": text, "done": done, "total": total}
        await self.announce()

    def failed(self, what, error):
        self.problems.append(f"{what}: {type(error).__name__}")
        print(f"{what} could not be read: {type(error).__name__}", file=sys.stderr)  # the text of the error may hold an address with a key

    # ---------------------------------------------------------------- scans

    def ask_for_scan(self):
        if self.scanning.locked() or self.due.is_set():
            return False
        self.trigger = "user"
        self.due.set()
        return True

    async def scan_loop(self):
        while True:
            trigger, self.trigger = self.trigger, "schedule"
            self.due.clear()
            await self.scan(trigger)
            try:
                await asyncio.wait_for(self.due.wait(), self.settings.scan_hours * 3600)
            except asyncio.TimeoutError:
                pass

    async def scan(self, trigger="schedule"):
        async with self.scanning:
            self.problems = []
            number = await asyncio.to_thread(self.store.begin_scan, trigger)
            found, new = [], []
            try:
                await self.step(1, "Looking for devices")
                router = await asyncio.to_thread(net.gateway)
                if router:
                    await asyncio.to_thread(self.store.fact, "gateway", router)
                found = await self.sweep()
                new, _ = await asyncio.to_thread(self.store.merge, found, False, True)
                await self.step(2, "Asking what they are", 0, len(found))
                await self.introduce(found)
                await self.step(3, "Finding out what is connected where")
                await self.connections()
                if self.has_nmap:
                    await self.identify()
            finally:
                await asyncio.to_thread(self.store.end_scan, number, len(found), len(new), self.problems)
                self.progress = None
                await self.announce()

    async def sweep(self):
        """Stage 1. Returns the findings for Store.merge."""
        answers, macs, also, near = {}, {}, {}, set()
        look = sweep.arp_sweep if self.raw else windows.arp_sweep if net.WINDOWS else None
        for card in self.cards if look else ():
            for own in card.networks:
                if (card.mac if self.raw else net.usable(own.network)) and any(own.network.overlaps(n) for n in self.nets):
                    try:
                        there = await asyncio.to_thread(look, card, own)
                        for ip, (all_macs, ms) in there.items():
                            answers[ip] = ms
                            if all_macs:
                                macs[ip], also[ip] = all_macs[0], all_macs[1:]
                        if there:
                            near.add(own.network)
                    except OSError as error:
                        self.failed(f"ARP on {card.name}", error)
        everything = [str(ip) for n in self.nets for ip in (n.hosts() if n.num_addresses > 2 else n)]
        rest = [ip for ip in everything if ip not in answers and not any(ipaddress.ip_address(ip) in n for n in near)]
        await self.step(1, "Looking for devices", len(everything) - len(rest), len(everything))
        pings = await sweep.ping_all(rest + [ip for ip in answers if self.mine(ip)])
        answers.update(pings)
        answers.update(await sweep.knock([ip for ip in rest if ip not in pings]))
        table = await asyncio.to_thread(net.neighbours, rest)
        for ip, mac in table.items():  # a neighbour that ignores all of this still had to give its hardware address
            if self.mine(ip) and ip not in macs:
                macs[ip] = mac
                answers.setdefault(ip, None)
        await self.far_addresses()
        v6 = await asyncio.to_thread(net.neighbours6, [c.name for c in self.cards])
        result = []
        for ip in filter(self.mine, answers):
            mac = macs.get(ip) or self.far.get(ip)
            result.append({"ip": ip, "mac": mac, "ms": answers[ip], "network": str(next(n for n in self.nets if ipaddress.ip_address(ip) in n)), "ipv6": v6.get(mac, ()), "also": also.get(ip, ())})
        return result

    async def far_addresses(self):
        """Hardware addresses in networks behind a router, from the router itself. They let a device keep its identity there too."""
        for name, read in (("OPNSENSE", lambda u: sense.opnsense(u, env("OPNSENSE_KEY"), env("OPNSENSE_SECRET"), tls(), yes(env("OPNSENSE_INSECURE")))),
                           ("PFSENSE", lambda u: sense.pfsense(u, env("PFSENSE_KEY"), tls(), yes(env("PFSENSE_INSECURE"))))):
            if env(f"{name}_URL"):
                try:
                    rows = await asyncio.to_thread(read, env(f"{name}_URL"))
                    self.far.update({r["ip"]: r["mac"] for r in rows if self.mine(r["ip"])})
                    self.said_early.update({r["mac"].upper(): r["names"] for r in rows if r["names"]})
                except Exception as error:  # noqa: BLE001
                    self.failed(name.title(), error)

    async def introduce(self, found):
        """Stage 2: names, services, common ports and web pages of everybody."""
        addresses = [f["ip"] for f in found]
        gate, done = asyncio.Semaphore(200), 0
        asking = asyncio.create_task(self.ears.query(set(addresses))) if self.settings.passive else None
        names = await passive.dns_names(addresses)
        own = await asyncio.to_thread(read_names, self.settings.names) if self.settings.names else {}
        many = asyncio.Semaphore(24)

        async def one(item):
            nonlocal done
            async with many:
                ports = await fingerprint.quick_look(item["ip"], gate)
                title = await fingerprint.web_title(item["ip"], ports)
            said = {k: v for k, v in (("dns", names.get(item["ip"])), ("file", own.get(item["ip"])), ("page", title)) if v}
            said.update(self.said_early.get((item["mac"] or "").upper(), {}))
            await asyncio.to_thread(self.store.hear, item["mac"], item["ip"], names=said, ports=ports)
            done += 1
            if done % 8 == 0:
                await self.step(2, "Asking what they are", done, len(found))
        await asyncio.gather(*map(one, found))
        if self.settings.leases:
            try:
                for lease in await asyncio.to_thread(passive.read_leases, self.settings.leases):
                    await asyncio.to_thread(self.store.hear, lease["mac"], None, names=lease["names"])
            except OSError as error:
                self.failed("The lease file", error)
        if asking:
            await asking
            await self.mail.join()

    async def connections(self):
        """Stage 3: everything that knows more than one can see from outside. A part that fails is reported and does not stop the rest."""
        for number in self.proxmox():
            try:
                await asyncio.to_thread(lambda n=number: self.store.guests(*proxmox.guests(env(f"PVE{n}_URL"), env(f"PVE{n}_TOKEN"), tls(), yes(env("PVE_INSECURE")))))
            except Exception as error:  # noqa: BLE001
                self.failed("Proxmox", error)
        if env("UNIFI_URL"):
            try:
                await self.controller(await asyncio.to_thread(unifi.read, env("UNIFI_URL"), env("UNIFI_KEY"), env("UNIFI_SITE", "default"), tls(), yes(env("UNIFI_INSECURE"))))
            except Exception as error:  # noqa: BLE001
                self.failed("UniFi", error)
        await self.ask_gear(everything=True)

    @staticmethod
    def proxmox():
        return [n for n in ("", *(f"_{i}" for i in range(2, 10))) if env(f"PVE{n}_URL") and env(f"PVE{n}_TOKEN")]

    async def controller(self, said):
        for item in said["devices"] + said["clients"]:
            await asyncio.to_thread(self.store.hear, item["mac"], item.get("ip"), **{k: item[k] for k in ("names", "role", "facts") if item.get(k)})
        ids = {d["mac"]: d["id"] for d in await asyncio.to_thread(self.store.outline) if d["mac"]}
        await asyncio.to_thread(self.store.place, [(mac, ip, ids[parent.upper()], port, "controller") for mac, ip, parent, port in said["links"] if parent.upper() in ids])

    @staticmethod
    def access():
        if env("SNMP_USER"):
            return snmp.Access(user=env("SNMP_USER"), auth=env("SNMP_AUTH", "SHA"), auth_key=env("SNMP_AUTH_KEY"), priv=env("SNMP_PRIV", "AES" if env("SNMP_PRIV_KEY") else ""), priv_key=env("SNMP_PRIV_KEY"))
        return snmp.Access(community=env("SNMP_COMMUNITY")) if env("SNMP_COMMUNITY") else None

    async def ask_gear(self, everything):
        access = self.access()
        if not access:
            return
        boxes = await asyncio.to_thread(self.store.network_gear, self.settings.snmp_hosts) if everything else [(i, ip) for i, ip in self.gear.items()]
        gate = asyncio.Semaphore(4)

        async def one(number, ip):
            async with gate:
                try:
                    return number, ip, await asyncio.wait_for(snmp.read(ip, access, everything=everything), 120 if everything else 20)
                except Exception as error:  # noqa: BLE001 - a wrong password, a device without SNMP
                    if ip in self.settings.snmp_hosts:
                        self.failed(f"SNMP of {ip}", error)
                    return number, ip, None
        reports = [(n, ip, r) for n, ip, r in await asyncio.gather(*(one(*b) for b in boxes)) if r]
        for number, ip, report in reports:
            await asyncio.to_thread(self.store.counters, number, "snmp", report["ports"])
        if not everything:
            return
        self.gear = {n: ip for n, ip, _ in reports}
        for number, ip, report in reports:
            said = {"names": {"snmp": report["name"]} if report["name"] else {}, "facts": {"sys_descr": report["descr"]} if report["descr"] else {}, "role": report["role"]}
            await asyncio.to_thread(self.store.hear, None, ip, **said)
            self.far.update({i: m for i, m in report["arp"].items() if self.mine(i)})
        router = await asyncio.to_thread(net.gateway)
        await asyncio.to_thread(self.store.place, topology.links({n: r for n, _, r in reports}, await asyncio.to_thread(self.store.outline), router))

    async def identify(self):
        """Stage 4: nmap, four devices at a time."""
        waiting = await asyncio.to_thread(self.store.due_for_nmap, self.settings.nmap_days * 86400)
        waiting = [w for w in waiting if self.mine(w[1])]  # guests can live in networks that are not to be scanned
        gate, done = asyncio.Semaphore(4), 0

        async def one(number, ip, ports):
            nonlocal done
            async with gate:
                result = await fingerprint.nmap(ip, ports, self.raw)
            await asyncio.to_thread(self.store.fingerprinted, number, ip, result)
            done += 1
            await self.step(4, "Identifying services and systems", done, len(waiting))
        if waiting:
            await self.step(4, "Identifying services and systems", 0, len(waiting))
        await asyncio.gather(*(one(*w) for w in waiting))

    async def look_again(self, number, ip):
        """One device, now, because the user asked for it."""
        gate = asyncio.Semaphore(16)
        ports = await fingerprint.quick_look(ip, gate)
        title = await fingerprint.web_title(ip, ports)
        await asyncio.to_thread(self.store.hear, None, ip, ports=ports, names={"page": title} if title else {})
        if self.has_nmap:
            await asyncio.to_thread(self.store.fingerprinted, number, ip, await fingerprint.nmap(ip, ports, self.raw))
        await self.announce()

    # ---------------------------------------------------------------- the ears

    def heard(self, source, said):
        """From the listeners, on the event loop. Only what is new goes on to the database."""
        if source == "arp":
            if self.met.get(said["ip"]) == said["mac"]:
                return
            if len(self.met) > 20000:
                self.met.clear()
            self.met[said["ip"]] = said["mac"]
        try:
            self.mail.put_nowait((source, said))
        except asyncio.QueueFull:
            pass  # a flood: the next scan finds the rest

    async def mail_loop(self):
        while True:
            source, said = await self.mail.get()
            try:
                await self.open_letter(source, said)
            finally:
                self.mail.task_done()

    async def open_letter(self, source, said):
        if source == "arp":
            if not await asyncio.to_thread(self.has_scanned) or await asyncio.to_thread(self.store.claimed, said["ip"], said["mac"]):
                return
            # Only somebody who is not known at all. A known card at another address is a matter for the scan, which sees all addresses at once.
            if not await asyncio.to_thread(self.store.knows, said["mac"]):
                item = {**said, "ms": None, "network": str(next(n for n in self.nets if ipaddress.ip_address(said["ip"]) in n)), "names": self.said_early.get(said["mac"], {})}
                new, _ = await asyncio.to_thread(self.store.merge, [item])
                await self.announce()
                for number in new:
                    self.tasks.append(asyncio.create_task(self.look_again(number, said["ip"])))
                self.tasks = [t for t in self.tasks if not t.done()]
            return
        extra = {k: said[k] for k in ("names", "services", "facts") if said.get(k)}
        if source == "dhcp":
            self.said_early[said["mac"]] = said["names"]
            await asyncio.to_thread(self.store.hear, said["mac"], None, **extra)
        elif extra:
            await asyncio.to_thread(self.store.hear, None, said["ip"], **extra)

    def has_scanned(self):
        return bool(self.store.facts_now().get("scanned"))

    # ---------------------------------------------------------------- the watch and the counters

    async def watch_loop(self):
        while True:
            begin = asyncio.get_running_loop().time()
            await self.watch()
            await asyncio.sleep(max(5, self.settings.every - (asyncio.get_running_loop().time() - begin)))

    async def watch(self):
        devices = await asyncio.to_thread(self.store.to_watch)
        if not devices:
            return
        gate = asyncio.Semaphore(100)

        async def one(ip, port):
            async with gate:
                return ip, port, await sweep.connect(ip, port, 2)
        pings, ports = await asyncio.gather(sweep.ping_all([d["ip"] for d in devices]), asyncio.gather(*(one(d["ip"], p) for d in devices for p in d["ports"])))
        opened, silent = {}, {}
        for ip, port, ms in ports:
            (silent.setdefault(ip, []) if ms is None else opened.setdefault(ip, [])).append(port if ms is None else ms)
        here = await asyncio.to_thread(net.neighbours, [d["ip"] for d in devices if d["ip"] not in pings and d["ip"] not in opened])  # a phone that sleeps answers ARP, but no ping
        results = []
        for d in devices:
            ms = pings.get(d["ip"], min(opened.get(d["ip"], ()), default=None))
            results.append((0.0 if ms is None and not d["ports"] and d["ip"] in here else ms, silent.get(d["ip"], [])))
        await asyncio.to_thread(self.store.record, devices, results)
        await self.announce()

    async def traffic_loop(self):
        while True:
            await asyncio.sleep(60)
            own = {str(i.ip) for c in self.cards for i in c.networks}
            me = next((d["id"] for d in await asyncio.to_thread(self.store.outline) if d["ip"] in own), None)
            if me:
                await asyncio.to_thread(self.store.counters, me, "local", own_counters({c.name for c in self.cards}))
            for number in self.proxmox():
                try:
                    await asyncio.to_thread(lambda n=number: self.store.guest_counters(proxmox.counters(env(f"PVE{n}_URL"), env(f"PVE{n}_TOKEN"), tls(), yes(env("PVE_INSECURE")))))
                except Exception:  # noqa: BLE001 - reported by the scan
                    pass
            if self.gear:
                await self.ask_gear(everything=False)
            if self.flows:
                ids = {d["ip"]: d["id"] for d in await asyncio.to_thread(self.store.outline) if d["ip"]}
                for ip, (rx, tx) in list(self.flows.bits.items()):
                    if ip in ids:
                        await asyncio.to_thread(self.store.counters, ids[ip], "flow", [("all flows", rx, tx, None, True)])

    async def maker_loop(self):
        """Keeps the list of makers up to date."""
        while True:
            if self.oui.stale():
                try:
                    if await asyncio.to_thread(self.oui.refresh):
                        await asyncio.to_thread(self.store.rejudge)
                except Exception as error:  # noqa: BLE001 - no internet: the old list works
                    print(f"the list of makers was not updated: {type(error).__name__}", file=sys.stderr)
            await asyncio.sleep(86400)

    def state(self):
        s = self.settings
        return {"scanning": self.progress, "networks": [str(n) for n in self.nets], "sources": {
            "ARP": self.raw or net.WINDOWS, "nmap": self.has_nmap, "mDNS": "mdns" in self.ears.running, "UPnP": "ssdp" in self.ears.running, "DHCP": "dhcp" in self.ears.running or bool(s.leases), "Proxmox": bool(self.proxmox()),
            "UniFi": bool(env("UNIFI_URL")), "OPNsense": bool(env("OPNSENSE_URL")), "pfSense": bool(env("PFSENSE_URL")), "SNMP": bool(self.access()), "NetFlow": bool(self.flows)}}
