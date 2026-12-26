"""DeviceClassifier: what is this device, and why do we think so?

A waterfall. Every step only adds evidence, and the result always says what it rests on:

  0. A correction by the user ends the question.
  1. The hardware address: normalise, check for a random address, look up the maker.
  2. Random address or a maker of chips that sit in everything: the maker is worth nothing, so names, announced services and ports decide.
     A telling maker (a NAS or camera company) counts as evidence of its own.
  3. The evidence is added up for each category. Agreement raises the confidence, contradiction lowers it.

No network access, no database: a Host goes in, a Classification comes out.
"""
import re
from dataclasses import asdict, dataclass, field

from . import rules

RANDOM_VENDOR = "Locally Administered (Randomized MAC)"
RANDOM_DIGITS = "26AE"
HIGHEST = 98  # only the user is certain
SOURCES = {"dhcp": "DHCP", "mdns": "mDNS", "netbios": "NetBIOS", "dns": "DNS", "upnp": "UPnP", "snmp": "SNMP", "page": "web page title", "guest": "hypervisor", "leases": "DHCP lease", "controller": "network controller", "file": "names file"}


def normalize_mac(value):
    """'bc-24-11-a:b:c', 'BC24.110A.0B0C' or 'bc24110a0b0c' become 'BC:24:11:0A:0B:0C'. None if it is not a hardware address of a device."""
    text = str(value or "").strip()
    parts = re.split(r"[:\-\s]", text)
    digits = "".join(p.zfill(2) for p in parts) if len(parts) == 6 else re.sub(r"[.:\-\s]", "", text)
    if not re.fullmatch(r"[0-9A-Fa-f]{12}", digits):
        return None
    digits = digits.upper()
    if digits in ("000000000000", "FFFFFFFFFFFF"):
        return None
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def is_randomized(mac):
    """The second digit holds the two lowest bits of the first byte. 2, 6, A and E: assigned by software and for a single device."""
    mac = normalize_mac(mac)
    return bool(mac) and mac[1] in RANDOM_DIGITS


@dataclass
class Host:
    """Everything that is known about a device when it is classified."""
    mac: str = None
    names: dict = field(default_factory=dict)     # source -> name, see SOURCES
    services: tuple = ()                           # mDNS service types and UPnP device types
    ports: dict = field(default_factory=dict)      # open port -> what answered there
    os: str = ""                                   # as nmap or the device puts it
    facts: dict = field(default_factory=dict)      # brand, model, dhcp_vendor, sys_descr: from UPnP, mDNS records, DHCP and SNMP
    gateway: bool = False
    guest: str = ""                                # "vm" or "container" when a hypervisor lists it
    role: str = ""                                 # "switch", "ap" or "router" when a controller or SNMP says so
    kind: str = ""                                 # set by the user


@dataclass
class Evidence:
    kind: str
    weight: float
    text: str
    step: str


@dataclass
class Classification:
    mac: str
    is_randomized_mac: bool
    vendor: str
    category: str
    kind: str
    brand: str
    model: str
    os: str
    confidence: int
    reason: str
    evidence: list

    def as_dict(self):
        return asdict(self)


def together(words):
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


class DeviceClassifier:
    def __init__(self, oui):
        self.oui = oui

    # ---- step 1

    def identify_mac(self, mac):
        """(normalised address, random?, maker)"""
        mac = normalize_mac(mac)
        if not mac:
            return None, False, ""
        if mac[1] in RANDOM_DIGITS:
            return mac, True, RANDOM_VENDOR
        return mac, False, self.oui.lookup(mac)

    # ---- step 2: each of these yields evidence

    @staticmethod
    def _names(host):
        heard = {}
        for source, name in host.names.items():
            for pattern, kind, weight, brand, model, system in rules.NAMES:
                if name and pattern.search(name):
                    # A title or a name that somebody else assigned is a little weaker than what the device says itself.
                    weight = weight * (.85 if source in ("page", "dns", "file") else 1)
                    if kind not in heard or weight > heard[kind][0]:
                        heard[kind] = (weight, source, name, brand, model, system)
                    break
        for kind, (weight, source, name, brand, model, system) in heard.items():
            what = "web page title" if source == "page" else f"{SOURCES.get(source, source)} name"
            yield Evidence(kind, weight, f"{what} \"{name}\"", "hostname"), brand, model, system

    @staticmethod
    def _services(host):
        for service in sorted(set(host.services)):
            if service in rules.SERVICES:
                kind, weight, brand = rules.SERVICES[service]
                yield Evidence(kind, weight, f"{'mDNS' if service.startswith('_') else 'UPnP'} {service}", "service"), brand

    @staticmethod
    def _ports(host):
        ports = {int(p) for p in host.ports}
        printing = ports & {515, 631}
        for port in sorted(ports & set(rules.PORTS)):
            kind, weight, what = rules.PORTS[port]
            said = str(host.ports.get(port) or host.ports.get(str(port)) or "").lower()
            if port == 9100 and not printing and (22 in ports or 9090 in ports or "metric" in said or "node_exporter" in said):
                kind, weight, what = "server", .35, "Prometheus node exporter"  # printers do not offer SSH
            if port == 631 and 22 in ports and 9100 not in ports and 515 not in ports:
                weight = .15  # CUPS on a Linux computer
            if host.guest and (port == 7000 or kind == "camera"):
                continue  # a virtual machine is no camera: it passes on the video of others
            yield Evidence(kind, weight, f"open port {port} ({what})", "port")

    # ---- all steps

    def classify(self, host):
        mac, randomized, vendor = self.identify_mac(host.mac)
        generic = bool(vendor) and not randomized and bool(rules.GENERIC_VENDORS.search(vendor))
        found, brands, models, systems, maker = [], [], [], [], ""

        for item, brand, model, system in self._names(host):
            found.append(item)
            brands.append((item.weight, brand, item.kind)), models.append((item.weight, model, item.kind)), systems.append((item.weight, system, item.kind))
        for item, brand in self._services(host):
            found.append(item)
            brands.append((item.weight, brand, item.kind))
        found += self._ports(host)

        for key, label in (("dhcp_vendor", "DHCP vendor class"), ("sys_descr", "SNMP description"), ("os", "operating system")):
            text = host.os if key == "os" else host.facts.get(key, "")
            for pattern, kind, weight, brand, _model, system in rules.SYSTEMS:
                if text and pattern.search(text):
                    found.append(Evidence(kind, weight, f"{label} \"{text[:60]}\"", "system"))
                    brands.append((weight * .8, brand, kind)), systems.append((weight, system, kind))
                    break
        told = " ".join(filter(None, (host.facts.get("brand"), host.facts.get("model"))))
        for pattern, kind, weight, brand, model, system in rules.NAMES if told else ():
            if pattern.search(told):
                found.append(Evidence(kind, weight, f"model \"{told[:60]}\"", "model"))
                systems.append((weight, system, kind))
                break

        if vendor and not randomized and not generic:
            for pattern, kind, weight, brand in rules.VENDORS:
                if pattern.search(vendor):
                    found.append(Evidence(kind, weight, f"maker {vendor}", "vendor"))
                    maker = brand or vendor.split(",")[0].split(" ")[0].title()
                    brands.append((weight, maker, kind))
                    break
        if host.role:
            found.append(Evidence(host.role, .95, "its own report as network equipment", "infrastructure"))
        if host.guest:
            found.append(Evidence(host.guest, .9, f"the hypervisor's list ({'virtual machine' if host.guest == 'vm' else 'container'})", "infrastructure"))
        if host.gateway:
            found.append(Evidence("router", .9, "its role as default gateway", "infrastructure"))

        kind, category, confidence = self._weigh(found)
        if host.kind in rules.KIND_CATEGORY:
            kind, category, confidence = host.kind, rules.KIND_CATEGORY[host.kind], 100

        def best(options):
            fitting = [(w, text) for w, text, k in options if text and rules.KIND_CATEGORY[k] == category]
            return max(fitting, default=(0, ""), key=lambda o: o[0])[1]

        brand = host.facts.get("brand") or best(brands) or ("" if randomized or generic else maker or vendor.split(",")[0])
        model = host.facts.get("model") or best(models)
        system = best(systems) if not host.os or len(host.os) < 3 else host.os
        return Classification(mac, randomized, vendor, category, kind, brand[:60], model[:60], system[:80], confidence,
                              self._reason(host, randomized, generic, vendor, found, category, brand, model), [asdict(e) for e in sorted(found, key=lambda e: -e.weight)])

    @staticmethod
    def _weigh(found):
        """Two hints that agree leave less doubt than one: doubt = (1 - a) * (1 - b). A strong other opinion takes some of that away."""
        doubt, strongest = {}, {}
        server = rules.KIND_CATEGORY["server"]
        telling = any(e.weight >= .6 and rules.KIND_CATEGORY[e.kind] != server for e in found)
        for item in found:
            category = rules.KIND_CATEGORY[item.kind]
            if telling and category == server and item.weight <= .4:
                continue  # SSH, DNS, web pages and Linux are in routers, cameras and televisions too: many of them do not outvote one clear sign
            doubt[category] = doubt.get(category, 1) * (1 - item.weight)
            # Inside a category the most telling name wins, and what a device does beats the mere fact that it is a guest, a gateway or has SSH.
            rank = item.weight * (.5 if item.kind in ("vm", "container", "server", "router") else 1)
            if rank > strongest.get(category, (0, ""))[0]:
                strongest[category] = (rank, item.kind)
        if not doubt:
            return "generic", rules.UNKNOWN, 0
        order = sorted(((1 - d, c) for c, d in doubt.items()), key=lambda o: (-o[0], o[1]))
        score, category = order[0]
        rival = order[1][0] if len(order) > 1 else 0
        confidence = min(HIGHEST, round(100 * score * (1 - .35 * rival)))
        if confidence < 15:  # an open web page and nothing else is no knowledge
            return "generic", rules.UNKNOWN, confidence
        return strongest[category][1], category, confidence

    @staticmethod
    def _reason(host, randomized, generic, vendor, found, category, brand, model):
        start = "Randomized MAC detected; " if randomized else f"{vendor} makes parts for many devices; " if generic else ""
        if host.kind in rules.KIND_CATEGORY:
            return start + ("set by you" if start else "Set by you")
        fitting = sorted((e for e in found if rules.KIND_CATEGORY[e.kind] == category), key=lambda e: -e.weight)
        if category == rules.UNKNOWN or not fitting:
            text = "nothing that it says or offers identifies it yet" if not found else "only weak hints: " + together([e.text for e in found[:3]])
        else:
            what = " ".join(dict.fromkeys(filter(None, (brand, model)))) if model else f"{brand} device ({category})" if brand else category
            text = f"identified as {what} via {together([e.text for e in fitting[:4]])}"
            others = sorted((e for e in found if rules.KIND_CATEGORY[e.kind] != category and e.weight >= .5), key=lambda e: -e.weight)
            if others:
                text += f"; speaks against it: {others[0].text}"
        text = start + text
        return text[0].upper() + text[1:]
