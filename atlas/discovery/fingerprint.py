"""Stage 2: what runs there? A quick look at common ports for everybody, nmap for new and changed devices."""
import asyncio
import html
import re
import shutil
import socket
import ssl
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from .net import run_async
from .sweep import connect

PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 139: "netbios", 443: "https", 445: "smb", 515: "printer", 548: "afp", 554: "rtsp", 631: "ipp", 902: "esxi", 1883: "mqtt",
    2049: "nfs", 3000: "web", 3306: "mysql", 3389: "rdp", 5000: "web", 5432: "postgres", 5900: "vnc", 6053: "esphome", 6379: "redis", 6668: "tuya", 7000: "airplay", 8006: "proxmox", 8007: "proxmox-backup",
    8009: "cast", 8080: "web", 8096: "jellyfin", 8123: "home-assistant", 8200: "vault", 8291: "winbox", 8443: "https", 8554: "rtsp", 9000: "web", 9090: "prometheus", 9100: "", 10050: "zabbix-agent",
    11434: "ollama", 27017: "mongodb", 32400: "plex", 37777: "dahua", 62078: "apple-sync",
}
WEB_PORTS = (80, 443, 8006, 8007, 8080, 8123, 8443, 3000, 5000, 9000, 9090, 32400)  # never 9100: a printer would print the question
TLS_PORTS = {443, 8006, 8007, 8443}
WANTED = ",".join(map(str, sorted(PORTS)))


async def quick_look(ip, gate):
    """The common ports that are open now: {port: name}. A few at a time, so that small devices are not flooded."""
    async def one(port):
        async with gate:
            return port, await connect(ip, port)
    numbers, found = list(PORTS), {}
    for start in range(0, len(numbers), 8):
        for port, ms in await asyncio.gather(*map(one, numbers[start:start + 8])):
            if ms is not None:
                found[port] = PORTS[port]
    return found


class StayHere(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only on the same device."""

    def __init__(self, ip):
        self.ip = ip

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, newurl) if urllib.parse.urlsplit(newurl).hostname == self.ip else None


def fetch(ip, url, limit=65536):
    """A page of a device, or ''. Only from the device itself, and only so much."""
    if urllib.parse.urlsplit(url).hostname != ip or urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        return ""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # only reads a public start page, sends nothing secret
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), StayHere(ip))
    try:
        with opener.open(url, timeout=2.5) as reply:
            return reply.read(limit).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - devices answer with every kind of nonsense
        return ""


async def web_title(ip, ports):
    """What the device says about itself on its web page."""
    for port in WEB_PORTS:
        if port in ports:
            page = await asyncio.to_thread(fetch, ip, f"{'https' if port in TLS_PORTS else 'http'}://{ip}:{port}/")
            title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
            if title and title.group(1).strip():
                return html.unescape(title.group(1)).strip()[:80]
    return ""


# ---------------------------------------------------------------- nmap

def nmap_path():
    return shutil.which("nmap")


def nmap_command(program, ip, known=(), raw=True):
    ports = ",".join(map(str, sorted({*PORTS, *known})))
    # Without raw access nmap can neither tell the system nor scan half-open, but still the services.
    rights = ["--privileged", "-sS", "-O", "--osscan-guess", "--max-os-tries", "1"] if raw else ["--unprivileged", "-sT"]
    return [program, "-n", "-Pn", "-T3", "--max-retries", "2", "--host-timeout", "150s", "-sV", "--version-light", *rights, "-p", ports, "-oX", "-", ip]


def service_name(number):
    try:
        return socket.getservbyport(number, "tcp")
    except OSError:
        return ""


def read_nmap(text):
    """The XML of nmap for one host as {ports, os, mac, vendor, facts}, or None when it was not there."""
    try:
        host = ET.fromstring(text).find("host")
    except ET.ParseError:
        return None
    if host is None or (host.find("status") is not None and host.find("status").get("state") != "up"):
        return None
    result = {"ports": {}, "facts": {}, "names": {}}
    for port in host.iterfind("ports/port"):
        state, service = port.find("state"), port.find("service")
        if state is None or state.get("state") != "open" or port.get("protocol") != "tcp":
            continue
        name = product = ""
        if service is not None:
            name = service.get("name", "") if service.get("method") != "table" else ""  # "table" is only what the number usually means
            if service.get("tunnel") == "ssl" and name == "http":
                name = "https"
            product = " ".join(filter(None, (service.get("product"), service.get("version"), f"({service.get('extrainfo')})" if service.get("extrainfo") else "")))
            if service.get("hostname"):
                result["names"].setdefault("netbios" if name in ("microsoft-ds", "netbios-ssn") else "dns", service.get("hostname").split(".")[0])
            result.setdefault("said_os", service.get("ostype"))
        number = int(port.get("portid"))
        known = PORTS.get(number)
        result["ports"][number] = (known if known and (name in ("", "unknown", "tcpwrapped", "http", "https", "ssl") or known in ("proxmox", "plex")) else name or known or service_name(number), product)
    system = guessed_system(host) if result["ports"] else ""
    said = result.pop("said_os", None)
    if system or said:
        result["os"] = system or said
    return result


def guessed_system(host):
    """nmap often names a dozen systems. Its best guess counts when it is nearly certain; otherwise only what the best guesses have in common."""
    matches = sorted(((int(m.get("accuracy", 0)), m) for m in host.iterfind("os/osmatch")), key=lambda m: -m[0])
    if not matches or matches[0][0] < 90:
        return ""
    if matches[0][0] >= 95:
        return matches[0][1].get("name", "")
    families = [c.get("osfamily") for accuracy, m in matches if accuracy >= matches[0][0] - 1 for c in m.iterfind("osclass")]
    common = max(set(families), key=families.count, default="")
    return common if common and common != "embedded" and families.count(common) * 2 > len(families) else ""


async def nmap(ip, known=(), raw=True):
    program = nmap_path()
    return read_nmap(await run_async(nmap_command(program, ip, known, raw), 200)) if program else None
