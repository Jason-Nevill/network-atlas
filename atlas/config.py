"""Settings: from the command line, or from the environment for containers. Secrets only from the environment."""
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

PREFIX = "NETWORK_ATLAS_"
TOPICS = ("new", "critical", "state")


def env(name, default=""):
    """NETWORK_ATLAS_<name>, or the content of the file named in NETWORK_ATLAS_<name>_FILE (Docker secrets)."""
    file = os.environ.get(f"{PREFIX}{name}_FILE")
    if file:
        return Path(file).read_text(encoding="utf-8").strip()
    return os.environ.get(PREFIX + name, "") or default


def words(text):
    return [w for w in re.split(r"[,\s]+", text or "") if w]


def yes(text):
    return str(text).lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    data: Path = Path("atlas.db")
    listen: str = "127.0.0.1"
    port: int = 8095
    networks: list = field(default_factory=list)
    every: int = 60                       # seconds between two checks
    scan_hours: float = 6                 # hours between two scans
    nmap_days: float = 7                  # an unchanged device is fingerprinted again after this time
    nmap: bool = True
    passive: bool = True
    names: str = ""                       # file with your own names, like /etc/hosts
    leases: str = ""                      # lease file of your DHCP server
    editable: bool = True
    host_names: list = field(default_factory=list)
    frames: list = field(default_factory=list)
    netflow_port: int = 0
    snmp_hosts: list = field(default_factory=list)

    def check(self):
        for frame in self.frames:
            if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d+)?", frame):
                raise ValueError("--allow-frame needs an address such as http://homeassistant.local:8123")
        if self.every < 10 or self.scan_hours <= 0 or self.nmap_days <= 0:
            raise ValueError("--every must be at least 10, --scan-hours and --nmap-days more than 0")
        for file in filter(None, (self.names, self.leases)):
            if not Path(file).is_file():
                raise ValueError(f"{file} does not exist")
        return self


def read_names(path):
    """Your own names from a file in the format of /etc/hosts: an address and a name on each line."""
    names = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        parts = line.split("#")[0].split()
        if len(parts) >= 2:
            names[parts[0]] = parts[1][:60]
    return names
