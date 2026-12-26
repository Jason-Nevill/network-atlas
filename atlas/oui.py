"""Who made a network card: the IEEE list of the first 24 bits (OUI), cached on disk and refreshed by itself."""
import csv
import gzip
import io
import os
import re
import time
import urllib.request
from pathlib import Path

SOURCE = "https://standards-oui.ieee.org/oui/oui.csv"
BUNDLED = Path(__file__).parent / "data" / "oui.tsv.gz"
MAX_AGE = 30 * 86400
LEAST = 20000  # the real list has far more entries; fewer means a broken download


def parse_csv(text):
    """The file as IEEE publishes it: Registry, Assignment, Organization Name, Organization Address."""
    makers = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6}", row[1]):
            makers[row[1].upper()] = re.sub(r"\s+", " ", row[2]).strip()
    return makers


def pack(makers):
    return gzip.compress("".join(f"{prefix}\t{name}\n" for prefix, name in sorted(makers.items())).encode(), mtime=0)


def unpack(blob):
    return dict(line.split("\t", 1) for line in gzip.decompress(blob).decode().splitlines() if "\t" in line)


class OuiDatabase:
    """Starts with the list that comes with the program and works without internet. `refresh` replaces the cached copy when it is old."""

    def __init__(self, cache=None, makers=None):
        self.cache = Path(cache) if cache else None
        if makers is not None:
            self.makers = {re.sub(r"[^0-9A-F]", "", k.upper())[:6]: v for k, v in makers.items()}
            return
        self.makers = {}
        for path in (self.cache, BUNDLED):
            try:
                self.makers = unpack(path.read_bytes()) if path else {}
            except (OSError, EOFError, ValueError):
                continue
            if self.makers:
                break

    def lookup(self, mac):
        """The maker for a normalised address (XX:XX:XX:XX:XX:XX), or ''."""
        return self.makers.get((mac or "").replace(":", "")[:6].upper(), "")

    def stale(self, now=None):
        try:
            return (now or time.time()) - self.cache.stat().st_mtime > MAX_AGE if self.cache else False
        except OSError:
            return True

    def refresh(self, fetch=None):
        """Downloads the list. A failed or broken download leaves the old one in place. Returns the number of entries, 0 if nothing changed."""
        if fetch is None:
            def fetch():
                with urllib.request.urlopen(urllib.request.Request(SOURCE, headers={"User-Agent": "NetworkAtlas/2"}), timeout=60) as reply:
                    return reply.read(32 << 20).decode("utf-8", "replace")
        makers = parse_csv(fetch())
        if len(makers) < LEAST:
            return 0
        self.makers = makers
        if self.cache:
            part = self.cache.with_suffix(".part")
            part.write_bytes(pack(makers))
            os.replace(part, self.cache)
        return len(makers)
