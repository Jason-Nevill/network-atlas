"""install.sh with folders of its own and stand-ins for systemd and pip: whatever goes wrong, the earlier version is there afterwards."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux") or not (HERE / "install.sh").is_file(), reason="needs Linux and the installer")

STAND_INS = {
    "id": "echo 0",
    "journalctl": "exit 0",
    "nmap": "exit 0",
    # 'start' works when the program in place is marked as good
    "systemctl": 'echo "$1" >> "$BOX/calls"; [ "$1" != start ] || grep -q good "$BOX/opt/network-atlas/atlas/state"',
    "python3": 'case "$1 $2" in "-m venv") mkdir -p "$3/bin"; printf "#!/bin/sh\\nexit 0\\n" > "$3/bin/pip"; cp "$3/bin/pip" "$3/bin/python"; chmod +x "$3/bin/"*;; esac',
}


@pytest.fixture
def box(tmp_path):
    for folder in ("opt", "etc/systemd/system", "bin", "src/atlas"):
        (tmp_path / folder).mkdir(parents=True)
    for name, text in STAND_INS.items():
        (tmp_path / "bin" / name).write_text(f"#!/bin/sh\n{text}\n")
    script = (HERE / "install.sh").read_text()
    (tmp_path / "src/install.sh").write_text(script.replace("/opt/", f"{tmp_path}/opt/").replace("/etc/", f"{tmp_path}/etc/"))
    (tmp_path / "src/requirements.lock").write_text("")
    for file in (tmp_path / "bin").iterdir():
        file.chmod(0o755)
    return tmp_path


def install(box, state):
    (box / "src/atlas/state").write_text(state)
    return subprocess.run(["sh", str(box / "src/install.sh")], env={**os.environ, "BOX": str(box), "PATH": f"{box}/bin:{os.environ['PATH']}"}, capture_output=True, text=True, timeout=60)


def earlier(box, unit=True):
    (box / "opt/network-atlas/atlas").mkdir(parents=True)
    (box / "opt/network-atlas/atlas/state").write_text("good, earlier")
    if unit:
        (box / "etc/systemd/system/network-atlas.service").write_text("earlier unit")


def left(box):
    return sorted(p.name for p in (box / "opt").iterdir()), sorted(p.name for p in (box / "etc/systemd/system").iterdir())


def test_a_fresh_installation(box):
    said = install(box, "good")
    assert said.returncode == 0, said.stderr
    assert left(box) == (["network-atlas"], ["network-atlas.service"])


def test_a_fresh_installation_that_does_not_start_leaves_nothing(box):
    assert install(box, "broken").returncode == 1
    assert left(box) == ([], [])


def test_an_update_keeps_the_earlier_program_beside_it(box):
    earlier(box)
    assert install(box, "good, new").returncode == 0
    assert (box / "opt/network-atlas/atlas/state").read_text() == "good, new" and (box / "opt/network-atlas.old/atlas/state").read_text() == "good, earlier"
    assert "Type=notify" in (box / "etc/systemd/system/network-atlas.service").read_text()


def test_an_update_that_does_not_start_brings_the_earlier_version_back(box):
    earlier(box)
    assert install(box, "broken").returncode == 1
    assert left(box) == (["network-atlas"], ["network-atlas.service"])
    assert (box / "opt/network-atlas/atlas/state").read_text() == "good, earlier" and (box / "etc/systemd/system/network-atlas.service").read_text() == "earlier unit"
    assert (box / "calls").read_text().split()[-1] == "start"


@pytest.mark.parametrize("unit", [True, False])
def test_a_folder_that_cannot_be_moved_is_not_deleted(box, unit):
    earlier(box, unit)
    (box / "bin/mv").write_text(f'#!/bin/sh\n[ "$1" != "{box}/opt/network-atlas" ] || exit 1\nexec {shutil.which("mv")} "$@"\n')
    (box / "bin/mv").chmod(0o755)
    assert install(box, "good, new").returncode == 1
    assert (box / "opt/network-atlas/atlas/state").read_text() == "good, earlier"
