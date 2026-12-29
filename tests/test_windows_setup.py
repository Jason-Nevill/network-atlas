"""The setup program for Windows: install.ps1 with its own Python and uninstall.ps1, in PowerShell on Linux with stand-ins for Windows. Left out without PowerShell (pwsh)."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(not (HERE / "windows").is_dir(), reason="the setup program is not here")
needs_powershell = pytest.mark.skipif(not shutil.which("pwsh"), reason="needs PowerShell")


@pytest.fixture
def box(tmp_path):
    for folder in ("pf", "pd", "src/atlas", "src/python"):
        (tmp_path / folder).mkdir(parents=True)
    shutil.copy(HERE / "install.ps1", tmp_path / "src")
    shutil.copy(HERE / "windows/uninstall.ps1", tmp_path / "src")
    for name in ("uninstall.exe", "network-atlas.ico"):
        (tmp_path / "src" / name).write_text("x")
    python = tmp_path / "src/python/python.exe"
    python.write_text("#!/bin/sh\nexit 0\n")
    python.chmod(0o755)
    return tmp_path


def run(box, script="install.ps1", state="good", *more):
    (box / "src/atlas/state").write_text(state)
    return subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(HERE / "tests/windows_stand_ins.ps1"), "-Box", str(box), "-Script", script, *more], capture_output=True, text=True, timeout=120)


def program(box):
    return box / "pf/Network Atlas"


@needs_powershell
def test_a_fresh_installation(box):
    said = run(box)
    assert said.returncode == 0, said.stdout + said.stderr
    assert (program(box) / "python/python.exe").is_file() and (program(box) / "uninstall.exe").is_file() and not (box / "pf/Network Atlas.new").exists()
    assert "URL=http://127.0.0.1:8095/" in (program(box) / "Network Atlas.url").read_text()
    calls, rules = (box / "calls").read_text(), (box / "rules").read_text().splitlines()
    assert f"run {program(box)}/python/python.exe" in calls.replace("\\", "/") and "as NT AUTHORITY\\LOCAL SERVICE" in calls
    assert len(rules) == 2 and all(r.replace("\\", "/").endswith("|Private Domain|" + str(program(box) / "python/python.exe")) for r in rules)
    assert (box / "state").read_text().strip() == "Running"


@needs_powershell
def test_a_firewall_rule_that_is_refused_is_named_and_the_other_one_stays(box):
    (box / "policy").touch()
    said = run(box)
    assert said.returncode == 0 and "DHCP requests' could not be set" in " ".join((said.stdout + said.stderr).split())
    assert [r.split("|")[0] for r in (box / "rules").read_text().splitlines()] == ["Network Atlas: mDNS and UPnP"]


@needs_powershell
def test_an_update_keeps_the_options_and_the_data(box):
    assert run(box, "install.ps1", "good", "-Options", "--listen 127.0.0.1 --port 8097").returncode == 0
    (box / "pd/Network Atlas/atlas.db").write_text("mine")
    said = run(box, "install.ps1", "good, new", "-KeepOptions")
    assert said.returncode == 0, said.stdout + said.stderr
    assert "--port 8097" in (box / "task").read_text() and "8097" in (program(box) / "Network Atlas.url").read_text()
    assert (program(box) / "atlas/state").read_text() == "good, new" and (box / "pd/Network Atlas/atlas.db").read_text() == "mine"
    assert run(box, "install.ps1", "good", "-KeepOptions", "-Options", "--port 8098").returncode == 0
    assert "--port 8098" in (box / "task").read_text() and "8097" not in (box / "task").read_text()


@needs_powershell
def test_an_update_that_does_not_start_brings_the_earlier_version_back(box):
    assert run(box).returncode == 0
    assert run(box, "install.ps1", "broken", "-KeepOptions").returncode != 0
    assert (program(box) / "atlas/state").read_text() == "good" and (box / "state").read_text().strip() == "Running"
    assert (box / "rules").is_file() and not (box / "pf/Network Atlas.new").exists()


@needs_powershell
def test_failures_of_a_first_installation_leave_nothing(box):
    assert run(box, "install.ps1", "broken").returncode != 0
    assert list((box / "pf").iterdir()) == [] and not (box / "task").exists() and not (box / "rules").exists()
    (box / "foreign").touch()
    said = run(box)
    assert said.returncode != 0 and "used by another program" in said.stdout + said.stderr
    (box / "foreign").unlink()
    (box / "src/python/python.exe").write_text("#!/bin/sh\nexit 1\n")
    said = run(box)
    assert said.returncode != 0 and "does not run on this computer" in said.stdout + said.stderr and list((box / "pf").iterdir()) == []


@needs_powershell
def test_the_script_in_place_of_the_setup_program_keeps_the_way_out(box):
    """And the setup program takes over an installation made by the script."""
    assert run(box).returncode == 0
    shutil.rmtree(box / "src/python")
    (box / "src/uninstall.exe").unlink()
    tools = box / "tools"
    tools.mkdir()
    (tools / "python.exe").write_text('#!/bin/sh\ncase "$1 $2" in "-c import"*) echo "$0";; "-m venv") mkdir -p "$3/Scripts"; cp "$0" "$3/Scripts/python.exe";; esac\n')
    (tools / "python.exe").chmod(0o755)
    path = os.environ["PATH"]
    os.environ["PATH"] = f"{tools}:{path}"
    try:
        said = run(box)
    finally:
        os.environ["PATH"] = path
    assert said.returncode == 0, said.stdout + said.stderr
    assert (program(box) / "uninstall.exe").is_file() and (program(box) / "venv").is_dir() and not (program(box) / "python").exists()
    (box / "src/python").mkdir()
    (box / "src/python/python.exe").write_text("#!/bin/sh\nexit 0\n")
    (box / "src/python/python.exe").chmod(0o755)
    assert run(box, "install.ps1", "good", "-KeepOptions").returncode == 0
    assert (program(box) / "python").is_dir() and not (program(box) / "venv").exists()


@needs_powershell
@pytest.mark.parametrize("data", [False, True])
def test_uninstalling(box, data):
    assert run(box).returncode == 0
    (box / "pd/Network Atlas/atlas.db").write_text("mine")
    said = run(box, "uninstall.ps1", "good", *(["-Data"] if data else []))
    assert said.returncode == 0, said.stdout + said.stderr
    assert list((box / "pf").iterdir()) == [] and not (box / "task").exists() and not (box / "rules").exists()
    assert (box / "pd/Network Atlas/atlas.db").exists() is not data
    assert run(box, "uninstall.ps1").returncode == 0  # twice does no harm


def test_the_check_of_the_packages_sees_what_is_missing(tmp_path):
    pytest.importorskip("packaging")
    import sys
    info = tmp_path / "click-8.5.1.dist-info"
    info.mkdir()
    (info / "METADATA").write_text('Metadata-Version: 2.1\nName: click\nVersion: 8.5.1\nRequires-Dist: colorama; platform_system == "Windows"\nRequires-Dist: nothing; sys_platform == "linux"\n')
    check = [sys.executable, str(HERE / "windows/check.py"), str(tmp_path)]
    said = subprocess.run(check, capture_output=True, text=True)
    assert said.returncode == 1 and "click needs colorama" in said.stderr and "nothing;" not in said.stderr
    more = tmp_path / "colorama-0.4.6.dist-info"
    more.mkdir()
    (more / "METADATA").write_text("Metadata-Version: 2.1\nName: colorama\nVersion: 0.4.6\n")
    assert subprocess.run(check, capture_output=True).returncode == 0
