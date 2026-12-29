"""Does the folder hold everything its packages need on Windows? pip looks at the computer it runs on, and that is Linux here."""
import sys
from importlib.metadata import distributions

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

there = {canonicalize_name(d.metadata["Name"]): d for d in distributions(path=[sys.argv[1]])}
where = {**default_environment(), "sys_platform": "win32", "platform_system": "Windows", "os_name": "nt", "platform_machine": "AMD64", "extra": ""}
wrong = []
for name, dist in there.items():
    for need in map(Requirement, dist.requires or []):
        if need.marker is None or need.marker.evaluate(where):
            got = there.get(canonicalize_name(need.name))
            if got is None or not need.specifier.contains(got.version, prereleases=True):
                wrong.append(f"{name} needs {need}, there is {got.version if got else 'nothing'}")
if wrong or not there:
    sys.exit("\n".join(wrong) or "the folder is empty")
print(f"{len(there)} packages, complete for Windows")
