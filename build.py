"""Offline zipapp build. Run with python3 -I -S build.py from a clean tree."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from zipfile import ZipFile, ZipInfo

SOURCES = ("dga.py", "domains.py", "ops.py", "telemetry.py", "research.py",
           "learning.py", "privacy.py", "intel.py", "LICENSE", "NOTICE", "licenses/public_suffix.md")
VENDOR = ("__init__.py", "__main__.py", "cli.py", "codec.py", "compat.py", "core.py",
          "idnadata.py", "intranges.py", "package_data.py", "uts46data.py", "LICENSE.md", "py.typed")
LOCK = "4a935284b9868e39892d2e22dd667ed04d35f4bb8182c37d0d7eac6572ffe127"


def read(path):
    source = Path(path)
    if source.is_symlink() or not source.is_file() or source.stat().st_size > 2**20:
        raise ValueError("Expected an ordinary, bounded build input")
    return source.read_bytes()


def artifact():
    raw = read("ci/inputs.lock.json")
    if sha256(raw).hexdigest() != LOCK:
        raise ValueError("Dependency lock differs from the reviewed lock")
    pins = json.loads(raw)["files"]
    vendor = Path("idna")
    if (vendor.is_symlink() or Path("licenses").is_symlink() or Path("ci").is_symlink()
            or {x.name for x in vendor.iterdir()} != set(VENDOR)):
        raise ValueError("Unexpected dependency layout. Build from clean source.")
    expected = {"idna/" + name for name in VENDOR} | {"public_suffix_list.dat"}
    if set(pins) != expected:
        raise ValueError("Unexpected dependency set")
    items = {name: read(name) for name in SOURCES}
    for name in sorted(pins):
        data = read(name)
        if sha256(data).hexdigest() != pins[name]:
            raise ValueError("Dependency bytes differ from lock")
        if name != "idna/py.typed":
            items[name] = data
    items["__main__.py"] = b"from dga import main\nraise SystemExit(main())\n"
    memory = BytesIO()
    with ZipFile(memory,"w") as app:
        for name, content in sorted(items.items()):
            member = ZipInfo(name, (2026, 12, 29, 0, 0, 0))
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            app.writestr(member, content)
    return memory.getvalue()


def build(dest):
    data = artifact()
    path = Path(dest)
    if path.parent.is_symlink():
        raise ValueError("Refusing a linked build directory")
    if path.exists() or path.is_symlink():
        if read(path) != data:
            raise ValueError("Build mismatch. Existing artifact preserved.")
    else:
        with path.open("xb") as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
    return sha256(data).hexdigest()


if __name__ == "__main__":
    dest = Path("dist/noxvante.pyz")
    dest.parent.mkdir(exist_ok=True)
    print(build(dest), dest)
