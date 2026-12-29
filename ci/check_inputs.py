"""Offline comparison with the two pinned public source artifacts, supplied by path."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import zipfile


def checked(path, digest):
    if path.is_symlink() or not path.is_file():
        raise SystemExit("Expected a regular input")
    with path.open("rb") as f:
        data=f.read(1_000_001)
    if len(data)>1_000_000 or hashlib.sha256(data).hexdigest()!=digest:
        raise SystemExit("Source hash mismatch")
    return data


def verify(wheel, suffixes):
    lock=json.loads(Path("ci/inputs.lock.json").read_text())
    binary=checked(wheel,lock["wheel"]["sha256"])
    src=checked(suffixes,lock["psl"]["upstream_sha256"])
    with zipfile.ZipFile(io.BytesIO(binary)) as z:
        items={n:z.read(n) for n in z.namelist() if n.startswith("idna/")}
        items["idna/LICENSE.md"]=z.read("idna-3.22.dist-info/licenses/LICENSE.md")
    lines=src.decode("utf-8").splitlines()
    kept=[line for i,line in enumerate(lines) if line and
          (i<10 or line.startswith("// ===") or not line.startswith("//"))]
    items["public_suffix_list.dat"]=("\n".join(kept)+"\n").encode()
    if set(items)!=set(lock["files"]):
        raise SystemExit("Component list mismatch")
    for name,blob in items.items():
        if blob!=checked(Path(name),lock["files"][name]):
            raise SystemExit("Component contents differ")
    print("Pinned wheel, license and suffix data agree with the release.")


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("wheel",type=Path)
    cli.add_argument("suffixes",type=Path)
    args=cli.parse_args()
    verify(args.wheel,args.suffixes)
