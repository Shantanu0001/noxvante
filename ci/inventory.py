"""Build a deterministic CycloneDX inventory of the actual release files."""
import json
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
import re


def digest(data):
    return [{"alg":"SHA-256","content":sha256(data).hexdigest()}]


def component(kind,name,ref,**values):
    return {"type":kind,"name":name,"bom-ref":ref,**values}


version = re.fullmatch(r'__version__ = "([0-9.]+)"', Path("idna/package_data.py").read_text().strip())[1]
purl = "pkg:pypi/idna@"+version
app = Path("dist/noxvante.pyz")
with ZipFile(app) as bundle:
    release = re.search(rb'^VERSION = "([0-9]+[.][0-9]+[.][0-9]+)"$', bundle.read('dga.py'), re.M)
    if release is None:
        raise SystemExit("Expected a numeric release version")
    release = release[1].decode('ascii')
main = component("application","NOXVANTE","noxvante",version=release,licenses=[{"license":{"id":"Apache-2.0"}}],hashes=digest(app.read_bytes()))
with ZipFile(app) as z:
    vendor = component("library","idna",purl,version=version,purl=purl,
                       licenses=[{"license":{"id":"BSD-3-Clause"}}],
                       components=[component("file",n,n,hashes=digest(z.read(n)))
                                   for n in z.namelist() if n.startswith("idna/")])
    psl = component("file","Mozilla PSL","psl",hashes=digest(z.read("public_suffix_list.dat")),
                    version="fb7b2f6c14cfb03225337305b59adbc9a0fadc1e",
                    licenses=[{"license":{"id":"MPL-2.0"}}])
bom = dict(bomFormat="CycloneDX",specVersion="1.6",version=1,metadata={"component":main},
           components=[vendor,psl],dependencies=[{"ref":"noxvante","dependsOn":[purl,"psl"]}])
Path("dist/sbom.cdx.json").write_text(json.dumps(bom,indent=2)+"\n")
Path("ci/inventory.txt").write_text(f"idna=={version}\n")
