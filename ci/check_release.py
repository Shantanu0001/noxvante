"""Verify the SBOM, fixture outputs and the exact application used in testing."""
from hashlib import sha256
from pathlib import Path
import json
import subprocess
import sys
import zipfile

app = Path("dist/noxvante.pyz")
bom = json.loads(Path("dist/sbom.cdx.json").read_text())
app_digest = sha256(app.read_bytes()).hexdigest()
load = json.loads(Path("evidence/load.json").read_text())


def check(condition, message):
    if not condition:
        raise SystemExit(message)


check(app_digest == bom["metadata"]["component"]["hashes"][0]["content"], "SBOM mismatch")
check(app_digest == load["app_sha256"], "Load evidence from another build")
with zipfile.ZipFile(app) as z:
    check(z.testzip() is None, "Corrupt zipapp")
    for item in bom["components"][0]["components"]:
        check(sha256(z.read(item["name"])).hexdigest() == item["hashes"][0]["content"], "IDNA mismatch")
    check(sha256(z.read("public_suffix_list.dat")).hexdigest() == bom["components"][1]["hashes"][0]["content"],
          "PSL mismatch")
for name, args in [
        ("hosts.jsonl", ["analyze","examples/hosts.txt","--details"]),
        ("windows.jsonl", ["detect","examples/dns.jsonl","--min-sites","3","--watch","examples/watch.tsv",
                           "--truth","examples/truth.jsonl","--all"]),
        ("example.rules", ["rules","examples/watch.tsv"])]:
    actual = subprocess.check_output([sys.executable,"-I","-S",str(app),*args])
    check(actual == (Path("evidence")/name).read_bytes(), f"{name} mismatch")
print("Bundled dependencies, application and output comparisons passed.")
