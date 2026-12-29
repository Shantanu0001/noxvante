"""Narrow source hygiene checks. Independent vulnerability review remains necessary."""
from pathlib import Path
import ast
import json
import re
from zipfile import ZipFile

pattern = re.compile(rb"-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----|AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{36,}|xox[baprs]-[a-zA-Z0-9-]{20,}")
files=0
bad=[]
with ZipFile("dist/noxvante.pyz") as z:
    for n in z.namelist():
        blob=z.read(n)
        if pattern.search(blob):
            bad.append(n)
        if not n.endswith(".py"):
            continue
        files+=1
        for node in ast.walk(ast.parse(blob)):
            if isinstance(node,ast.Import):
                roots=[a.name.split(".")[0] for a in node.names]
            elif isinstance(node,ast.ImportFrom):
                roots=[(node.module or "").split(".")[0]]
            else:
                roots=[]
            if set(roots)&{"socket","requests","urllib","http","ftplib","pickle","marshal","telnetlib"}:
                bad.append(n)
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id in ("exec","eval"):
                bad.append(n)
            if isinstance(node,ast.keyword) and node.arg=="shell":
                bad.append(n)
print(json.dumps({"scope":"packaged code, selected import and secret signatures only",
                  "python_files":files, "flagged":sorted(set(bad))},indent=2))
if bad:
    raise SystemExit(1)
