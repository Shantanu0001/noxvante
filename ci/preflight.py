"""Check an extracted release against the manifest. Run before using the files.
Verify the external archive hash before executing this file. The bundled key alone cannot establish identity.
"""
from hashlib import sha256
from pathlib import Path, PurePosixPath
from zipfile import ZipFile
import ast
import json
import re
import stat
import subprocess
import sys

source = sys.argv[1:] == ["--source"]
if sys.argv[1:] and not source:
    sys.exit("Usage: python3 -I -S ci/preflight.py [--source]")
if not source and not Path("SHA256SUMS").is_file():
    sys.exit("Run from an extracted release root with SHA256SUMS.")


def require(ok, message):
    if not ok:
        sys.exit(message)


# The explicit source workflow scans a checkout after a local rebuild.
# It cannot verify a release signature. Never infer this mode from missing files.
if source:
    entries = Path("ci/source-files.txt").read_text("ascii").splitlines()
    require(entries == sorted(set(entries)), "Duplicate or unsorted source list")
    expected = dict.fromkeys(entries)
    expected["dist/noxvante.pyz"] = None
else:
    for keyfile in ("SHA256SUMS","SHA256SUMS.sig","release.pub"):
        item=Path(keyfile)
        require(not item.is_symlink() and item.is_file() and item.stat().st_size <= 65536,
                "Unexpected manifest, signature or key")
    require(Path("SHA256SUMS.sig").stat().st_size == 64, "Wrong signature length")
    result=subprocess.run(["/usr/bin/openssl","pkeyutl","-verify","-pubin","-inkey","release.pub",
                           "-rawin","-in","SHA256SUMS","-sigfile","SHA256SUMS.sig"],
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
                          env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
    require(result.returncode==0, "Manifest signature failed")
    expected = {}
    for line in Path("SHA256SUMS").read_text("ascii").splitlines():
        digest, name = line.split("  ", 1)
        require(re.fullmatch("[0-9a-f]{64}", digest) and name not in expected, "Bad manifest")
        require(name not in ("SHA256SUMS", "SHA256SUMS.sig") and re.fullmatch(r"[A-Za-z0-9_./@-]+", name), "Unexpected manifest path")
        expected[name] = digest
    require("release.pub" in expected, "Key is absent from manifest")
    expected["SHA256SUMS"] = None
    expected["SHA256SUMS.sig"] = None
file_set = set()
def files(directory):
    for path in directory.iterdir():
        if source and path == Path(".git") and path.is_dir() and not path.is_symlink():
            continue
        yield path
        if path.is_dir() and not path.is_symlink():
            yield from files(path)


for path in files(Path(".")):
    require(not path.is_symlink(), "Symlinks are outside the release profile")
    if not path.is_dir():
        require(path.is_file() and path.stat().st_nlink == 1, "Special or linked file")
        file_set.add(path.as_posix())
require(file_set == set(expected), "Extra or missing file in the distribution")
checks = {
    "private material": rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|-{5}BEGIN PGP PRIVATE",
    "service credentials": rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[a-zA-Z0-9-]{20,}|glpat-[A-Za-z0-9_-]{16,}|sk-[a-zA-Z0-9_-]{30,}|AIza[A-Za-z0-9_-]{35}",
    "embedded authorization": rb"(?i)https?://[^\s/]+:[^\s/]+@|authorization:\s*(?:basic|bearer)\s+\S{10,}|eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.",
    "inline secret": rb"""(?i)\b(?:password|passwd|access_token|api_key|secret_key|client_secret)\s*[:=]\s*['"][^'"]{6,}""",
    "machine path": rb"(?i)(?:/home/|/root/|/workspace/|[a-z]:\\users\\)[A-Za-z0-9_-]+",
    "private IPv4": rb"(?<![.\d])(?:10\.\d+|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![.\d])",
}
blocked = {".cap", ".pcap", ".pcapng", ".pem", ".p12", ".key", ".pfx", ".db", ".sqlite", ".log",
           ".pyc", ".env", ".cms", ".zip", ".pdf", ".png", ".jpg", ".bak", ".swp", ".exe"}
checked, issues = 0, []


def inspect(name, buf):
    global checked
    checked += 1
    path = PurePosixPath(name)
    require(not path.is_absolute() and ".." not in path.parts and "\\" not in name and
            (name in (".gitignore", ".gitattributes", ".github/workflows/verify.yml",
                      ".github/dependabot.yml", ".github/pull_request_template.md") or
             all(not x.startswith(".") for x in path.parts)) and
            path.suffix.lower() not in blocked, "Unexpected filename or file class")
    if name in ("dist/noxvante.pyz", "SHA256SUMS.sig"):
        return
    text = buf.decode("utf8")
    if "\0" in text or any(c in text for c in "\u202a\u202b\u202d\u202e\u2066\u2067\u2068\u2069"):
        issues.append((name, "unexpected control character"))
    for reason, regex in checks.items():
        if re.search(regex, buf):
            issues.append((name, reason))
    if name.endswith(".py"):
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in ("exec", "eval"):
                    issues.append((name, "dynamic execution"))
                if any(k.arg == "shell" for k in node.keywords):
                    issues.append((name, "shell execution"))
    elif name.endswith(".json"):
        json.loads(text)
    elif name.endswith(".jsonl"):
        for line in text.splitlines():
            json.loads(line)
    elif name.endswith(".md"):
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            if not target.startswith(("https://", "http://", "#")):
                resolved = (Path(name).parent / target).resolve()
                require(resolved.is_relative_to(Path.cwd()) and resolved.is_file(), "Broken local link")


for name, digest in expected.items():
    data = Path(name).read_bytes()
    require(digest is None or sha256(data).hexdigest() == digest, "File digest mismatch")
    inspect(name, data)
with ZipFile("dist/noxvante.pyz") as app:
    require(len(app.infolist()) == 24 and not app.comment and
            all(x.compress_type == 0 and x.file_size <= 1048576 and not x.extra and not x.comment
                for x in app.infolist()), "Unexpected zipapp layout")
    require(app.testzip() is None and len(app.namelist()) == len(set(app.namelist())), "Bad zipapp")
    for member in app.infolist():
        require(not stat.S_ISLNK(member.external_attr >> 16), "Linked member")
        raw = app.read(member)
        inspect(member.filename, raw)
        if member.filename == "__main__.py":
            require(raw == b"from dga import main\nraise SystemExit(main())\n", "Unexpected entry point")
        else:
            require(member.filename in expected and raw == Path(member.filename).read_bytes(), "Source mismatch")
print(json.dumps(dict(signature_verified=not source, outer_files=len(expected), nested_files=checked-len(expected), flags=issues)))
sys.exit(int(bool(issues)))
