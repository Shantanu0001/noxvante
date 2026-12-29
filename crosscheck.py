"""Independent differential test. Requires libpsl with Unicode support."""
from collections import Counter
import ctypes as c
from ctypes.util import find_library
import json
from domains import DEFAULT_LIST, Suffixes, Invalid, canonical


def run():
    path = find_library("psl")
    if not path:
        raise SystemExit("This optional check requires libpsl.")
    lib = c.CDLL(path)
    lib.psl_load_file.argtypes = [c.c_char_p]
    lib.psl_load_file.restype = c.c_void_p
    lib.psl_registrable_domain.argtypes = [c.c_void_p, c.c_char_p]
    lib.psl_registrable_domain.restype = c.c_char_p
    lib.psl_free.argtypes = [c.c_void_p]
    lib.psl_free.restype = None
    lib.psl_get_version.restype = c.c_char_p
    ctx = lib.psl_load_file(bytes(DEFAULT_LIST))
    if not ctx:
        raise SystemExit("libpsl could not read the snapshot")
    p = Suffixes()
    counts = Counter()
    errors = []
    # Test the suffix boundary itself and two depths above it.
    try:
        for line in DEFAULT_LIST.read_text(encoding="utf-8").splitlines():
            if line.startswith("//") or not line:
                continue
            base = line.removeprefix("!").replace("*.", "zone.")
            for prefix in ("", "audit.", "www.audit."):
                raw = prefix + base
                if "." not in raw:
                    continue
                host = canonical(raw)
                expected = lib.psl_registrable_domain(ctx, host.encode())
                expected = expected.decode() if expected else None
                try:
                    actual = p.site(host)[0]
                except Invalid:
                    actual = None
                counts["cases"] += 1
                counts["registrable" if expected else "suffix_only"] += 1
                if expected != actual:
                    errors.append([host, expected, actual])
                if expected and expected.split(".")[0] != host.split(".")[0]:
                    counts["first_label_disagreements_on_registrable"] += 1
    finally:
        lib.psl_free(ctx)
    print(json.dumps(dict(libpsl=lib.psl_get_version().decode(), psl_sha256=p.digest,
                          rules=p.size, wildcard=len(p.wild), exceptions=len(p.exceptions),
                          **counts, differences=len(errors), first_differences=errors[:5]), indent=2))
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(run())
