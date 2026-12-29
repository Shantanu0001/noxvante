"""Linux batch load test. All names are reserved examples. No network traffic."""
from hashlib import sha256
import json
from pathlib import Path
import platform
import resource
import sqlite3
import statistics
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

APP = Path("dist/noxvante.pyz")
CLIENTS, PERIODS, EVENTS = 1024, 32, 32


def exercise():
    with TemporaryDirectory() as folder:
        path = Path(folder)/"dns.jsonl"
        with path.open("w", encoding="ascii", buffering=1024*1024) as f:
            for w in range(PERIODS):
                for n in range(EVENTS):
                    for k in range(CLIENTS):
                        host = ("watch.example.net" if k % 16 == 0 and n == 0
                                else f"node-{w}-{k}-{n}.example.org")
                        ip = f"2001:db8::{k+1:x}"
                        ts = 1798329600+w*300+n
                        f.write(f'{{"ts":{ts},"id.orig_h":"{ip}","query":"{host}","rcode":{3 if n%4==3 else 0}}}'+"\n")
        elapsed, digests = [], set()
        expected = CLIENTS*PERIODS*EVENTS
        for i in range(3):
            dest = Path(folder)/f"run{i}.jsonl"
            t0 = time.monotonic()
            p = subprocess.run([sys.executable,"-I","-S",str(APP),"detect",str(path),
                                "--config","examples/replay.toml","--watch","examples/watch.tsv",
                                "--output",str(dest)],capture_output=True,check=True)
            elapsed.append(time.monotonic()-t0)
            raw = dest.read_bytes()
            digests.add(sha256(raw).hexdigest())
            records = raw.splitlines()
            report = json.loads(records[-1])
            if (report["input"]["accepted"],report["windows"],report["reviews"],
                report["watchlist_exact"],report["distinct_nxdomain_burst"],len(records)-1) != (
                    expected, CLIENTS*PERIODS, 2048, 2048, 0, 2048):
                raise RuntimeError("batch count mismatch")
            for record in records[:-1]:
                row = json.loads(record)
                if (row["events"],row["nx_fraction"],row["reasons"]) != (32,0.25,["watchlist_exact"]):
                    raise RuntimeError("incorrect sample window")
            if p.stdout or json.loads(p.stderr.splitlines()[-1])["status"] != 0:
                raise RuntimeError("audit mismatch")
        if len(digests) != 1:
            raise RuntimeError("output drift")
        print(json.dumps(dict(python=platform.python_version(), sqlite=sqlite3.sqlite_version,
                              system=platform.system(), machine=platform.machine(),
                              app_sha256=sha256(APP.read_bytes()).hexdigest(),
                              output_sha256=digests.pop(), seconds=elapsed,
                              median_events_per_second=expected/statistics.median(elapsed),
                              max_child_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                              identical_runs=3, summary=report), indent=2))


if __name__ == "__main__":
    exercise()
