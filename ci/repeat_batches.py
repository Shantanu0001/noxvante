"""Repeat short jobs, mixing healthy and incomplete batches. Linux only."""
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from hashlib import sha256


def main():
    app = Path("dist/noxvante.pyz")
    template = list(map(json.loads, Path("examples/dns.jsonl").read_text().splitlines()))
    t0 = monotonic()
    durations = []
    with TemporaryDirectory() as directory:
        root = Path(directory)
        normal = root/"normal"
        bad = root/"missing"
        with normal.open("w") as a, bad.open("w") as b:
            for i in range(1000):
                for j, item in enumerate(template):
                    row = {**item, "ts": item["ts"]+i*300}
                    print(json.dumps(row),file=a)
                    if j == 0:
                        row.pop("rcode",None)
                        row.pop("rcode_name",None)
                    print(json.dumps(row),file=b)
        good = rejected = 0
        digests = set()
        for i in range(60):
            fail = i%5 == 0
            target = root/"result"
            start = monotonic()
            p = subprocess.run([sys.executable,"-I","-S",str(app),"detect",str(bad if fail else normal),
                                "--config","examples/replay.toml","--watch","examples/watch.tsv",
                                "--output",str(target)], env=dict(os.environ,TMPDIR=directory),
                               capture_output=True,timeout=60)
            durations.append(monotonic()-start)
            last = json.loads(p.stderr.splitlines()[-1])
            if fail:
                if p.returncode != 3 or last.get("failed") != ["missing"] or target.exists():
                    raise RuntimeError("quality failure published output")
                rejected += 1
            else:
                if p.returncode or last.get("reviews") != 3000:
                    raise RuntimeError("valid job failed")
                digests.add(sha256(target.read_bytes()).hexdigest())
                target.unlink()
                good += 1
            if set(root.iterdir()) != {normal,bad}:
                raise RuntimeError("staging files left behind")
        if len(digests) != 1:
            raise RuntimeError("inconsistent batches")
        print(json.dumps(dict(app_sha256=sha256(app.read_bytes()).hexdigest(),
                              seconds=monotonic()-t0, completed=good, rejected=rejected,
                              input_events_per_job=26000, output_digests=len(digests),
                              max_child_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                              job_seconds=durations),indent=2))


if __name__ == "__main__":
    main()
