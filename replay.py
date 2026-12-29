"""Re-run examples, compare frozen results, and print a small policy sensitivity table."""
import json
from pathlib import Path
import subprocess
import sys

WATCH = ["--watch", "examples/watch.tsv"]
LAB = ["detect", "examples/dns.jsonl", "--truth", "examples/truth.jsonl", *WATCH]


def run(*args):
    return subprocess.check_output([sys.executable, "dga.py", *args], text=True)


def compare(name, args):
    actual = run(*args)
    reference = (Path("evidence")/name).read_text(encoding="utf8")
    if actual != reference:
        raise SystemExit(f"Mismatch with {name}. Check fixture line endings, suffix snapshot and runtime.")


def main():
    compare("hosts.jsonl", ["analyze", "examples/hosts.txt", "--details"])
    compare("windows.jsonl", [*LAB, "--min-sites", "3", "--all"])
    compare("example.rules", ["rules", "examples/watch.tsv"])
    print("Three output comparisons passed.")
    print("sites   ratio   reviews   TP   FP   TN   FN")
    for sites in (1, 2, 3, 10):
        for ratio in (0.4, 0.5, 0.8):
            r = json.loads(run(*LAB, "--summary-only", "--min-sites", str(sites), "--min-ratio", str(ratio)))
            c = r["evaluation"]["combined"]
            print(f"{sites:5}   {ratio:.2f}   {r['reviews']:7}  " +
                  "  ".join(f"{c[k]:3}" for k in ("tp","fp","tn","fn")))


if __name__ == "__main__":
    main()
