"""Recheck three specific historical CTU DNS logs offline. No accuracy labels."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import stat
import subprocess as sp
import sys
import tempfile

POLICY = "901a31346813b8721a0c3e7bd7e5fe366793f8fffa648eabb305dc8a2d4f28c3"
APP = "f2816012e36dc62b226f44c893457533cc49633bdc0a60b295d1fcc186dd0cc6"
SBOM = "5b7848ead8866397c8947cbc200991da8956b54a171a2a8a236cdeb8056f616a"
PYTHON = sys.executable
SAFE = dict(PATH="/usr/bin:/usr/sbin:/bin", LC_ALL="C", TZ="UTC")


class Stop(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Stop(reason)


def note(label, **values):
    print(label, json.dumps(values, sort_keys=True), flush=True)


SOURCES = {
    "N4": ("CTU-Normal-4-only-DNS", 3029, "f6e1c0901a6ece922cf97c04ec138ec1b6189895bccba68c892ef17656f73e38"),
    "25-3": ("CTU-Malware-Capture-Botnet-25-3", 2680, "a77b098db267af909b18fd1344a5a962424e1fdf6d0be56dc41543e993b24af1"),
    "83-1": ("CTU-Malware-Capture-Botnet-83-1", 5553, "ca1018bb526cedc6f2c8119f3855dca2ce193a4c5b57e47fd389fdda17ecef76"),
}
LIMIT = 1024 * 1024
FIELDS = ("ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto trans_id query qclass "
          "qclass_name qtype qtype_name rcode rcode_name AA TC RD RA Z answers TTLs rejected").split()


def digest(b):
    return hashlib.sha256(b).hexdigest()


# These are replay identities, never ground truth.
NORMALIZED = {
    "N4": "c3ea4f0a6b56b0ad5f0e05fc4a2fd7645cb4a95ecba60fe0025ec6a505fc54aa",
    "25-3": "66fedfcf8837488fffa7cf7ff48ff33f4e66fdcf59dba89f98aa8b923160ebe4",
    "83-1": "d04263e69c4513b7874fa5be35a89b8883e3cf81d263d1ed654a24773d04bda1",
}


def read_log(path):
    require(path.is_file() and not path.is_symlink(), "Expected a regular log without links")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as reader:
        meta = os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode) and 0 < meta.st_size <= LIMIT,
                "Expected a small regular DNS log")
        data = reader.read(LIMIT + 1)
        require(len(data) == meta.st_size, "File size changed during read")
        return data


def prepare(key, data):
    require(0 < len(data) <= LIMIT, "Unexpected source size")
    name, count, pin = SOURCES[key]
    note("INPUT", source=name, bytes_read=len(data), raw_sha256=digest(data))
    require(digest(data) == pin, key + " source text differs. Stop and review provenance.")
    lines = data.decode("ascii").splitlines()
    require(len(lines) == count + 9 and lines[6].split("\t") == ["#fields", *FIELDS]
            and lines[-1].startswith("#close\t"), "Changed Bro schema")
    events, excluded, clients, codes = [], Counter(), set(), Counter()
    for line in lines[8:-1]:
        fields = line.split("\t")
        require(len(fields) == len(FIELDS), "Unexpected column count")
        row = dict(zip(FIELDS, fields))
        if row["id.resp_p"] != "53":
            excluded["outside_port_53"] += 1
            continue
        if row["proto"] != "udp":
            excluded["non_udp"] += 1
            continue
        if row["qclass"] != "1" or row["qtype"] not in ("1", "28"):
            excluded["other_class_or_type"] += 1
            continue
        ts = row["ts"]
        require(re.fullmatch(r"[0-9]+\.[0-9]+", ts) and row["query"] != "-", "Unusable transaction")
        clients.add(row["id.orig_h"])
        item = {"id.orig_h": row["id.orig_h"], "query": row["query"]}
        number, label = row["rcode"], row["rcode_name"]
        if number == "-" and label == "-":
            codes["unanswered"] += 1
        else:
            require((number, label) in {("0", "NOERROR"), ("2", "SERVFAIL"), ("3", "NXDOMAIN")},
                    "Unexpected response fields")
            codes[label] += 1
            item.update(rcode=int(number), rcode_name=label)
        # Keep the exact decimal seconds through the detector's bucket calculation.
        fields_json = json.dumps(item, sort_keys=True, separators=(",", ":"))
        events.append('{"ts":' + ts + ',' + fields_json[1:] + "\n")
    require(len(clients) == 1 and len(events) + sum(excluded.values()) == count, "Cohort mismatch")
    note("SCOPE", sample=key, clock="Unix" if key == "N4" else "trace-relative",
         total=count, selected=len(events), excluded=dict(excluded), responses=dict(codes))
    return "".join(events).encode("ascii"), codes


# Regression expectations from the exploratory replay. Never used as labels.
EFFECTIVE = "5fe6034148f22f74e20404c69c5d91820f4974db8fa9176faa32b27d440ede9b"
EXPECTED = {"N4": (3029, 4, 24, 0), "25-3": (2673, 0, 17, 17)}


def reconcile(key, data, codes, dest, end):
    *windows, summary = [json.loads(line) for line in dest.read_bytes().splitlines()]
    n = summary["input"]
    require(end["event"] == "completed" and end["input_sha256"] == n["sha256"] == digest(data)
            and end["config_sha256"] == summary["config_sha256"] == POLICY
            and end["policy_sha256"] == EFFECTIVE and summary["quality"] == end["quality"]
            and n["accepted"] == end["accepted"] and n["rejected"] == end["rejected"]
            and n["accepted"] + n["rejected"] == end["lines"] == n["lines"] == sum(codes.values())
            and n["ignored"] == end["ignored"] == 0 and not n["excluded"] and not end["excluded"]
            and len(windows) == summary["windows"] == end["windows"]
            and sum(w["review"] for w in windows) == summary["reviews"] == end["reviews"],
            "Counts or audit mismatch")
    observed = (n["lines"], n["rejected"], len(windows), end["reviews"])
    require(observed == EXPECTED[key], key + " differs from pilot")
    # Independently bin the accepted transaction timestamps using integer seconds.
    # The four single-label questions in N4 must be the only rejected records.
    groups, rejected = {}, []
    for i, line in enumerate(data.splitlines(), 1):
        event = json.loads(line, parse_float=str)
        if "." not in event["query"]:
            rejected.append([i, "single_label_or_numeric_suffix"])
            continue
        start = int(event["ts"].split(".")[0]) // 300 * 300
        groups.setdefault(start, Counter())[event.get("rcode_name", "unanswered")] += 1
    require(len(rejected) == n["rejected"] and rejected == n["first_rejections"],
            "Unexpected rejected records")
    require(set(groups) == {w["start"] for w in windows} and len(groups) == len(windows),
            "Bucket mismatch")
    for w in windows:
        c = groups[w["start"]]
        require(w["end"] == w["start"] + 300 and w["events"] == sum(c.values())
                and w["answered"] == w["events"] - c["unanswered"]
                and w["nxdomain"] == c["NXDOMAIN"] and w["noerror"] == c["NOERROR"]
                and w["other_response"] == c["SERVFAIL"] and w["missing_response"] == c["unanswered"],
                "Per-window response accounting differs")
        burst = w["distinct_nx_sites"] >= 10 and w["answered"] > 0 and 2*w["nxdomain"] >= w["answered"]
        require(w["review"] == burst and w["reasons"] == (["distinct_nxdomain_burst"] if burst else []),
                "Unexpected review decision")
    require(end["missing_responses"] == codes["unanswered"]
            and max(w["distinct_nx_sites"] for w in windows) == {"N4": 0, "25-3": 199}[key],
            "Missing count or peak site count differs")
    note("RESULT", sample=key, accepted=n["accepted"], rejected=n["rejected"],
         reasons=n["rejection_reasons"], windows=len(windows), reviews=end["reviews"],
         missing=end["missing_responses"], peak_nx_sites=max(w["distinct_nx_sites"] for w in windows),
         normalized_sha256=digest(data), policy_sha256=end["policy_sha256"], quality=end["quality"])


def evaluate(key, raw, root, lab, env):
    data, codes = prepare(key, raw)
    require(digest(data) == NORMALIZED[key], "Normalized transactions differ")
    src, dest = lab/(key+".jsonl"), lab/(key+".summary")
    src.write_bytes(data)
    cmd = [PYTHON, "-I", "-S", "dist/noxvante.pyz", "detect", str(src),
           "--config", "deploy/pilot.toml", "--output", str(dest), "--all"]
    result = sp.run(cmd, cwd=root, env=env, timeout=60, stdin=sp.DEVNULL, capture_output=True)
    expected_status = 3 if key == "83-1" else 0
    require(result.returncode == expected_status and not result.stdout,
            key + " unexpected managed status " + str(result.returncode))
    start, end = map(json.loads, result.stderr.splitlines())
    require(start["event"] == "started" and start["run"] == end["run"] and end["audit_schema"] == 2
            and end["build_sha256"] == APP and end["status"] == result.returncode
            and end["version"] == "1.0.2-dev", "Audit identity failed")
    if result.returncode:
        require(end["event"] == "failed" and end["reason"] == "quality_limit"
                and end["failed"] == ["missing"] and not os.path.lexists(dest)
                and codes["unanswered"] == 170 and sum(codes.values()) == 3251
                and end["ratios"] == {"fallback": 0, "missing": 170/3251, "rejected": 0},
                "Unexpected policy failure")
        note("WITHHELD", sample=key, failed=end["failed"], ratios=end["ratios"], published=False,
             normalized_sha256=digest(data))
        return
    reconcile(key, data, codes, dest, end)



def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path, help="Contains N4.log, 25-3.log and 83-1.log")
    folder = parser.parse_args().directory
    require(os.getuid() == os.geteuid() != 0 and sys.flags.isolated and sys.flags.no_site,
            "Use python3 -I -S as an ordinary user")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    root = Path(__file__).resolve().parents[1]
    for rel, pin in (("dist/noxvante.pyz", APP), ("dist/sbom.cdx.json", SBOM),
                     ("deploy/pilot.toml", POLICY)):
        require(digest((root / rel).read_bytes()) == pin, "Build or policy differs")
    require(folder.is_dir() and not folder.is_symlink(), "Expected a local directory")
    with tempfile.TemporaryDirectory(prefix="noxvante-ctu-") as tmp:
        env = dict(SAFE, HOME=tmp, TMPDIR=tmp, XDG_CONFIG_HOME=tmp, XDG_CACHE_HOME=tmp)
        for key in SOURCES:
            evaluate(key, read_log(folder / (key + ".log")), root, Path(tmp), env)
    print("PASS  Historical replay matched. No independent window labels or accuracy estimate.")


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit("STOP  " + str(exc))
    except (OSError, sp.SubprocessError, ValueError, KeyError, IndexError, TypeError) as exc:
        sys.exit("STOP  " + type(exc).__name__ + " during historical replay. Records omitted.")
