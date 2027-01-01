"""Manual Suricata 8 integration test. Only fixed example packets, local EVE and private scratch."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import runpy
import signal
import stat
import struct
import subprocess as sp
import sys
import tempfile
import traceback

ENGINE = Path("/usr/bin/suricata")
PYTHON = sys.executable
SAFE = dict(PATH="/usr/bin:/usr/sbin:/bin", LC_ALL="C", TZ="UTC")
NAMES = ("watch.example.net", "WaTcH.eXample.NET", "sub.watch.example.net", "watch.example.com")


class Stop(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Stop(reason)


def note(label, **values):
    print(label, json.dumps(values, sort_keys=True), flush=True)


def run(label, args, *, cwd, env, timeout, allowed=(0,)):
    with sp.Popen(args, cwd=cwd, env=env, stdin=sp.DEVNULL, stdout=sp.PIPE,
                  stderr=sp.PIPE, start_new_session=True) as p:
        try:
            out, err = p.communicate(timeout=timeout)
        except (sp.TimeoutExpired, KeyboardInterrupt) as exc:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
            raise Stop(label + " timed out or interrupted") from exc
    if p.returncode not in allowed and label.startswith("Suricata "):
        info = (out+b"\n"+err).decode("utf8","replace").replace(env["HOME"], "<tmp>")
        for line in info.splitlines()[-6:]:
            print("ENGINE", re.sub(r"[^ -~]", "?", line)[:250])
    require(p.returncode in allowed, f"{label} failed (exit {p.returncode})")
    return out, err


CONFIG = """%YAML 1.1
---
default-log-dir: .
stats:
  enabled: no
unix-command:
  enabled: no
logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      threaded: false
      types:
        - alert
        - dns:
            enabled: yes
            version: 3
            requests: yes
            responses: yes
            formats: [detailed]
app-layer:
  protocols:
    dns:
      udp:
        enabled: yes
        detection-ports:
          dp: 53
      tcp:
        enabled: yes
        detection-ports:
          dp: 53
"""


def app(root, env, args, expected=0):
    return run("NOXVANTE " + args[0], [PYTHON, "-I", "-S", "dist/noxvante.pyz", *args],
               cwd=root, env=env, timeout=40, allowed=(expected,))


def rules(root, env, lab):
    rule, _ = app(root, env, ["rules", "examples/watch.tsv"])
    require(rule == (root/"evidence/example.rules").read_bytes() and
            rule.count(b"alert dns ") == 1 and b"sid:9200011; rev:1;" in rule,
            "Generated rule does not match reviewed example")
    (lab/"example.rules").write_bytes(rule)
    source = (root/"examples/watch.tsv").read_bytes()
    for kind, payload, status, reason in (
        ("expired", source.replace(b"1767225600\t1893456000", b"1609459200\t1640995200"),
         3, b"inactive_rule_indicator"),
        ("duplicate", source + source.splitlines()[-1].replace(b"watch.example.net", b"other.example.net") + b"\n",
         2, b"duplicate_sid_or_host")):
        path = lab/(kind+".tsv")
        path.write_bytes(payload)
        out, err = app(root, env, ["rules", str(path)], status)
        require(not out and reason in err, "Unexpected " + kind + " rule handling")
    note("RULE", sid=9200011, revision=1, expired="rejected", duplicate_sid="rejected",
         sha256=hashlib.sha256(rule).hexdigest())


def samples(root):
    checks = runpy.run_path(str(root / "ci/suricata_check.py"))
    require(tuple(checks["QUESTIONS"]) == NAMES, "Unexpected query fixture")
    raw = checks["fixture"]()
    return raw, paired(raw)


def paired(raw):
    # Preserve the repository's four queries. Pair each one with an answer
    # using only example names and documentation IPv4 addresses, in memory.
    result = bytearray(raw[:24])
    pos = 24
    for i in range(4):
        sec, us, n, size = struct.unpack_from("<4I", raw, pos)
        pkt = raw[pos+16:pos+16+n]
        require(n == size == len(pkt) and us == 0 and sec == 1798329600+i and
                pkt[26:34].hex() == "c0000201c0000235" and
                struct.unpack_from("!HH",pkt,34) == (50000+i,53) and
                struct.unpack_from("!HH",pkt,42) == (100+i,256), "Unexpected query layout")
        result.extend(raw[pos:pos+16+n])
        pos += 16+n
        nx = i >= 2
        dns = struct.pack("!6H",100+i,0x8183 if nx else 0x8180,1,int(not nx),0,0) + pkt[54:]
        if not nx:
            dns += bytes.fromhex("c00c000100010000003c0004c0000202")
        udp = struct.pack("!4H",53,50000+i,len(dns)+8,0) + dns
        ip = bytearray(pkt[14:34])
        ip[12:20] = pkt[30:34]+pkt[26:30]
        struct.pack_into("!H",ip,2,len(udp)+20)
        ip[10:12] = bytes(2)
        total = sum(struct.unpack("!10H",ip))
        while total > 65535:
            total = (total >> 16) + (total & 65535)
        struct.pack_into("!H",ip,10,65535-total)
        reply = pkt[6:12]+pkt[:6]+pkt[12:14]+ip+udp
        result.extend(struct.pack("<4I",sec,100000,len(reply),len(reply))+reply)
    require(pos == len(raw), "Unexpected extra query bytes")
    return bytes(result)


def engine(env, lab, test, raw=None):
    work = lab/test
    work.mkdir()
    cmd = ["/usr/bin/prlimit", "--cpu=60", "--core=0", "--fsize=16777216", "--",
           str(ENGINE), "--init-errors-fatal", "-c", str(lab/"lab.yaml"), "-S", str(lab/"example.rules"), "-l", str(work)]
    if raw is None:
        cmd += ["-T"]
    else:
        (work/"fixed.pcap").write_bytes(raw)
        cmd += ["-r", str(work/"fixed.pcap"), "--runmode", "single"]
    out, err = run("Suricata "+test, cmd, cwd=work, env=env, timeout=90)
    logs = (out + b"\n" + err).decode("utf8", "replace").replace(str(lab.parent), "<tmp>")
    if re.search(r"(?im)\b(?:error|fatal)\s*[:\]]", logs):
        for line in logs.splitlines()[-6:]:
            print("ENGINE", re.sub(r"[^ -~]", "?", line)[:250])
        raise Stop("Suricata reported a configuration or engine error")
    if raw is None:
        print("PASS  Suricata configuration and generated rule syntax")
        return
    eve = work/"eve.json"
    require(eve.is_file() and not eve.is_symlink() and 0 < eve.stat().st_size <= 1024**2,
            "Expected a small local EVE file in "+test)
    return eve


def inspect(eve, replies):
    events = [json.loads(line) for line in eve.read_bytes().splitlines()]
    require(all(isinstance(e, dict) for e in events), "Expected JSON objects")
    alerts = [e for e in events if e.get("event_type") == "alert"]
    dns = [e for e in events if e.get("event_type") == "dns"]
    note("EVE", sample=eve.parent.name, alerts=len(alerts), dns_records=len(dns), lines=len(events))
    require(len(events) == len(alerts)+len(dns), "Unexpected EVE event type")
    require(len(alerts) == 2 and sorted(a["src_port"] for a in alerts) == [50000,50001],
            "Expected only the two exact matches")
    for a in alerts:
        require(a["alert"]["signature_id"] == 9200011 and a["alert"]["rev"] == 1 and
                a["src_ip"] == "192.0.2.1" and a["dest_ip"] == "192.0.2.53" and a["dest_port"] == 53,
                "Wrong alert identity or direction")
    requests, answers = [], []
    for event in dns:
        d = event["dns"]
        require(d["version"] == 3 and d["type"] in ("request","answer","response"), "Unexpected DNS schema")
        i = d["id"]-100
        require(i in range(4) and len(d["queries"]) == 1 and
                d["queries"][0]["rrname"].lower() == NAMES[i].lower(), "Wrong DNS question or transaction")
        src = (event["src_ip"],event["src_port"])
        dst = (event["dest_ip"],event["dest_port"])
        client, server = ("192.0.2.1",50000+i), ("192.0.2.53",53)
        if d["type"] == "request":
            require((src,dst) == (client,server), "Unexpected request direction")
            requests.append(i)
        else:
            require((src,dst) == (server,client), "Unexpected reply direction")
            require(d.get("qr", True) is True and d["rcode"] == ("NOERROR" if i < 2 else "NXDOMAIN"), "Wrong response code")
            answers.append(i)
    require(sorted(requests) == list(range(4)) and sorted(answers) == (list(range(4)) if replies else []),
            "Missing or duplicated DNS event")
    note("MATCH", sid=9200011, exact=2, negative_alerts=0, requests=len(requests), replies=len(answers))


def ingestion(root, env, eve, lab):
    app_digest = hashlib.sha256((root / "dist/noxvante.pyz").read_bytes()).hexdigest()
    digest = hashlib.sha256(eve.read_bytes()).hexdigest()
    excluded = {"dns_request":4, "non_dns":2}
    def verify_report(report, reviews):
        metrics = report["input"]
        require(report["kind"] == "summary" and report["sensor"] == "eve3" and
                report["response_coverage"] == "reply_only" and report["windows"] == 1 and
                report["reviews"] == reviews and report["missing_responses"] == 0,
                "Unexpected NOXVANTE report")
        require((metrics["accepted"], metrics["ignored"], metrics["rejected"], metrics["lines"]) ==
                (4,0,0,10) and metrics["excluded"] == excluded and metrics["sha256"] == digest,
                "EVE input reconciliation failed")
    out,_ = app(root, env, ["detect",str(eve),"--strict","--sensor","eve3","--watch","examples/watch.tsv"])
    window, summary = [json.loads(line) for line in out.splitlines()]
    verify_report(summary,1)
    require(window["kind"] == "window" and window["start"] == 1798329600 and
            window["events"] == window["answered"] == 4 and window["noerror"] == window["nxdomain"] == 2
            and window["nx_fraction"] == 0.5 and window["distinct_hosts"] == 3
            and window["exact_hosts"] == 1 and window["lowest_matched_sid"] == 9200011
            and window["reasons"] == ["watchlist_exact"] and window["review"] is True,
            "Wrong DNS counts or watchlist decision")
    note("WATCH", accepted=4, rejected=0, excluded=excluded, noerror=2, nxdomain=2,
         unique_names=3, windows=1, reviews=1, reason="watchlist_exact")
    output = lab/"noxvante_eve001.jsonl"
    _, err = app(root, env, ["detect",str(eve),"--config","deploy/eve.toml","--output",str(output)])
    reports = output.read_bytes().splitlines()
    require(len(reports) == 1, "Unexpected managed output")
    verify_report(json.loads(reports[0]),0)
    start, end = [json.loads(line) for line in err.splitlines()]
    require(start["event"] == "started" and start["run"] == end["run"] and
            end["event"] == "completed" and end["audit_schema"] == 2 and end["status"] == 0
            and end["accepted"] == 4 and end["rejected"] == end["ignored"] == end["reviews"] == 0
            and end["excluded"] == excluded and end["lines"] == 10 and end["windows"] == 1
            and end["build_sha256"] == app_digest and end["input_sha256"] == digest, "Audit reconciliation failed")
    note("MANAGED", watchlist=False, accepted=4, windows=1, reviews=0, audit_schema=2, reconciled=True)


def replay(root, lab):
    env = dict(SAFE, HOME=str(lab), TMPDIR=str(lab), XDG_CONFIG_HOME=str(lab), XDG_CACHE_HOME=str(lab))
    raw, full = samples(root)
    (lab / "lab.yaml").write_text(CONFIG, encoding="ascii")
    rules(root, env, lab)
    engine(env, lab, "syntax")
    inspect(engine(env, lab, "queries", raw), False)
    eve = engine(env, lab, "paired", full)
    inspect(eve, True)
    ingestion(root, env, eve, lab)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--engine-sha256", required=True, help="reviewed /usr/bin/suricata SHA-256")
    args = parser.parse_args()
    require(os.getuid() == os.geteuid() != 0, "Run as an ordinary user")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    root = Path(__file__).resolve().parents[1]
    require(root == Path.cwd() and (root / "dist/noxvante.pyz").is_file(),
            "Run from a verified project root after building the executable")
    meta = ENGINE.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o6022
            and os.access(ENGINE, os.X_OK), "Check engine path and permissions")
    with ENGINE.open("rb") as file:
        require(hashlib.file_digest(file, "sha256").hexdigest() == args.engine_sha256, "Engine digest differs")
    caps, err = run("capability check", ["/usr/sbin/getcap", str(ENGINE)],
                    cwd=root, env=SAFE, timeout=10)
    require(not (caps.strip() or err.strip()), "Review engine file capabilities")
    with tempfile.TemporaryDirectory(prefix="noxvante-eve-") as folder:
        replay(root, Path(folder).resolve())
    print("PASS  Suricata offline rule and EVE integration. Synthetic traffic only. No live capture.")


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit("STOP: " + str(exc))
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, struct.error, sp.SubprocessError) as exc:
        sys.exit("STOP: " + type(exc).__name__ + " in " + traceback.extract_tb(exc.__traceback__)[-1].name
                 + ". Raw records omitted.")
