"""Optional offline Zeek and cross-sensor replay for the reviewed Kali amd64 lab.
Use only the two fixed synthetic captures. The Docker image must already be local.
"""
import argparse
import runpy
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import traceback
import subprocess as sp
import sys
import tempfile

PYTHON = sys.executable
DOCKER = ["/usr/bin/docker", "--host", "unix:///run/docker.sock"]
ENGINE_SHA = "61b8c780a182eff2d352c48e77910c0d277b65c29a7cb4bf8c913db314e4e3bb"
PACKAGE = "1:8.0.9-2"
SAFE = dict(PATH="/usr/bin:/usr/sbin:/bin", LC_ALL="C", TZ="UTC")
NAMES = ("watch.example.net", "WaTcH.eXample.NET", "sub.watch.example.net", "watch.example.com")


class Stop(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Stop(reason)


def note(label, **values):
    print(label, json.dumps(values, sort_keys=True), flush=True)


def run(label, args, *, cwd=None, env=None, timeout=20, data=b"", allowed=(0,)):
    with sp.Popen(args, cwd=cwd, env=env or SAFE, stdin=sp.PIPE, stdout=sp.PIPE,
                  stderr=sp.PIPE, start_new_session=True) as p:
        try:
            out, err = p.communicate(data, timeout=timeout)
        except (sp.TimeoutExpired, KeyboardInterrupt) as exc:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
            raise Stop(label + " timed out or interrupted") from exc
    if p.returncode not in allowed and label.startswith(("Docker ", "Zeek ", "TShark ")):
        info = err.decode("utf8","replace").replace(env["HOME"], "<tmp>")
        if not info.strip():
            print("ENGINE", label, "no diagnostic received; stdout bytes:", len(out))
        for line in info.splitlines()[-6:]:
            print("ENGINE", re.sub(r"[^ -~]", "?", line)[:250])
    require(p.returncode in allowed, f"{label} failed (exit {p.returncode})")
    return out, err


def app(root, env, args, expected=0):
    return run("NOXVANTE " + args[0], [PYTHON, "-I", "-S", "dist/noxvante.pyz", *args],
               cwd=root, env=env, timeout=40, allowed=(expected,))


MANIFEST = "sha256:72ce114e08861889004732ca3f65744eb9b5b6ac69940e9633c58a496eb0f320"
IMAGE = "zeek/zeek@" + MANIFEST
IMAGE_ID = "sha256:10906000a51fade29192fbf3be0d49458e77b375c6b997c945b921f4162d5115"
CLI_SHA = "6922fb6f29c27e3697bba82bfd9c8421d49f36cd84408e8c428e73c710d4bb7d"
TSHARK_SHA = "71a44cf3ac6000c3adc4bcb8e3c785eb4d0fa381912db88c894f01d353b576fd"
QUERIES = "7622aa00a0157c92d49727dd93978527e227b76ff50da72ddc79d999d8d29deb"
PAIRED = "7ee35d09ad751c4887ee7a85635976ab06c9003983fe6745dcaaa7ae5d44efdd"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def binary(path, expected):
    file = Path(path)
    meta = file.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o6022
            and os.access(file, os.X_OK), "Review executable permissions for " + path)
    with file.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == expected, "Review changed " + path)
    require(run("file capabilities", ["/usr/sbin/getcap", path]) == (b"", b""),
            "Review executable capabilities for " + path)


def services():
    out, _ = run("Suricata status", ["/usr/bin/systemctl", "show", "suricata.service",
                 "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState"])
    require(set(out.splitlines()) == {b"LoadState=masked", b"ActiveState=inactive",
                                     b"UnitFileState=masked"}, "Suricata must remain masked and inactive")
    run("Docker service status", ["/usr/bin/systemctl", "is-active", "--quiet", "docker.service"])
    sock = Path("/run/docker.sock").lstat()
    require(stat.S_ISSOCK(sock.st_mode) and sock.st_uid == 0 and not sock.st_mode & 0o002,
            "Review local Docker socket")


def image_check(env):
    binary(DOCKER[0], CLI_SHA)
    out, _ = run("Docker image inspection", DOCKER + ["image", "inspect", IMAGE], env=env)
    image, = json.loads(out)
    require(image["Id"] == IMAGE_ID and IMAGE in image["RepoDigests"]
            and image["Architecture"] == "amd64" and image["Os"] == "linux"
            and not image["Config"].get("Volumes"), "Unexpected Zeek image metadata")
    note("IMAGE", manifest=MANIFEST, image_id=IMAGE_ID, platform="linux/amd64", pull=False)


# No bind mounts or user-selected commands. Only the fixed PCAP enters on stdin.
INSIDE = r"""
set -eu
stage=initialization
trap 'rc=$?; if [ "$rc" -ne 0 ]; then printf "stage=%s failed rc=%s\n" "$stage" "$rc" >&2; fi' 0
umask 077
stage=identity
test "$(id -u)" -ne 0
stage=capabilities
grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status
stage=no_new_privileges
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
stage=seccomp
grep -Eq '^Seccomp:[[:space:]]+2$' /proc/self/status
stage=network
test "$(ls /sys/class/net)" = lo
stage=binary_path
zeek=/usr/local/zeek/bin/zeek
test -x "$zeek"
stage=version_command
banner=$("$zeek" --version </dev/null 2>&1)
stage=version_check
case "$banner" in
    "zeek version 9.0.2") style=short ;;
    "$zeek version 9.0.2") style=absolute ;;
    *) echo "Unexpected Zeek version banner (expected 9.0.2)" >&2; exit 1 ;;
esac
printf 'isolation=passed version=9.0.2 banner=%s\n' "$style" >&2
stage=input_copy
cat > fixed.pcap
stage=input_size
bytes=$(wc -c < fixed.pcap)
printf 'pcap_bytes=%s\n' "$bytes" >&2
test "$bytes" -eq @SIZE@
stage=zeek_replay
"$zeek" -r fixed.pcap LogAscii::use_json=T </dev/null >&2
stage=dns_log
test -s dns.log || { echo 'No DNS log produced' >&2; exit 1; }
stage=log_size
test "$(wc -c < dns.log)" -le 65536
stage=log_export
cat dns.log
"""


def decode(raw, env, lab, case):
    require(case in ("paired", "queries") and sha(raw) == (PAIRED if case == "paired" else QUERIES),
            "Unexpected PCAP bytes")
    cid = lab / (case + ".cid")
    args = DOCKER + ["run", "--rm", "--cidfile", str(cid), "--interactive", "--pull=never",
        "--platform=linux/amd64", "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true", "--user=%d:%d" % (os.getuid(), os.getgid()),
        "--memory=1g", "--memory-swap=1g", "--cpus=2", "--pids-limit=128",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777", "--workdir=/tmp",
        "--env", "HOME=/tmp", "--log-driver=none", "--entrypoint=/bin/sh", IMAGE, "-c",
        INSIDE.replace("@SIZE@", str(len(raw)))]
    try:
        out, err = run("Zeek " + case, args, cwd=lab, env=env, data=raw, timeout=90)
    except Stop:
        # Target only the container identified by this invocation's private CID file.
        if cid.is_file() and not cid.is_symlink():
            ident = cid.read_text(encoding="ascii").strip()
            if re.fullmatch("[a-f0-9]{64}", ident):
                run("temporary container cleanup", DOCKER + ["rm", "-f", ident], env=env, allowed=(0,1))
        raise
    require(0 < len(out) <= 65536, "Unexpected Zeek log size")
    if err.strip():
        for line in err.decode("utf8","replace").splitlines()[-4:]:
            print("ZEEK_DIAGNOSTIC", re.sub(r"[^ -~]", "?", line)[:200])
        require(not re.search(rb"(?im)\b(error|fatal)\b", err), "Review Zeek diagnostic")
    return out


def check_dns(data, paired):
    rows = [json.loads(line) for line in data.splitlines()]
    label = "paired" if paired else "queries"
    require(len(rows) == 4, f"{label}: expected 4 Zeek transactions, got {len(rows)}")
    by_id = {}
    for row in rows:
        tx = row["trans_id"]
        require(type(tx) is int and 100 <= tx <= 103 and tx not in by_id, label + ": DNS ID mismatch")
        i = tx - 100
        require(row["id.orig_h"] == "192.0.2.1" and row["id.orig_p"] == 50000+i
                and row["id.resp_h"] == "192.0.2.53" and row["id.resp_p"] == 53
                and row["proto"] == "udp", f"{label}: wrong endpoints for {tx}")
        require(row["ts"] == 1798329600+i and row["query"].lower() == NAMES[i].lower()
                and row["qclass"] == 1 and row["qtype"] == 1, f"{label}: wrong question or time for {tx}")
        if paired:
            code, name = (0, "NOERROR") if i < 2 else (3, "NXDOMAIN")
            require(type(row.get("rcode")) is int and row["rcode"] == code and row.get("rcode_name") == name,
                    f"paired: response mismatch for {tx}")
        else:
            require(row.get("rcode") is None and row.get("rcode_name") in (None, "-"),
                    f"queries: unexpected response for {tx}")
        by_id[tx] = (row["id.orig_h"], row["query"].lower(), row.get("rcode_name"))
    note("ZEEK", version="9.0.2", sample=label, transactions=len(by_id), direction="verified",
         noerror=2 if paired else 0, nxdomain=2 if paired else 0, unanswered=0 if paired else 4)
    return by_id


def report(summary, path, sensor, missing, reviews, excluded):
    metrics = summary["input"]
    require(summary["kind"] == "summary" and summary["sensor"] == sensor
            and summary["response_coverage"] == ("transaction" if sensor == "zeek" else "reply_only")
            and summary["windows"] == 1 and summary["reviews"] == reviews
            and summary["missing_responses"] == missing, "Wrong " + sensor + " summary")
    require(metrics["accepted"] == 4 and metrics["ignored"] == metrics["rejected"] == 0
            and metrics["lines"] == 4 + sum(excluded.values()) and metrics["excluded"] == excluded
            and metrics["sha256"] == sha(path.read_bytes()), "Wrong " + sensor + " input accounting")


def watch(root, env, path, sensor, missing=0, source="zeek"):
    out, _ = app(root, env, ["detect",str(path),"--strict","--all","--sensor",sensor,
                            "--watch","examples/watch.tsv"])
    window, summary = [json.loads(line) for line in out.splitlines()]
    excluded = {"dns_request":4,"non_dns":2} if source == "suricata" else {}
    report(summary, path, sensor, missing, 1, excluded)
    require(window["kind"] == "window" and window["start"] == 1798329600
            and window["end"] == 1798329900 and window["events"] == 4 and window["answered"] == 4-missing
            and window["missing_response"] == missing and window["other_response"] == 0
            and window["noerror"] == window["nxdomain"] == (4-missing)//2
            and window["nx_fraction"] == (None if missing else 0.5)
            and window["distinct_hosts"] == 3 and window["exact_hosts"] == 1
            and window["lowest_matched_sid"] == 9200011 and window["reasons"] == ["watchlist_exact"]
            and window["review"] is True, source + " detection mismatch")
    note("WATCH", source=source, accepted=4, rejected=0, missing=missing, reviews=1,
         reason="watchlist_exact", nx_fraction=window["nx_fraction"], excluded=excluded)
    return window


def managed(root, env, path, lab, paired):
    dest = lab/("noxvante_zeek001.jsonl" if paired else "noxvante_zeek002.jsonl")
    out, err = app(root, env, ["detect",str(path),"--config","deploy/pilot.toml","--output",str(dest)],
                   0 if paired else 3)
    start, end = [json.loads(line) for line in err.splitlines()]
    require(not out and start["event"] == "started" and start["run"] == end["run"]
            and start["audit_schema"] == end["audit_schema"] == 2
            and end["build_sha256"] == sha((root/"dist/noxvante.pyz").read_bytes()), "Managed audit identity mismatch")
    if not paired:
        require(not os.path.lexists(dest) and end["event"] == "failed" and end["status"] == 3
                and end["reason"] == "quality_limit" and end["failed"] == ["missing"]
                and end["ratios"]["missing"] == 1, "Expected missing-response refusal without publication")
        note("MANAGED", sample="queries", expected_refusal="quality_limit", published=False)
        return
    summary = json.loads(dest.read_bytes())
    report(summary, path, "zeek", 0, 0, {})
    require(end["event"] == "completed" and end["status"] == 0 and end["sensor"] == "zeek"
            and end["accepted"] == end["lines"] == 4 and end["windows"] == 1 and end["excluded"] == {}
            and end["rejected"] == end["ignored"] == end["reviews"] == end["missing_responses"] == 0
            and end["input_sha256"] == sha(path.read_bytes())
            and end["config_sha256"] == summary["config_sha256"] == sha((root/"deploy/pilot.toml").read_bytes()),
            "Managed audit accounting mismatch")
    note("MANAGED", sample="paired", accepted=4, watchlist=False, reviews=0, reconciled=True, audit_schema=2)


def check_eve(eve, expected):
    eve_rows = {}
    for line in eve.read_bytes().splitlines():
        e = json.loads(line)
        if e["event_type"] == "dns" and e["dns"]["type"] != "request":
            d = e["dns"]
            require(d["id"] not in eve_rows, "Duplicate EVE reply")
            eve_rows[d["id"]] = (e["dest_ip"], d["queries"][0]["rrname"].lower(), d["rcode"])
    require(eve_rows == expected, "Suricata and Zeek disagree on DNS transactions")


def check_tshark(adapter, out, expected):
    frames, transformed = {}, []
    for line in out.decode("ascii").splitlines():
        tx_text, fields = line.split("\t",1)
        tx = int(tx_text,16 if tx_text.lower().startswith("0x") else 10)
        require(tx not in frames, "Duplicate TShark transaction")
        e = adapter["convert"](fields)
        d = e["dns"]
        frames[tx] = (e["dest_ip"], d["queries"][0]["rrname"].lower(), d["rcode"])
        transformed.append(json.dumps(e))
    require(frames == expected, "TShark and Zeek disagree on DNS replies")
    return transformed


def compare(root, env, lab, replay, raw, expected, window):
    require(sha(raw) == PAIRED, "Comparison requires paired fixture")
    for path, digest, version in (("/usr/bin/suricata", ENGINE_SHA, PACKAGE),
                                  ("/usr/bin/tshark", TSHARK_SHA, "4.6.10-1")):
        binary(path, digest)
        out, _ = run("package", ["/usr/bin/dpkg-query","-W",
                     "-f=${db:Status-Status}|${Version}|${Architecture}",Path(path).name])
        require(out.decode().strip() == "installed|" + version + "|amd64", "Review changed " + path)
    run("Suricata process check", ["/usr/bin/pgrep","-x","suricata"], allowed=(1,))
    home = lab/"eve"
    home.mkdir()
    (home/"lab.yaml").write_text(replay["CONFIG"], encoding="ascii")
    try:
        replay["rules"](root, env, home)
        replay["engine"](env, home, "syntax")
        eve = replay["engine"](env, home, "paired", raw)
        replay["inspect"](eve, True)
        replay["ingestion"](root, env, eve, home)
    except replay["Stop"] as exc:
        raise Stop("Suricata offline check: " + str(exc)) from exc
    check_eve(eve, expected)
    require(watch(root, env, eve, "eve3", source="suricata") == window, "EVE window differs")

    adapter = runpy.run_path(str(root/"noxvante_pcap.py"))
    args = ["/usr/bin/tshark", "-n", "-r", "-", "-Y", adapter["FILTER"], "-T", "fields",
            "-E", "occurrence=a", "-e", "dns.id"]
    for field in adapter["FIELDS"]:
        args.extend(["-e",field])
    out, _ = run("TShark decode", args, cwd=lab, env=env, data=raw, timeout=60)
    transformed = check_tshark(adapter, out, expected)
    converted = lab/"converted.jsonl"
    converted.write_text("\n".join(transformed)+"\n", encoding="ascii")
    require(watch(root, env, converted, "eve3", source="tshark_adapter") == window, "TShark window differs")
    note("COMPARE", engines=["Zeek 9.0.2", "Suricata 8.0.9", "TShark 4.6.10"],
         paired_pcap_sha256=PAIRED, matched_replies=4, matched_windows=1,
         compared=["transaction ID","client","lowercase question","response code","redacted watchlist window"])


def exercise(root, env, lab, mode):
    replay = runpy.run_path(str(root/"ci/suricata_replay.py"))
    queries, paired = replay["samples"](root)
    require(sha(queries) == QUERIES and sha(paired) == PAIRED, "Unexpected synthetic fixture digest")
    for case, raw in (("paired",paired), ("queries",queries)):
        note("PCAP", sample=case, bytes=len(raw), sha256=sha(raw))
        data = decode(raw, env, lab, case)
        by_id = check_dns(data, case == "paired")
        path = lab/(case + ".jsonl")
        path.write_bytes(data)
        decision = watch(root, env, path, "zeek", 0 if case == "paired" else 4)
        managed(root, env, path, lab, case == "paired")
        if case == "paired":
            reference, window = by_id, decision
    if mode == "compare":
        compare(root, env, lab, replay, paired, reference, window)


def main():
    parser = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("mode", choices=["offline", "compare"])
    mode = parser.parse_args().mode
    require(os.getuid() == os.geteuid() != 0 and os.getgid() == os.getegid() != 0,
            "Run as an ordinary user without sudo")
    require(sys.version_info >= (3,11) and sys.flags.isolated and sys.flags.no_site,
            "Use /usr/bin/python3 -I -S")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    root = Path(__file__).resolve().parents[1]
    require(root == Path.cwd(), "Run from the verified source root")
    app_path = root/"dist/noxvante.pyz"
    sbom = json.loads((root/"dist/sbom.cdx.json").read_bytes())
    require(app_path.is_file() and not app_path.is_symlink() and
            sha(app_path.read_bytes()) == sbom["metadata"]["component"]["hashes"][0]["content"],
            "Rebuild and verify the application first")
    services()
    try:
        with tempfile.TemporaryDirectory(prefix="noxvante-sensors-") as tmp:
            env = dict(SAFE, HOME=tmp, TMPDIR=tmp, XDG_CONFIG_HOME=tmp, XDG_CACHE_HOME=tmp)
            image_check(env)
            exercise(root, env, Path(tmp).resolve(), mode)
    finally:
        services()
    print("PASS  Sensor replay (" + mode + "). Synthetic traffic only. No live capture.")


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit("STOP: " + str(exc))
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, sp.SubprocessError) as exc:
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        sys.exit(f"STOP: {type(exc).__name__} in {frame.name} at line {frame.lineno}. Raw records omitted.")
