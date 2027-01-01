#!/usr/bin/env python3
"""NOXVANTE 1.0.2-dev foreground DNS pilot for Kali Linux, Python 3.11+.

Run from the verified source checkout as an ordinary account.
Only observe authorized traffic. Trial and default monitor use UDP replies
from port 53 to port 53053 on 'any'. --guest-dns widens the monitor to ALL
visible UDP source-port 53 traffic, potentially including other users.
No active queries, PCAP output, watchlist, ML, blocking or auto-start.

Examples:
  python3 -I -S noxvante_live.py --self-test
  python3 -I -S noxvante_live.py --trial
  python3 -I -S noxvante_live.py --monitor --minutes 30
  python3 -I -S noxvante_live.py --monitor --guest-dns --save

During the 45-second trial run in a second terminal:
  dig -4 -b '0.0.0.0#53053' example.com
  dig -4 -b '0.0.0.0#53053' example.org
  dig -4 -b '0.0.0.0#53053' example.net

Ctrl+C requests a final drain. First/last intervals can be partial. A review
is a triage signal. Idle means no eligible replies observed. Sampling loss,
encrypted DNS, TCP, fragments, nonstandard ports, truncation, duplicate paths,
resolver aggregation and window boundaries affect coverage. No crash replay.
Transient DNS data in pipes, memory and private /dev/shm scratch can be exposed
by same-account access, swap, VM snapshots or abrupt termination. Protect the VM.
Optional --save keeps up to 288 aggregate windows from the past 24 hours
in ~/.noxvante-live/windows.jsonl. Time is in Unix seconds. Partial marks
startup/shutdown intervals. dropped=null means loss statistics unavailable.
The pilot stops above 25,000 converted events or 12 MiB in a five-minute bucket.
Exit codes: 0 completed, 1 error, 2 no usable data or bad CLI, 3 degraded.
Pruning occurs at startup and on writes when --save is in use, never while off.
Use --purge to remove the monitor history. Shell logs are outside this policy.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import stat
import struct
import subprocess as sp
import sys
import tempfile
import time

APP = Path("dist/noxvante.pyz").resolve()
PIN = "f2816012e36dc62b226f44c893457533cc49633bdc0a60b295d1fcc186dd0cc6"
PCAP_PIN = "6a967b5efbe47cce1f49974c0a9f436afbc0e0ad2ca9cd9ac0984c8ca38e702c"
CAP, TSHARK = "/usr/bin/dumpcap", "/usr/bin/tshark"
LAB = "udp src port 53 and dst port 53053"
GUEST = "udp src port 53"
DISPLAY = ("udp.srcport == 53 && dns.flags.response == 1 && dns.flags.opcode == 0 "
           "&& dns.flags.truncated == 0 && dns.count.queries == 1 && dns.qry.name")
FIELDS = ("frame.time_epoch", "ip.dst", "ipv6.dst", "dns.qry.name",
          "dns.resp.ext_rcode", "dns.flags.rcode")
POLICY = dict(seconds=300, offset=0, min_sites=10, min_ratio=0.5)
GRACE = 5
LIMIT = 25000
STOP = False


class Failure(Exception):
    """Only fixed diagnostic messages belong here."""


def emit(kind, **counts):
    print(json.dumps(dict(event=kind, **counts), separators=(",", ":")), flush=True)


def request_stop(*_):
    global STOP
    STOP = True


def environment(work):
    return dict(PATH="/usr/bin:/bin", HOME=work, TMPDIR=work, SQLITE_TMPDIR=work,
                XDG_CONFIG_HOME=work, XDG_CACHE_HOME=work, LC_ALL="C", TZ="UTC")


def check_file(path, size, pin):
    if (not path.is_file() or path.stat().st_size != size or
            hashlib.sha256(path.read_bytes()).hexdigest() != pin):
        raise Failure("Missing or changed NOXVANTE file. Check the release folder and fixture.")


def decoder():
    cmd = [TSHARK, "-n", "-l", "-M", "25000", "-r", "-", "-Y", DISPLAY,
           "-T", "fields", "-E", "occurrence=a"]
    for field in FIELDS:
        cmd.extend(["-e", field])
    return cmd


def response_code(extension, header):
    # Keep both adapters standalone under python -I -S. RFC 6891 section 6.1.3.
    def field(text, maximum):
        if not re.fullmatch(r"(?:[0-9]{1,3}|0[xX][0-9a-fA-F]{1,4})", text):
            raise ValueError
        value = int(text, 16 if text.lower().startswith("0x") else 10)
        if value > maximum:
            raise ValueError
        return value

    high = 0 if extension == "" else field(extension, 255)
    return (high << 4) | field(header, 15)


def convert(line):
    stamp, v4, v6, host, extension, code = line.decode("ascii").split("\t")
    if (not re.fullmatch(r"[0-9]{1,11}(?:\.[0-9]{1,12})?", stamp)
            or bool(v4) == bool(v6) or not re.fullmatch(r"[A-Za-z0-9.-]{1,254}", host)):
        raise ValueError
    ip = ipaddress.ip_address(v4 or v6)
    if ip.version != (4 if v4 else 6) or "%" in str(ip):
        raise ValueError
    sec = int(stamp.partition(".")[0])
    rc = response_code(extension, code)
    dns = dict(type="response", version=3, rcode={0:"NOERROR", 3:"NXDOMAIN"}.get(rc, f"RCODE{rc}"),
               queries=[dict(rrname=host)])
    row = dict(timestamp=datetime.fromtimestamp(sec, timezone.utc).isoformat(),
               event_type="dns", dest_ip=str(ip), dns=dns)
    return sec, json.dumps(row, separators=(",", ":")).encode() + b"\n"


def analyze(batch, env):
    check_file(APP, 583027, PIN)
    cmd = [sys.executable, "-I", "-S", str(APP), "detect", "-", "--sensor", "eve3",
           "--summary-only"]
    run = sp.run(cmd, input=batch, stdout=sp.PIPE, stderr=sp.DEVNULL,
                 env=env, timeout=20, start_new_session=True)
    if run.returncode:
        raise Failure("NOXVANTE failed or had no usable events. Window incomplete.")
    r = json.loads(run.stdout)
    a, b = r["input"]["accepted"], r["input"]["rejected"]
    if (r["policy"] != POLICY or a + b != batch.count(b"\n")
            or not 0 <= r["reviews"] <= r["windows"] <= a):
        raise Failure("Unexpected engine result. Window incomplete.")
    return dict(accepted=a, rejected=b, windows=r["windows"], reviews=r["reviews"],
                fallback_events=r["fallback_events"])


def threshold_fixture():
    """Fixed synthetic responses only. No file, network call or packet transmission."""
    pack = struct.pack
    data = bytearray(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i in range(20):
        name = f"noxvante-fixture-{i+1:02d}.com" if i < 10 else "example.org"
        question = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.split("."))
        dns = pack("!6H", 42+i, 0x8183 if i < 10 else 0x8180, 1, int(i >= 10), 0, 0)
        dns += question + bytes.fromhex("0000010001")
        if i >= 10:
            dns += bytes.fromhex("c00c000100010000003c0004c0000202")
        udp = pack("!4H", 53, 53053, len(dns)+8, 0) + dns
        ip = pack("!BBHHHBBHII", 0x45, 0, len(udp)+20, i, 0, 64, 17, 0, 0xc0000235, 0xc0000201)
        checksum = sum(struct.unpack("!10H", ip))
        while checksum > 65535:
            checksum = (checksum >> 16) + (checksum & 65535)
        frame = bytes.fromhex("0200000000010200000000020800") + ip[:10]
        frame += pack("!H", 65535-checksum) + ip[12:] + udp
        data.extend(pack("<4I", 1798329600+i, 0, len(frame), len(frame)) + frame)
    return bytes(data)


def self_test(env):
    fixture = threshold_fixture()
    if hashlib.sha256(fixture).hexdigest() != PCAP_PIN:
        raise Failure("Unexpected in-memory test data.")
    run = sp.run(decoder(), input=fixture, stdout=sp.PIPE,
                 stderr=sp.DEVNULL, timeout=15, env=env)
    if run.returncode:
        raise Failure("TShark stdin test failed. Check tshark --version.")
    rows = [convert(line)[1] for line in run.stdout.splitlines()]
    if len(rows) != 20:
        raise Failure("TShark selected an unexpected number of fixture frames.")
    for case, expected in ((rows, 1), (rows[:9], 0), (rows + rows[-1:], 0)):
        r = analyze(b"".join(case), env)
        if (r["accepted"], r["rejected"], r["windows"], r["reviews"]) != (len(case), 0, 1, expected):
            raise Failure("Threshold check failed.")
    emit("self_test_pass", cases=3, reviews=[1, 0, 0], live_capture=False)


class History:
    """One locked private directory. Never follow an existing output symlink."""
    def __init__(self, root):
        root.mkdir(mode=0o700, exist_ok=True)
        meta = root.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
            raise Failure("Unsafe history directory. Require a private, owner-only directory.")
        self.fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self.fd)
            raise Failure("Another monitor is using this directory.") from None
        self.path = root / "windows.jsonl"

    def update(self, record=None, purge=False):
        path = self.path
        rows = []
        if os.path.lexists(path):
            meta = path.lstat()
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid()
                    or meta.st_nlink != 1 or meta.st_mode & 0o077 or meta.st_size > 262144):
                raise Failure("Unsafe history file. Check ~/.noxvante-live manually.")
            if purge:
                path.unlink()
                return
            with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
                rows = [json.loads(line) for line in stream]
        if purge:
            return
        if record is not None:
            rows.append(record)
        allowed = {"written", "partial", "skipped_session", "event", "scope", "start_utc",
                   "accepted", "rejected", "windows", "reviews", "fallback_events"}
        for row in rows:
            if (not isinstance(row, dict) or set(row) != allowed or
                    row["event"] not in ("idle", "review", "summary") or
                    row["scope"] not in ("guest_udp53", "lab_53053") or
                    type(row["partial"]) is not bool or
                    any(type(row[k]) is not int or not 0 <= row[k] < 2**53 for k in
                        allowed - {"partial", "event", "scope"})):
                raise Failure("Unexpected history schema. No records written.")
        now = int(time.time())
        rows = [r for r in rows if now-86400 < r["written"] <= now][-288:]
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            tmp = Path(out.name)
            try:
                for row in rows:
                    out.write(json.dumps(row, separators=(",", ":")).encode()+b"\n")
                out.flush()
                os.fsync(out.fileno())
                os.replace(tmp, path)
                os.fsync(self.fd)
            finally:
                tmp.unlink(missing_ok=True)


class Batches:
    def __init__(self, env, scope, history, now):
        self.env, self.scope, self.history = env, scope, history
        self.start = self.next = int(now)//300*300
        self.buffers, self.total = {}, Counter()

    def add(self, line, now):
        self.total["selected_frames"] += 1
        try:
            sec, data = convert(line)
        except (OverflowError, ValueError, OSError):
            self.total["skipped"] += 1
            return
        key = sec//300*300
        if key < self.next or sec > now + 2 or key > self.next + 300:
            raise Failure("Late event, backlog or VM clock jump. Coverage incomplete.")
        buf = self.buffers.setdefault(key, bytearray())
        if len(buf) + len(data) > 12*1024*1024 or self.total[key] >= LIMIT:
            raise Failure("Pilot volume exceeded. Window incomplete.")
        buf.extend(data)
        self.total[key] += 1

    def close_due(self, now, final=False):
        if now - self.next > 620 or now < self.next - 3:
            raise Failure("VM clock changed or processing stalled. Coverage incomplete.")
        while self.next + 300 + GRACE <= now or (final and self.next <= max(now, max(self.buffers, default=0))):
            key = self.next
            buf = self.buffers.pop(key, None)
            self.total.pop(key, None)
            if buf:
                result = analyze(bytes(buf), self.env)
                self.total.update(result)
                kind = "review" if result["reviews"] else "summary"
            else:
                kind = "idle"
                result = dict(accepted=0, rejected=0, windows=0, reviews=0, fallback_events=0)
            record = dict(scope=self.scope, start_utc=key, written=int(time.time()),
                          partial=(key == self.start or key+300+GRACE > now),
                          skipped_session=self.total["skipped"], **result)
            emit(kind, **record)
            if self.history:
                self.history.update(dict(event=kind, **record))
            self.next += 300

    def counts(self):
        return {k:self.total[k] for k in ("selected_frames","skipped","accepted","rejected",
                                          "windows","reviews","fallback_events")}


def stop_process(p):
    if p is not None and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=3)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()


def live(env, seconds, guest, history):
    scope = "guest_udp53" if guest else "lab_53053"
    cmd = [CAP, "-q", "-i", "any", "-p", "-f", GUEST if guest else LAB,
           "-a", f"duration:{seconds}", "-w", "-"]
    start, wall = time.monotonic(), time.time()
    batches = Batches(env, scope, history, wall)
    cap = reader = None
    tail, pending = b"", b""
    next_health, stopping, exited = start+2, None, None
    try:
        cap = sp.Popen(cmd, stdout=sp.PIPE, stderr=sp.PIPE, env=env, start_new_session=True)
        reader = sp.Popen(decoder(), stdin=cap.stdout, stdout=sp.PIPE,
                          stderr=sp.DEVNULL, env=env, start_new_session=True)
        cap.stdout.close()
        emit("starting", scope=scope, duration=seconds, save=bool(history), policy=POLICY)
        with selectors.DefaultSelector() as sel:
            sel.register(cap.stderr, selectors.EVENT_READ, "stats")
            sel.register(reader.stdout, selectors.EVENT_READ, "rows")
            while sel.get_map():
                tick, now = time.monotonic(), time.time()
                if STOP and stopping is None:
                    stopping = tick
                    if cap.poll() is None:
                        cap.send_signal(signal.SIGINT)
                if tick > start+seconds+35 or (stopping is not None and tick-stopping > 30):
                    raise Failure("Capture drain timed out. Last interval incomplete.")
                if abs((now-wall)-(tick-start)) > 5:
                    raise Failure("VM clock changed. Restart the pilot.")
                if cap.poll() not in (None,0):
                    raise Failure("Dumpcap failed. Check ordinary-user capture permissions.")
                if reader.poll() not in (None,0):
                    raise Failure("TShark failed. Run --self-test.")
                if reader.poll() is not None or cap.poll() is not None:
                    if exited is None:
                        exited = tick
                    if tick-exited > 25 or (reader.poll() is not None and
                                             cap.poll() is None and tick-exited > 2):
                        raise Failure("Capture and decoder lost synchronization. Coverage incomplete.")
                for key, _ in sel.select(0.25):
                    block = os.read(key.fd, 65536)
                    if not block:
                        sel.unregister(key.fileobj)
                    elif key.data == "stats":
                        tail = (tail+block)[-8192:]
                    else:
                        *lines, pending = (pending+block).split(b"\n")
                        if len(pending) > 4096:
                            raise Failure("Decoder line too long.")
                        for line in lines:
                            batches.add(line, time.time())
                if cap.poll() is None and stopping is None:
                    batches.close_due(time.time())
                    if tick >= next_health:
                        emit("running", scope=scope, elapsed=int(tick-start),
                             selected_frames=batches.total["selected_frames"],
                             skipped=batches.total["skipped"])
                        next_health = tick+30
        if cap.wait(timeout=4) or reader.wait(timeout=4) or pending:
            raise Failure("Incomplete capture or decoder output.")
        if not STOP and time.monotonic()-start < seconds-2:
            raise Failure("Capture ended early. Check dumpcap.")
        batches.close_due(time.time(), final=True)
        match = re.search(rb"received/dropped[^\n]*?:\s*\d+/(\d+)", tail)
        dropped = int(match[1]) if match else None
        totals = batches.counts()
        incomplete = bool(dropped is None or dropped or totals["skipped"] or totals["rejected"])
        status = "degraded" if incomplete else ("finished" if totals["accepted"] else "no_data")
        emit(status, scope=scope, stopped_by_user=STOP, dropped=dropped, **totals)
        return 3 if incomplete else (0 if totals["accepted"] else 2)
    finally:
        stop_process(cap)
        stop_process(reader)
        for pipe in (cap and cap.stdout, cap and cap.stderr, reader and reader.stdout):
            if pipe:
                pipe.close()


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                allow_abbrev=False)
    p.add_argument("--version", action="version", version="1.0.2-dev")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true", help="offline, uses the built-in synthetic fixture")
    mode.add_argument("--trial", action="store_true", help="45 seconds, lab port only")
    mode.add_argument("--monitor", action="store_true", help="continuous foreground pilot, 60 minutes by default")
    mode.add_argument("--purge", action="store_true", help="delete only this monitor's aggregate history")
    p.add_argument("--guest-dns", action="store_true", help="authorized guest UDP/53 replies, monitor only")
    p.add_argument("--minutes", type=int, help="1 to 1440, monitor only")
    p.add_argument("--save", action="store_true", help="rolling aggregate history, monitor only")
    args = p.parse_args()
    if not args.monitor and (args.guest_dns or args.save or args.minutes is not None):
        p.error("--guest-dns, --save and --minutes require --monitor")
    if args.minutes is not None and not 1 <= args.minutes <= 1440:
        p.error("choose 1 to 1440 minutes")
    if os.geteuid() == 0:
        raise Failure("Use an ordinary account without sudo.")
    root = Path.home()/".noxvante-live"
    if args.purge:
        history = History(root)
        try:
            history.update(purge=True)
        finally:
            os.close(history.fd)
        emit("purged")
        return 0
    check_file(APP, 583027, PIN)
    if not os.access(TSHARK, os.X_OK):
        raise Failure("Missing /usr/bin/tshark.")
    with tempfile.TemporaryDirectory(prefix="noxvante-live-", dir="/dev/shm") as work:
        env = environment(work)
        if args.self_test:
            self_test(env)
            return 0
        if not os.access(CAP, os.X_OK):
            raise Failure("Missing or inaccessible /usr/bin/dumpcap.")
        history = History(root)
        try:
            if args.save:
                history.update()
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(sig, request_stop)
            return live(env, 45 if args.trial else (args.minutes or 60)*60,
                        args.guest_dns, history if args.save else None)
        finally:
            os.close(history.fd)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as exc:
        emit("error", reason=str(exc))
    except sp.TimeoutExpired:
        emit("error", reason="Subprocess timeout. Coverage incomplete.")
    except OSError as exc:
        emit("error", reason="Local I/O failure. Check permissions and free space.", errno=exc.errno)
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        emit("error", reason="Malformed decoder output or history. Coverage incomplete.")
    sys.exit(1)
