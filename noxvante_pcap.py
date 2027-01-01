#!/usr/bin/env python3
"""Offline, aggregate-only TShark reader for NOXVANTE 1.0.2-dev.
Run inside the verified source checkout as an ordinary user.
Only process authorized, closed files. This script never opens a live interface.
DNS client addresses and names pass through local pipes and NOXVANTE temporary SQLite.
Use protected local storage. No raw logs or packet payloads are printed.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
import stat
import struct
import resource
import subprocess
import sys
from tempfile import TemporaryDirectory

APP = Path("dist/noxvante.pyz")
EXPECTED = "f2816012e36dc62b226f44c893457533cc49633bdc0a60b295d1fcc186dd0cc6"
TSHARK = "/usr/bin/tshark"
FILTER = ("(udp.srcport == 53 || tcp.srcport == 53) && dns.flags.response == 1 "
          "&& dns.flags.opcode == 0 && dns.flags.truncated == 0 "
          "&& dns.count.queries == 1 && dns.qry.name")
FIELDS = ("frame.time_epoch", "ip.dst", "ipv6.dst", "dns.qry.name",
          "dns.resp.ext_rcode", "dns.flags.rcode")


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
    epoch, v4, v6, name, extension, raw_code = line.rstrip("\r\n").split("\t")
    if bool(v4) == bool(v6) or "," in name or not name:
        raise ValueError
    ip = str(ipaddress.ip_address(v4 or v6))
    # Never round an event across a second or window boundary.
    seconds = int(epoch.split(".", 1)[0])
    stamp = datetime.fromtimestamp(seconds, timezone.utc).isoformat()
    code = response_code(extension, raw_code)
    rcode = {0:"NOERROR", 3:"NXDOMAIN"}.get(code, f"RCODE{code}")
    return dict(timestamp=stamp, event_type="dns", dest_ip=ip, dns={
        "type":"response","version":3,"rcode":rcode,"queries":[{"rrname":name}]})


def analyze(lines, env=None):
    stats = Counter(selected_frames=0, skipped_ambiguous_or_invalid=0)
    cmd = [sys.executable,"-I","-S",str(APP),"detect","-","--sensor","eve3","--summary-only"]
    with subprocess.Popen(cmd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True,encoding="utf-8") as app:
        try:
            for line in lines:
                stats["selected_frames"] += 1
                if stats["selected_frames"] > 2000000:
                    raise SystemExit("Over two million selected frames. Use a smaller closed capture.")
                try:
                    item = convert(line)
                except (ValueError,OverflowError,OSError):
                    stats["skipped_ambiguous_or_invalid"] += 1
                    continue
                app.stdin.write(json.dumps(item)+"\n")
            app.stdin.close()
            result = app.stdout.read()
            if app.wait() or not result:
                raise SystemExit("No usable replies or analysis failed. Check the capture and local storage.")
        finally:
            if app.poll() is None:
                app.kill()
    r = json.loads(result)
    return dict(source="tshark_offline", coverage="standard_port_visible_dns_replies_only",
                **stats, accepted=r["input"]["accepted"], rejected=r["input"]["rejected"],
                rejection_reasons=r["input"]["rejection_reasons"], windows=r["windows"],
                reviews=r["reviews"], policy=r["policy"], watchlist_enabled=False, model_enabled=False)


def read_capture(path):
    if path.is_symlink() or not path.is_file():
        raise SystemExit("Supply an existing regular PCAP or PCAPNG file.")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src, TemporaryDirectory(prefix="noxvante-reader-") as home:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise SystemExit("Expected a regular capture.")
        result = decode(src, home)
        after = path.lstat()
        if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
            raise SystemExit("Capture changed during analysis. Use a completed file.")
        return result


def decode(src, home):
    env = dict(PATH="/usr/bin:/bin", HOME=home, TMPDIR=home, XDG_CONFIG_HOME=home,
               XDG_CACHE_HOME=home, LC_ALL="C", TZ="UTC")
    cmd = [TSHARK,"-n","-r","-","-Y",FILTER,"-T","fields","-E","occurrence=a"]
    for field in FIELDS:
        cmd.extend(["-e",field])
    with subprocess.Popen(cmd,stdin=src,env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          text=True,encoding="utf-8",errors="replace") as reader:
        try:
            result = analyze(reader.stdout, env)
            if reader.wait():
                raise SystemExit("TShark failed. Discarding partial results.")
        except SystemExit:
            if reader.poll() not in (None,0):
                raise SystemExit("TShark failed. Check tshark --version and the input file.") from None
            raise
        finally:
            if reader.poll() is None:
                reader.kill()
    return result


def fixture():
    # Two static DNS replies between documentation addresses, written only to a private file.
    raw = bytearray(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))
    for i,code in enumerate((0,3)):
        dns = struct.pack("!6H",42+i,0x8180+code,1,0,0,0)+b"\x07example\x03org\x00\x00\x01\x00\x01"
        udp = struct.pack("!4H",53,50000+i,len(dns)+8,0)+dns
        ip = struct.pack("!BBHHHBBHII",0x45,0,len(udp)+20,i,0,64,17,0,0xc0000235,0xc0000201)
        total = sum(struct.unpack("!10H",ip))
        while total>65535:
            total=(total>>16)+(total&65535)
        ip = ip[:10]+struct.pack("!H",65535-total)+ip[12:]
        frame = bytes.fromhex("0200000000010200000000020800")+ip+udp
        raw.extend(struct.pack("<4I",1798329600+i,0,len(frame),len(frame))+frame)
    return raw


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version="1.0.2-dev")
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--self-test",action="store_true",help="check the local TShark and NOXVANTE using two example replies")
    group.add_argument("capture",nargs="?",type=Path,help="saved capture path")
    args=parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if os.geteuid()==0:
        raise SystemExit("Use an ordinary account, without sudo.")
    if not APP.is_file() or hashlib.sha256(APP.read_bytes()).hexdigest()!=EXPECTED:
        raise SystemExit("Run inside the verified source checkout. Executable missing or hash differs.")
    if not os.access(TSHARK,os.X_OK):
        raise SystemExit("Expected /usr/bin/tshark.")
    if args.self_test:
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"example.pcap"
            path.write_bytes(fixture())
            r=read_capture(path)
        if (r["selected_frames"],r["accepted"],r["windows"],r["reviews"])!=(2,2,1,0):
            raise SystemExit("Unexpected self-test results. Check the TShark field output.")
        print("PASS: two synthetic replies, one window, zero reviews.")
    else:
        print(json.dumps(read_capture(args.capture),indent=2))


if __name__=="__main__":
    try:
        main()
    except OSError as exc:
        raise SystemExit(f"Local I/O error {exc.errno}. Check file access, TShark and disk space.") from None
