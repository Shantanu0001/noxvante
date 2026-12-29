"""Offline integration check with four fixed DNS queries. Never transmits packets."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

QUESTIONS = ["watch.example.net", "WaTcH.eXample.NET", "sub.watch.example.net", "watch.example.com"]


def checksum(data):
    total = sum(x[0] for x in struct.iter_unpack("!H", data))
    while total > 65535:
        total = (total >> 16) + (total & 65535)
    return 65535 - total


def fixture():
    capture = bytearray(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i, name in enumerate(QUESTIONS):
        labels = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.split("."))
        dns = struct.pack("!6H", i+100, 256, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"
        udp = struct.pack("!4H", 50000+i, 53, len(dns)+8, 0) + dns
        ip = struct.pack("!BBHHHBBHII", 0x45, 0, len(udp)+20, i, 0, 64, 17, 0,
                         0xc0000201, 0xc0000235)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        if checksum(ip) != 0:
            raise ValueError("invalid IPv4 header")
        frame = bytes.fromhex("0200000000020200000000010800") + ip + udp
        capture.extend(struct.pack("<4I", 1798329600+i, 0, len(frame), len(frame)) + frame)
    return bytes(capture)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", default="/etc/suricata/suricata.yaml")
    args = p.parse_args()
    raw = fixture()
    if not Path("/usr/bin/suricata").is_file():
        raise SystemExit("Engine unavailable. Offline rule replay pending.")
    with TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        capture, rules = root/"offline.pcap", root/"example.rules"
        capture.write_bytes(raw)
        rules.write_bytes(subprocess.check_output([sys.executable, "-I", "-S", "dist/noxvante.pyz",
                                                  "rules", "examples/watch.tsv"]))
        base = ["/usr/bin/suricata", "-c", str(Path(args.config).resolve()), "-S", str(rules), "-l", str(root)]
        subprocess.run(base+["-T"],check=True,timeout=90)
        subprocess.run(base+["-r",str(capture),"--runmode","single"],check=True,timeout=90)
        ports = []
        with (root/"eve.json").open() as events:
            for line in events:
                data = json.loads(line)
                if data.get("alert",{}).get("signature_id") == 9200011:
                    ports.append(data["src_port"])
        if sorted(ports) != [50000,50001]:
            raise SystemExit("Unexpected exact-match alerts. Do not promote rules.")
        print("Suricata matched both exact names and neither negative control.")


if __name__ == "__main__":
    main()
