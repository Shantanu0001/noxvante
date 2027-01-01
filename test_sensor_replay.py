"""Exercise the fixed replay and the real detector without Docker or installed sensors."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ci import sensor_replay as replay
from ci import suricata_replay as eve
from noxvante_pcap import convert
from test_suricata import records


def zeek_rows(paired=True):
    rows = []
    for i, name in enumerate(eve.NAMES):
        row = {"ts": 1798329600+i, "id.orig_h": "192.0.2.1", "id.orig_p": 50000+i,
               "id.resp_h": "192.0.2.53", "id.resp_p": 53, "proto": "udp", "trans_id": 100+i,
               "query": name, "qclass": 1, "qtype": 1}
        if paired:
            row.update(rcode=0 if i < 2 else 3, rcode_name="NOERROR" if i < 2 else "NXDOMAIN")
        rows.append(row)
    return rows


def encode(rows):
    return b"".join(json.dumps(row).encode("ascii") + b"\n" for row in rows)


class SensorReplayTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.lab = Path(folder.name)
        self.env = dict(replay.SAFE, HOME=folder.name, TMPDIR=folder.name)
        self.root = Path.cwd()
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def test_sensor_version_banner(self):
        # Run only the shell case that triggered the absolute-path regression.
        script = replay.INSIDE
        check = script[script.index("case "):script.index("esac")+4]
        for text, expected in (("zeek version 9.0.2", b"short"),
                               ("/usr/local/zeek/bin/zeek version 9.0.2", b"absolute"),
                               ("zeek version 9.0.20", None), ("fake version 9.0.2", None)):
            result = subprocess.run(["/bin/sh", "-ec", check+'\necho "$style"'],
                                    capture_output=True, env=dict(self.env, banner=text,
                                    zeek="/usr/local/zeek/bin/zeek"))
            self.assertEqual(result.returncode, int(expected is None))
            self.assertEqual(result.stdout.strip(), expected or b"")

    def test_sensor_isolation(self):
        queries, paired = eve.samples(self.root)
        with patch.object(replay, "run", return_value=(encode(zeek_rows()), b"")) as launch:
            for case, raw in (("queries", queries), ("paired", paired)):
                replay.decode(raw, self.env, self.lab, case)
                args = launch.call_args.args[1]
                self.assertEqual(launch.call_args.kwargs["data"], raw)
                self.assertEqual(args[:4], ["/usr/bin/docker", "--host", "unix:///run/docker.sock", "run"])
                for flag in ("--network=none", "--read-only", "--cap-drop=ALL", "--pull=never",
                             "--security-opt=no-new-privileges:true", "--rm", replay.IMAGE):
                    self.assertIn(flag, args)
                self.assertFalse(any(a.startswith(("--privileged", "--volume", "--mount", "-v"))
                                     for a in args))
                self.assertIn('test "$bytes" -eq '+str(len(raw)), args[-1])

    def test_sensor_wrong_capture(self):
        raw, _ = eve.samples(self.root)
        with patch.object(replay, "run") as launch:
            for case, data in (("queries", raw+b"x"), ("paired", raw), ("other", raw)):
                with self.assertRaisesRegex(replay.Stop, "PCAP"):
                    replay.decode(data, self.env, self.lab, case)
            launch.assert_not_called()

    def test_sensor_image_identity(self):
        image = dict(Id=replay.IMAGE_ID, RepoDigests=[replay.IMAGE], Architecture="amd64",
                     Os="linux", Config={"Volumes": None})
        with patch.object(replay, "binary"), patch.object(replay, "run") as inspect:
            inspect.return_value = json.dumps([image]), b""
            replay.image_check(self.env)
            for key, value in (("Id", "other"), ("RepoDigests", []), ("Architecture", "arm64"),
                               ("Config", {"Volumes": {"/data": {}}})):
                inspect.return_value = json.dumps([{**image, key: value}]), b""
                with self.assertRaises(replay.Stop):
                    replay.image_check(self.env)

    def test_sensor_duplicate_or_missing_transaction(self):
        rows = zeek_rows()
        for changed in (rows[1:], rows+[rows[0]], rows[:3]+[rows[0]]):
            with self.assertRaises(replay.Stop):
                replay.check_dns(encode(changed), True)

    def test_sensor_direction_and_question(self):
        for key, value in (("id.orig_h", "192.0.2.53"), ("id.orig_p", 53), ("id.resp_p", 50000),
                           ("ts", 1798329599), ("query", "other.example.net"), ("qtype", 28)):
            rows = zeek_rows()
            rows[0][key] = value
            with self.assertRaises(replay.Stop):
                replay.check_dns(encode(rows), True)

    def test_sensor_response_metadata(self):
        for values in ({"rcode": False}, {"rcode": 3}, {"rcode_name": "NXDOMAIN"}):
            rows = zeek_rows()
            rows[0].update(values)
            with self.assertRaises(replay.Stop):
                replay.check_dns(encode(rows), True)
        with self.assertRaises(replay.Stop):
            replay.check_dns(encode(zeek_rows(False)), True)

    def test_sensor_unanswered(self):
        rows = zeek_rows(False)
        result = replay.check_dns(encode(rows), False)
        self.assertTrue(all(row[2] is None for row in result.values()))
        rows[3]["rcode"] = 0
        with self.assertRaises(replay.Stop):
            replay.check_dns(encode(rows), False)

    def test_sensor_managed_paired(self):
        path = self.lab/"paired.jsonl"
        path.write_bytes(encode(zeek_rows()))
        replay.managed(self.root, self.env, path, self.lab, True)

    def test_sensor_refusal_without_publication(self):
        path = self.lab/"queries.jsonl"
        path.write_bytes(encode(zeek_rows(False)))
        window = replay.watch(self.root, self.env, path, "zeek", 4)
        self.assertIsNone(window["nx_fraction"])
        replay.managed(self.root, self.env, path, self.lab, False)
        self.assertFalse((self.lab/"noxvante_zeek002.jsonl").exists())

    def test_sensor_eve_mapping(self):
        expected = replay.check_dns(encode(zeek_rows()), True)
        path = self.lab/"eve.json"
        events = records()
        path.write_bytes(encode(events[::-1]))
        replay.check_eve(path, expected)
        for changed in (events+[events[-1]], events[:-1]):
            path.write_bytes(encode(changed))
            with self.assertRaises(replay.Stop):
                replay.check_eve(path, expected)
        events[-1]["dns"]["rcode"] = "NOERROR"
        path.write_bytes(encode(events))
        with self.assertRaises(replay.Stop):
            replay.check_eve(path, expected)

    def fields(self):
        return "".join(f"0x{100+i:04x}\t{1798329600+i}.100000\t192.0.2.1\t\t{name}\t\t{0 if i<2 else 3}\n"
                       for i, name in enumerate(eve.NAMES)).encode("ascii")

    def test_sensor_tshark_mapping(self):
        expected = replay.check_dns(encode(zeek_rows()), True)
        data = self.fields()
        for changed in (data+data, data.replace(b"0x0064", b"0x0069"),
                        data.replace(b"\t3\n", b"\t0\n"), data.replace(b"192.0.2.1", b"192.0.2.2")):
            with self.assertRaises(replay.Stop):
                replay.check_tshark({"convert": convert}, changed, expected)

    def test_sensor_same_redacted_window(self):
        path = self.lab/"input.jsonl"
        path.write_bytes(encode(zeek_rows()))
        expected = replay.check_dns(path.read_bytes(), True)
        window = replay.watch(self.root, self.env, path, "zeek")
        path.write_bytes(encode(records()))
        self.assertEqual(replay.watch(self.root, self.env, path, "eve3", source="suricata"), window)
        lines = replay.check_tshark({"convert": convert}, self.fields(), expected)
        path.write_text("\n".join(lines)+"\n", encoding="ascii")
        self.assertEqual(replay.watch(self.root, self.env, path, "eve3", source="tshark_adapter"), window)
        self.assertNotIn("client", window)
        self.assertNotIn("exact_example", window)
