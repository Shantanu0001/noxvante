"""Exercise the offline replay with synthetic rows only."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ci import historical_replay as replay


def row(**values):
    base = {"ts": "299.999999", "id.orig_h": "192.0.2.1", "id.resp_p": "53",
            "proto": "udp", "query": "unit.example.com", "qclass": "1",
            "qtype": "1", "rcode": "0", "rcode_name": "NOERROR"}
    base.update(values)
    return "\t".join(base.get(field, "-") for field in replay.FIELDS)


class HistoricalReplayTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.lab = Path(directory.name)
        self.env = dict(replay.SAFE, HOME=directory.name, TMPDIR=directory.name)
        self.output = io.StringIO()
        self.enterContext(contextlib.redirect_stdout(self.output))

    def fixture(self, rows, key="N4", fields=replay.FIELDS):
        header = ["#"] * 6 + ["\t".join(["#fields", *fields]), "#types"]
        raw = "\n".join(header + rows + ["#close\t-"]).encode("ascii") + b"\n"
        self.enterContext(patch.dict(replay.SOURCES, {key: ("fixture", len(rows), replay.digest(raw))}))
        return raw

    def test_history_changed_source(self):
        raw = self.fixture([row()])
        for changed in (raw[:-1], raw.replace(b"unit", b"edit"), raw + b"\n"):
            with self.assertRaises(replay.Stop):
                replay.prepare("N4", changed)

    def test_history_file_limits(self):
        path = self.lab / "bad.log"
        path.write_bytes(b"x" * (replay.LIMIT + 1))
        with self.assertRaises(replay.Stop):
            replay.read_log(path)
        path.write_bytes(b"ok")
        self.assertEqual(replay.read_log(path), b"ok")
        link = self.lab / "link"
        link.symlink_to(path)
        with self.assertRaises(replay.Stop):
            replay.read_log(link)

    def test_history_schema(self):
        with self.assertRaises(replay.Stop):
            replay.prepare("N4", self.fixture([row()], fields=replay.FIELDS[::-1]))
        with self.assertRaises(replay.Stop):
            replay.prepare("N4", self.fixture([row() + "\textra"]))

    def test_history_population(self):
        rows = [row(qtype="28"), row(qclass="3"), row(qtype="12"),
                row(proto="tcp"), row(**{"id.resp_p": "5353"})]
        data, codes = replay.prepare("N4", self.fixture(rows))
        self.assertEqual(codes, {"NOERROR": 1})
        self.assertEqual(len(data.splitlines()), 1)
        self.assertEqual(json.loads(self.output.getvalue().splitlines()[-1][6:])["excluded"],
                         {"outside_port_53": 1, "non_udp": 1, "other_class_or_type": 2})

    def test_history_mixed_clients(self):
        with self.assertRaises(replay.Stop):
            replay.prepare("N4", self.fixture([row(), row(**{"id.orig_h": "192.0.2.2"})]))

    def test_history_unanswered(self):
        data, codes = replay.prepare("N4", self.fixture([row(rcode="-", rcode_name="-")]))
        self.assertEqual(codes, {"unanswered": 1})
        self.assertNotIn("rcode", json.loads(data))
        self.assertNotIn("rcode_name", json.loads(data))

    def test_history_inconsistent_fields(self):
        for record in (row(rcode="3"), row(rcode_name="-"), row(ts="1e3"), row(query="-")):
            with self.assertRaises(replay.Stop):
                replay.prepare("N4", self.fixture([record]))

    def test_history_window_boundary(self):
        raw = self.fixture([row(), row(ts="300.000000")])
        data, _ = replay.prepare("N4", raw)
        self.assertIn(b"299.999999", data)
        with patch.dict(replay.NORMALIZED, N4=replay.digest(data)), patch.dict(
                replay.EXPECTED, N4=(2, 0, 2, 0)):
            replay.evaluate("N4", raw, Path.cwd(), self.lab, self.env)
        output = self.output.getvalue()
        self.assertIn("RESULT ", output)
        self.assertNotIn("unit.example.com", output)
        self.assertNotIn("192.0.2.1", output)

    def test_history_refusal(self):
        rows = [row()] * 3081 + [row(rcode="-", rcode_name="-")] * 170
        raw = self.fixture(rows, "83-1")
        data, _ = replay.prepare("83-1", raw)
        with patch.dict(replay.NORMALIZED, {"83-1": replay.digest(data)}):
            replay.evaluate("83-1", raw, Path.cwd(), self.lab, self.env)
        self.assertFalse((self.lab / "83-1.summary").exists())
        self.assertIn("WITHHELD ", self.output.getvalue())
