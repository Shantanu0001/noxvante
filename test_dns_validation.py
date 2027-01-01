"""Response consistency and query semantics across both DNS input profiles."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from domains import Invalid, Suffixes
from telemetry import event, response


class DNSValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psl = Suffixes()
        cls.sample = Path("examples/dns.jsonl").read_text().splitlines()
        cls.zeek = json.loads(cls.sample[0])
        cls.eve = json.loads(Path("examples/eve.jsonl").read_text().splitlines()[2])

    def parse(self, sensor, **fields):
        if sensor == "zeek":
            row = {**self.zeek, **fields}
        else:
            row = {**self.eve, "dns": {**self.eve["dns"], **fields}}
        return event(json.dumps(row), self.psl, 300, 0, sensor)[-1]

    def test_response_matrix(self):
        names = ("NOERROR FORMERR SERVFAIL NXDOMAIN NOTIMP REFUSED YXDOMAIN YXRRSET "
                 "NXRRSET NOTAUTH NOTZONE DSOTYPENI - - - - BADVERS BADKEY BADTIME "
                 "BADMODE BADNAME BADALG BADTRUNC BADCOOKIE").split()
        for expected, name in enumerate(names):
            if name == "-":
                continue
            kind = {0: "ok", 3: "nx"}.get(expected, "other")
            self.assertEqual(response({"rcode_name": name.lower()}), kind)
            for number in range(len(names)):
                with self.subTest(name=name, number=number):
                    row = {"rcode": number, "rcode_name": name}
                    if number == expected:
                        self.assertEqual(response(row), kind)
                    else:
                        with self.assertRaisesRegex(Invalid, "conflicting_rcode"):
                            response(row)

    def test_zeek_aliases(self):
        for n in (16, 3842):
            self.assertEqual(self.parse("zeek", rcode=n, rcode_name="BADSIG"), "other")
        for n in range(11, 16):
            self.assertEqual(self.parse("zeek", rcode=n, rcode_name=f"unassigned-{n}"), "other")
        for n, name in ((3842, "BADVERS"), (17, "BADSIG"), (12, "unassigned-11")):
            with self.assertRaisesRegex(Invalid, "conflicting_rcode"):
                self.parse("zeek", rcode=n, rcode_name=name)

    def test_numeric_extensions(self):
        for n in range(4096):
            kind = {0: "ok", 3: "nx"}.get(n, "other")
            self.assertEqual(response({"rcode": n}), kind)
            self.assertEqual(response({"rcode_name": f"RCODE{n}"}), kind)
            self.assertEqual(response({"rcode": n, "rcode_name": f"rcode{n}"}), kind)
        with self.assertRaisesRegex(Invalid, "conflicting_rcode"):
            response({"rcode": 2, "rcode_name": "RCODE5"})

    def test_invalid_response_fields(self):
        for n in (False, 0.0, "2", -1, 4096):
            with self.assertRaisesRegex(Invalid, "bad_rcode$"):
                response({"rcode": n, "rcode_name": "SERVFAIL"})
        for name in ("", "2", 2, [], " NXDOMAIN", "SÉRVFAIL"):
            with self.assertRaisesRegex(Invalid, "bad_rcode_name"):
                response({"rcode_name": name})
        for name in ("SERVFAILL", "RCODE", "RCODE03", "RCODE4096", "unassigned-16"):
            with self.assertRaisesRegex(Invalid, "unsupported_rcode_name"):
                response({"rcode": 2, "rcode_name": name})

    def test_absent_zeek_fields(self):
        for fields in ({}, {"rcode_name": None}, {"rcode_name": "-"}):
            self.assertEqual(response(fields), "missing")
            self.assertEqual(response({**fields, "rcode": 3}), "nx")
        self.assertEqual(response({"rcode": None, "rcode_name": "NOERROR"}), "ok")

    def test_query_opcode_types(self):
        for sensor in ("zeek", "eve3"):
            self.assertEqual(self.parse(sensor), "nx")
            self.assertEqual(self.parse(sensor, opcode=0), "nx")
            for value in (False, True, 0.0, 1.0, "0", None, [], {}):
                with self.subTest(sensor=sensor, value=value):
                    with self.assertRaisesRegex(Invalid, "bad_opcode"):
                        self.parse(sensor, opcode=value)
            for value in (1, 5, -1):
                with self.assertRaisesRegex(Invalid, "non_query_opcode"):
                    self.parse(sensor, opcode=value)

    def test_eve_response_names(self):
        for name, kind in (("nxdomain", "nx"), ("RCODE3", "nx"), ("RCODE0", "ok"),
                           ("REFUSED", "other"), ("RCODE4095", "other")):
            self.assertEqual(self.parse("eve3", rcode=name), kind)
        for name in ("-", None, "3", 3, "REFFUSED"):
            with self.assertRaises(Invalid):
                self.parse("eve3", rcode=name)

    def invoke(self, source, *args, payload=None):
        return subprocess.run([sys.executable, "-I", "-S", "dist/noxvante.pyz", "detect",
                               source, "--audit", *args], input=payload, text=True,
                              capture_output=True, timeout=20)

    def test_completed_audit_counts_conflicts(self):
        changes = [{}, {"rcode": 2, "rcode_name": "REFUSED"}, {"opcode": False},
                   {"rcode_name": "UNKNOWN"}, {"rcode_name": "RCODE2"}]
        payload = "".join(json.dumps({**self.zeek, **row}) + "\n" for row in changes)
        result = self.invoke("-", "--summary-only", payload=payload)
        self.assertEqual(result.returncode, 0, result.stderr)
        info = json.loads(result.stdout)["input"]
        self.assertEqual((info["accepted"], info["rejected"]), (1, 4))
        self.assertEqual(info["rejection_reasons"],
                         {"conflicting_rcode": 2, "bad_opcode": 1, "unsupported_rcode_name": 1})
        audit = json.loads(result.stderr.splitlines()[-1])
        self.assertEqual((audit["event"], audit["rcode_conflicts"]), ("completed", 2))
        for private in (self.zeek["query"], self.zeek["id.orig_h"], "REFUSED"):
            self.assertNotIn(private, result.stderr)

    def check_failure(self, fields, code, reason, *args):
        with TemporaryDirectory() as tmp:
            src, output = Path(tmp)/"input.jsonl", Path(tmp)/"report.jsonl"
            extra = json.dumps({**self.zeek, **fields})
            src.write_text("\n".join([*self.sample, extra]) + "\n")
            result = self.invoke(src, "--output", output, *args)
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertFalse(output.exists())
            self.assertEqual(result.stdout, "")
            audit = json.loads(result.stderr.splitlines()[-1])
            self.assertEqual((audit["event"], audit["reason"]), ("failed", reason))
            self.assertNotIn("rcode_conflicts", audit)

    def test_strict_no_report(self):
        for fields in ({"opcode": 0.0}, {"opcode": False}, {"rcode": 2, "rcode_name": "REFUSED"}):
            self.check_failure(fields, 2, "invalid_input", "--strict")

    def test_labeled_no_report(self):
        self.check_failure({"rcode": 2, "rcode_name": "REFUSED"}, 2, "invalid_input",
                           "--truth", "examples/truth.jsonl")

    def test_managed_rejection_limit(self):
        self.check_failure({"rcode": 2, "rcode_name": "REFUSED"}, 3, "quality_limit",
                           "--config", "deploy/pilot.toml")
