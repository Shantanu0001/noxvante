"""Synthetic detect audit streams and aggregate monitoring, including actual CLI retries."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from deploy.monitor import measure

APP = Path("dist/noxvante.pyz")
ZE = Path("examples/dns.jsonl").read_text()


def detect(*options, data=ZE, source=False, code=0):
    cmd = [sys.executable, "-B", "-S", "dga.py"] if source else [sys.executable, "-I", "-S", APP]
    result = subprocess.run([*cmd, "detect", "-", "--audit", "--summary-only", *options],
                            input=data, text=True, capture_output=True, timeout=20)
    if result.returncode != code:
        raise AssertionError(result.stderr)
    return result.stderr.splitlines()


class AuditMonitor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.job = detect()
        cls.start, cls.end = map(json.loads, cls.job)

    def altered(self, **changes):
        return [json.dumps(dict(self.start, run="second")),
                json.dumps(dict(self.end, **changes, run="second"))]

    def test_build_identity(self):
        self.assertEqual(self.end["build_sha256"], sha256(APP.read_bytes()).hexdigest())
        self.assertEqual(self.end["build_kind"], "zipapp")
        direct = detect(source=True)
        src = json.loads(direct[-1])
        self.assertEqual(src["build_kind"], "source")
        self.assertEqual(src["policy_sha256"], self.end["policy_sha256"])
        self.assertRaises(ValueError, measure, self.job + direct, 1)

    def test_explicit_defaults(self):
        second = detect("--sensor", "zeek", "--min-sites", "10", "--min-ratio", "0.50",
                        "--seconds", "300", "--offset", "0", data=ZE + "# extra\n")
        stats = measure(self.job + second, 1)
        self.assertEqual((stats["accepted"], stats["ignored"], stats["attention"]), (52, 1, 0))

    def test_unmanaged_policy_separation(self):
        for args in (("--min-sites", "3"), ("--strict",), ("--watch", "examples/watch.tsv"),
                     ("--seconds", "600"), ("--min-ratio", "0.4"), ("--offset", "5")):
            with self.subTest(args=args):
                other = detect(*args, data=ZE + "\n")
                self.assertNotEqual(self.end["policy_sha256"], json.loads(other[-1])["policy_sha256"])
                self.assertRaises(ValueError, measure, self.job + other, 1)

    def test_version_and_build_separation(self):
        second = [json.dumps(dict(json.loads(line), version="1.0.1")) for line in self.altered()]
        self.assertRaises(ValueError, measure, self.job + second, 1)
        for change in (dict(version="1.0.1"), dict(build_sha256="b"*64),
                       dict(policy_sha256="c"*64), dict(config_sha256="a"*64),
                       dict(build_kind="source")):
            self.assertRaises(ValueError, measure, self.job + self.altered(**change), 1)

    def test_managed_eve_exclusions(self):
        stats, request, first, second = Path("examples/eve.jsonl").read_text().splitlines()
        with TemporaryDirectory() as root:
            feed = Path(root)/"delivery.jsonl"
            output = Path(root)/"alerts.jsonl"
            feed.write_text("\n".join([stats, request]*100 + [first, second]) + "\n")
            p = subprocess.run([sys.executable, "-I", "-S", APP, "detect", feed,
                                "--config", "deploy/eve.toml", "--layout", "ecs", "--output", output],
                               text=True, capture_output=True, timeout=20)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(output.read_bytes(), b"")
            self.assertNotIn(root, p.stderr)
            self.assertNotIn("192.0.2.", p.stderr)
            data = measure(p.stderr.splitlines(), 1, expected_runs=1, require_current=True)
            self.assertEqual((data["lines"], data["accepted"], data["rejected"]), (202, 2, 0))
            self.assertEqual((data["excluded_dns_request"], data["excluded_non_dns"]), (100, 100))
            self.assertEqual((data["coverage_available"], data["attention"]), (1, 0))

    def test_exact_retry_accounting(self):
        retry = detect()
        m = measure(self.job + retry, 1)
        self.assertEqual((m["started"], m["completed"], m["repeated_inputs"]), (2, 2, 1))
        self.assertEqual((m["windows"], m["accepted"], m["lines"], m["attention"]), (8, 26, 26, 1))
        self.assertEqual(m["elapsed_ms"], self.end["elapsed_ms"] + json.loads(retry[-1])["elapsed_ms"])
        self.assertRaises(ValueError, measure, self.job + self.altered(reviews=1), 1)
        self.assertRaises(ValueError, measure, self.job + self.job, 1)

    def test_rejected_and_ignored(self):
        bad = dict(json.loads(ZE.splitlines()[0]), rcode=2, rcode_name="REFUSED")
        rows = detect(data=ZE + "\n# comment\n" + json.dumps(bad) + "\n")
        stats = measure(rows, 1)
        self.assertEqual((stats["ignored"], stats["rejected"], stats["rcode_conflicts"]), (2, 1, 1))
        self.assertEqual(stats["lines"], 29)

    def test_coverage_validation(self):
        for patch in (dict(lines=27), dict(ignored=False), dict(lines=26.0), dict(excluded=None),
                      dict(excluded={"unknown": 0}), dict(excluded={"non_dns": 1}, lines=27),
                      dict(rcode_conflicts=1), dict(excluded={"dns_request": -1}, sensor="eve3"),
                      dict(sensor="eve3", missing_responses=1)):
            with self.subTest(patch=patch):
                self.assertRaises(ValueError, measure, self.altered(**patch), 1)

    def test_required_completion_fields(self):
        for key in ("sensor", "version", "build_kind", "build_sha256", "policy_sha256",
                    "input_sha256", "lines", "ignored", "excluded", "rcode_conflicts", "audit_schema"):
            row = dict(self.end)
            del row[key]
            self.assertRaises((ValueError, KeyError), measure, [self.job[0], json.dumps(row)], 1)
        for patch in (dict(input_sha256="X"*64), dict(policy_sha256=""), dict(build_sha256=True)):
            self.assertRaises(ValueError, measure, self.altered(**patch), 1)

    def test_missing_and_unfinished(self):
        totals = measure(self.job + self.altered()[:1], 1, expected_runs=3)
        self.assertEqual((totals["missing_starts"], totals["unfinished"], totals["attention"]), (1, 1, 1))
        self.assertEqual(measure(self.job, 1, expected_runs=0)["extra_starts"], 1)
        self.assertEqual(measure([], 1, expected_runs=2)["missing_starts"], 2)
        failed = detect("--strict", data="bad\n", code=2)
        metrics = measure(failed, 1, expected_runs=1)
        self.assertEqual((metrics["failed"], metrics["unfinished"], metrics["attention"]), (1, 0, 1))

    def test_legacy_isolation(self):
        old = Path("evidence/ecs-audit.jsonl").read_text().splitlines()
        self.assertEqual(measure(old, 1)["coverage_available"], 0)
        self.assertRaises(ValueError, measure, old, 1, require_current=True)
        self.assertRaises(ValueError, measure, old + self.job, 1)
        copy = [json.dumps(dict(json.loads(line), run="another")) for line in old]
        self.assertRaises(ValueError, measure, old + copy, 1)

    def test_monitor_cli(self):
        def invoke(rows, expected, status):
            result = subprocess.run([sys.executable, "-I", "-S", "deploy/monitor.py", "--require-current",
                                     "--max-review-fraction", "1", "--expected-runs", str(expected)],
                                    input="\n".join(rows) + "\n", text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, status, result.stderr)
            for private in ("192.0.2.", "example.com", self.end["input_sha256"], self.end["run"]):
                self.assertNotIn(private, result.stdout + result.stderr)
            return result.stdout
        self.assertIn("noxvante_batch_attention 0\n", invoke(self.job, 1, 0))
        self.assertIn("noxvante_batch_missing_starts 1\n", invoke(self.job, 2, 1))
        duplicate = '{"accepted":26,' + self.job[1][1:]
        self.assertEqual(invoke([self.job[0], duplicate], 1, 1), "")
