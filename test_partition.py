"""End-to-end tests for the opt-in collector contract. All traffic is synthetic."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

START = 1798329600


def records(n, second=START):
    return b"".join(json.dumps({"id.orig_h": "192.0.2.8", "ts": second,
                                "query": f"test{i}.com", "rcode": 3}).encode() + b"\n"
                    for i in range(n))


class PartitionTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = self.root / "store"
        self.store.mkdir(mode=0o700)
        self.source = self.root / "input"
        self.policy = self.root / "policy"
        self.policy.write_bytes(Path("deploy/pilot.toml").read_bytes())
        self.manifest = self.root / "manifest"
        self.command = [sys.executable, "-I", "-S", "deploy/partition.py", self.source,
                        "--config", self.policy, "--manifest", self.manifest,
                        "--sensor-id", "lab01", "--store", self.store]
        self.prepare(records(10))

    def prepare(self, raw, start=START, **kwargs):
        self.source.write_bytes(raw)
        self.meta = dict(schema=1, sensor_id="lab01", sensor="zeek", start=start, end=start+300,
                         closed_through=start+300, complete=True, lines=len(raw.splitlines()),
                         input_sha256=sha256(raw).hexdigest(),
                         config_sha256=sha256(self.policy.read_bytes()).hexdigest())
        self.meta.update(kwargs)
        self.manifest.write_text(json.dumps(self.meta))

    def job(self, code=0):
        run = subprocess.run(self.command, capture_output=True, timeout=20)
        self.assertEqual(run.returncode, code, run.stderr)
        self.assertFalse(run.stdout if code else run.stderr)
        for field in (b"192.0.2.", b"test0.com", str(self.root).encode(), b"Traceback"):
            self.assertNotIn(field, run.stdout + run.stderr)
        result = json.loads(run.stderr if code else run.stdout)
        self.assertEqual(result["event"], "partition_failed" if code else "partition_published")
        return result

    def test_split_delivery_and_retry(self):
        raw = self.source.read_bytes().splitlines(keepends=True)
        for fragment in (raw[:5], raw[5:]):
            self.source.write_bytes(b"".join(fragment))
            self.assertEqual(self.job(3)["reason"], "delivery_mismatch")
            self.assertEqual(list(self.store.iterdir()), [])
        self.source.write_bytes(b"".join(raw))
        result = self.job()
        self.assertEqual((result["accepted"], result["windows"], result["reviews"]), (10, 1, 1))
        report = next(self.store.glob("*.jsonl"))
        rows = report.read_bytes()
        self.assertNotIn(b"192.0.2.", rows)
        self.assertNotIn(b"test0.com", rows)
        window, summary = map(json.loads, rows.splitlines())
        self.assertEqual(window["distinct_nx_sites"], 10)
        self.assertEqual(summary["partition"]["run"], result["run"])
        self.assertEqual(summary["partition"]["app_sha256"], sha256(Path("dist/noxvante.pyz").read_bytes()).hexdigest())
        self.assertEqual(report.stat().st_mode & 0o777, 0o600)
        self.source = self.root / "renamed"
        self.source.write_bytes(b"".join(raw))
        self.command[4] = self.source
        self.job(6)
        self.prepare(records(11))
        self.job(6)
        self.assertEqual(report.read_bytes(), rows)
        report.unlink()
        self.job(6)  # A retained reservation outlives the report.

    def test_concurrent_delivery(self):
        with subprocess.Popen(self.command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first:
            second = subprocess.run(self.command, capture_output=True, timeout=20)
            first.communicate(timeout=20)
        self.assertEqual(sorted((first.returncode, second.returncode)), [0, 6])
        self.assertEqual(len(list(self.store.glob("*.jsonl"))), 1)

    def test_check_even_unflagged_windows(self):
        for t in (START-1, START+300):
            self.prepare(records(10) + records(1, t))
            self.assertEqual(self.job(3)["reason"], "outside_interval")
            self.assertEqual(list(self.store.iterdir()), [])
        self.prepare(records(1, START+299)
                     .replace(str(START+299).encode(), str(START+299).encode() + b".999999999"))
        self.assertEqual(self.job()["reviews"], 0)
        self.prepare(records(1, START+300), START+300)
        self.job()
        self.assertEqual(len(list(self.store.glob("*.jsonl"))), 2)

    def test_closure_and_identity(self):
        for change in (dict(complete=False), dict(complete=1), dict(closed_through=START+299),
                       dict(closed_through=253402300800), dict(end=START+600), dict(start=START+1),
                       dict(sensor_id="other"), dict(sensor="eve3"), dict(lines=2),
                       dict(config_sha256="0"*64), dict(input_sha256="0"*64)):
            with self.subTest(change=change):
                self.prepare(records(1), **change)
                self.job(3)
                self.assertEqual(list(self.store.iterdir()), [])

    def test_invalid_contract(self):
        for change in (dict(lines=True), dict(start=1.5), dict(schema=2), dict(extra="field")):
            self.prepare(records(1), **change)
            self.job(2)
        self.manifest.write_text('{"schema":1,' + json.dumps(self.meta)[1:])
        self.job(2)
        self.prepare(records(1) + b"bad\n")
        self.job(2)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_offset_and_policy_switch(self):
        self.policy.write_text(self.policy.read_text().replace("offset = 0", "offset = 5"))
        self.prepare(records(1))
        self.job(3)
        self.prepare(records(1, START+5), START+5)
        self.job()
        self.policy.write_bytes(Path("deploy/pilot.toml").read_bytes())
        self.prepare(records(1, START+300), START+300)
        self.assertEqual(self.job(3)["reason"], "different_feed")

    def test_eve_summary(self):
        self.policy.write_bytes(Path("deploy/eve.toml").read_bytes())
        self.prepare(Path("examples/eve.jsonl").read_bytes(), 1798351500, sensor="eve3")
        result = self.job()
        self.assertEqual(result["accepted"], 2)
        self.assertEqual(result["excluded"], {"dns_request": 1, "non_dns": 1})
        self.assertEqual(len(next(self.store.glob("*.jsonl")).read_bytes().splitlines()), 1)

    def test_refuse_unsafe_storage_and_input(self):
        self.store.chmod(0o755)
        self.job(2)
        self.store.chmod(0o700)
        real = self.source.rename(self.root / "real")
        self.source.symlink_to(real)
        self.job(4)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_reject_raw_policy(self):
        self.policy.write_text(self.policy.read_text().replace('"redacted"', '"raw"'))
        self.prepare(records(1))
        self.job(2)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_build_integrity(self):
        (self.root / "deploy").mkdir()
        (self.root / "dist").mkdir()
        runner = self.root / "deploy/partition.py"
        runner.write_bytes(Path("deploy/partition.py").read_bytes())
        (self.root / "dist/noxvante.pyz").write_bytes(b"wrong build")
        self.command[3] = runner
        self.assertEqual(self.job(3)["reason"], "wrong_build")
        self.assertEqual(list(self.store.iterdir()), [])

    def test_orphan_reservation_blocks_retry(self):
        self.job()
        self.prepare(records(1, START+300), START+300)
        pending = self.store / f"partition_{START+300}.json"
        pending.write_text("{}")
        self.job(6)
        self.assertEqual(pending.read_text(), "{}")
        self.assertEqual(len(list(self.store.glob("*.jsonl"))), 1)
