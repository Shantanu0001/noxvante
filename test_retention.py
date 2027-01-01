"""Exercise the service contract using synthetic records and disposable files."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from deploy.retention import expire

PYTHON = [sys.executable, "-I", "-S"]
HELPER = [*PYTHON, "deploy/retention.py"]


class ServiceRetention(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.outbox = Path(temp.name)

    def aged(self, name):
        target = self.outbox / name
        target.write_bytes(b"synthetic")
        target.chmod(0o600)
        os.utime(target, (1, 1))
        return target

    def invoke(self, args, expected=0):
        result = subprocess.run(args, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)
        if expected:
            self.assertFalse(result.stdout)
        return result

    def test_service_guard(self):
        lines = Path("deploy/noxvante@.service").read_text().splitlines()
        commands = [line for line in lines if line.startswith(("ExecStartPre=", "ExecStart="))]
        self.assertEqual(len(commands), 2)
        self.assertEqual(commands[0], "ExecStartPre=/usr/bin/python3 -I -S "
                         "/opt/noxvante/current/deploy/retention.py --check-instance=%i")
        self.assertTrue(commands[1].startswith("ExecStart="))
        self.assertIn("/inbox/%i.jsonl ", commands[1])
        self.assertTrue(commands[1].endswith("/outbox/%i.jsonl"))

    def test_instance_matches_report(self):
        for suffix in ("A", "_", "Zeek_01", "x"*100):
            instance = "noxvante_" + suffix
            self.invoke([*HELPER, "--check-instance=" + instance])
            self.aged(instance + ".jsonl")
        self.assertEqual(expire(self.outbox, 30)["eligible"], 4)

    def test_unsupported_instances(self):
        for name in ("", "canary001", "noxvante_", "noxvante_2026-12-01", "noxvante_é",
                     "noxvante_x.jsonl", "noxvante_a/b", "noxvante_x\n", "noxvante_"+"a"*101):
            result = self.invoke([*HELPER, "--check-instance=" + name], 2)
            self.assertIn(b"invalid service instance", result.stderr)
            if name:
                self.assertNotIn(name.encode(), result.stderr)

    def test_guard_cannot_apply(self):
        old = self.aged("noxvante_old.jsonl")
        args = [*HELPER, self.outbox, "--days", "30"]
        for extra in (["--check-instance=noxvante_batch", "--apply"], ["--app"]):
            self.invoke([*args, *extra], 2)
            self.assertTrue(old.is_file())

    def test_preview_reconciles_names(self):
        for name in ("canary001.jsonl", "noxvante_2026-12-01.jsonl", "noxvante_canary001.jsonl",
                     "noxvante_batch001.cms"):
            self.aged(name)
        result = self.invoke([*HELPER, self.outbox, "--days", "30"])
        stats = json.loads(result.stdout)
        self.assertEqual((stats["scanned"], stats["eligible"], stats["skipped"]), (4, 2, 2))
        self.assertEqual(stats["skip_reasons"]["name"], 2)
        self.assertTrue(stats["dry_run"])
        self.assertEqual(stats["removed"], 0)
        for path in self.outbox.iterdir():
            self.assertNotIn(path.name.encode(), result.stdout + result.stderr)
        self.assertEqual(len(list(self.outbox.iterdir())), 4)

    def test_retention_bounds(self):
        target = self.aged("noxvante_aged.jsonl")
        with patch("deploy.retention.time.time", return_value=1+30*86400):
            self.assertEqual(expire(self.outbox, 30, apply=True)["removed"], 0)
        for days, apply in ((0, True), (3651, True), (True, True), (30, "false")):
            with self.assertRaises(ValueError):
                expire(self.outbox, days, apply)
        self.assertTrue(target.exists())

    def test_owner_and_private_outbox(self):
        from deploy.retention import skip_reason
        target = self.aged("noxvante_report.cms")
        with patch("deploy.retention.os.geteuid", return_value=os.geteuid()+1):
            self.assertEqual(skip_reason(target.stat(), 100), "owner")
            with self.assertRaises(PermissionError):
                expire(self.outbox, 30, apply=True)
        self.outbox.chmod(0o750)
        with self.assertRaises(PermissionError):
            expire(self.outbox, 30, apply=True)
        self.assertTrue(target.exists())

    def test_apply_scope_and_reconciliation(self):
        aged = self.aged("noxvante_batch001.jsonl")
        self.aged("noxvante_shared.cms").chmod(0o640)
        (self.outbox / "noxvante_recent.jsonl").touch(mode=0o600)
        (self.outbox / "noxvante_link.jsonl").symlink_to(aged)
        (self.outbox / "noxvante_dir.jsonl").mkdir()
        os.link(self.aged("noxvante_first.cms"), self.outbox / "noxvante_second.cms")
        self.aged("partition_123.json")
        self.aged("feed.json")
        preview = expire(self.outbox, 30)
        self.assertEqual(preview["skip_reasons"], dict(name=2, non_regular=2, links=2,
                                                    owner=0, permissions=1, within_retention=1))
        self.assertEqual(preview["scanned"], preview["eligible"] + preview["skipped"])
        self.assertEqual(preview["skipped"], sum(preview["skip_reasons"].values()))
        actual = expire(self.outbox, 30, apply=True)
        self.assertEqual(actual["skip_reasons"], preview["skip_reasons"])
        self.assertEqual(actual["removed"], 1)
        self.assertFalse(aged.exists())
        self.assertEqual(len(list(self.outbox.iterdir())), 8)

    def test_sensor_canaries(self):
        for sample, policy, instance, sensor, accepted, windows in (
                ("dns", "pilot", "noxvante_zeek001", "zeek", 26, 8),
                ("eve", "eve", "noxvante_eve001", "eve3", 2, 1)):
            self.invoke([*HELPER, "--check-instance=" + instance])
            target = self.outbox / (instance + ".jsonl")
            result = self.invoke([*PYTHON, "dist/noxvante.pyz", "detect", f"examples/{sample}.jsonl",
                                  "--config", f"deploy/{policy}.toml", "--output", target])
            audit = json.loads(result.stderr.splitlines()[-1])
            self.assertEqual((audit["event"], audit["sensor"], audit["status"]), ("completed", sensor, 0))
            summary = json.loads(target.read_bytes())
            self.assertEqual((summary["input"]["accepted"], summary["windows"], summary["reviews"]),
                             (accepted, windows, 0))
            os.utime(target, (1, 1))
        self.assertEqual(expire(self.outbox, 30)["eligible"], 2)

    def test_wrong_sensor_no_publication(self):
        for sample, policy in (("dns", "eve"), ("eve", "pilot")):
            target = self.outbox / f"noxvante_wrong_{sample}.jsonl"
            result = self.invoke([*PYTHON, "dist/noxvante.pyz", "detect", f"examples/{sample}.jsonl",
                                  "--config", f"deploy/{policy}.toml", "--output", target], 2)
            audit = json.loads(result.stderr.splitlines()[-1])
            self.assertEqual((audit["event"], audit["status"]), ("failed", 2))
            self.assertFalse(target.exists())
