"""Black-box tests of the deployed zipapp plus focused failure-injection tests."""
from dataclasses import replace
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from build import build
from domains import Suffixes, Invalid
from ops import Policy, StopBatch, snapshot, publish
from research import ClientSample
from telemetry import event, Excluded, Evaluation

APP = [sys.executable, "-I", "-S", "dist/noxvante.pyz"]
INPUT = Path("examples/dns.jsonl")
PSL = Suffixes()
EVE = json.loads(Path("examples/eve.jsonl").read_text().splitlines()[2])
CFG = Path("deploy/pilot.toml")


class BatchTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root/"result"
        self.config = self.root/"policy.toml"
        self.config.write_bytes(CFG.read_bytes())

    def run_job(self, *extra, code=0, source=INPUT, policy=None):
        p = subprocess.run([*APP,"detect",str(source),"--config",str(policy or self.config),
                            "--output",str(self.output),*extra],capture_output=True,timeout=15)
        self.assertEqual(p.returncode,code,p.stderr)
        self.assertEqual(p.stdout,b"")
        for hidden in (b"example.",b"192.0.2.",b"Traceback",str(self.root).encode()):
            self.assertNotIn(hidden,p.stderr)
        first,last = [json.loads(x) for x in p.stderr.splitlines()]
        self.assertEqual(first["run"],last["run"])
        self.assertEqual(last["status"],code)
        self.assertFalse(list(self.root.glob(".noxvante-*")))
        if code not in (0,6,7):
            self.assertFalse(self.output.exists())
        return last

    def edit(self, a, b):
        text = self.config.read_text()
        self.assertIn(a,text)
        self.config.write_text(text.replace(a,b))

    def test_rebuild(self):
        build(self.output)
        self.assertEqual(self.output.read_bytes(),Path(APP[-1]).read_bytes())

    def test_private_publish(self):
        last = self.run_job()
        self.assertEqual(self.output.stat().st_mode & 0o777,0o600)
        r = json.loads(self.output.read_text())
        self.assertEqual(last["accepted"],26)
        self.assertEqual(r["windows"],8)
        self.assertEqual(r["config_sha256"],last["config_sha256"])

    def test_cannot_overwrite(self):
        self.output.write_text("preserve")
        self.run_job(code=6)
        self.assertEqual(self.output.read_text(),"preserve")

    def test_symlink(self):
        self.output.symlink_to(self.config)
        self.run_job(code=6)
        self.assertEqual(self.config.read_bytes(),CFG.read_bytes())

    def test_no_clobber_race(self):
        with self.assertRaises(StopBatch) as e:
            with publish(self.output):
                print("first")
                self.output.write_text("concurrent")
        self.assertEqual(e.exception.code,6)
        self.assertEqual(self.output.read_text(),"concurrent")

    def test_fsync_failure(self):
        with self.assertRaises(OSError), patch("ops.os.fsync",side_effect=OSError(28,"disk full")):
            with publish(self.output):
                print("never commit")
        self.assertEqual(list(self.root.iterdir()),[self.config])

    def test_concurrent_jobs(self):
        args = [*APP,"detect",str(INPUT),"--config",str(CFG),"--output",str(self.output)]
        ps = [subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE) for _ in range(3)]
        for p in ps:
            p.communicate(timeout=20)
        self.assertEqual(sorted(p.returncode for p in ps),[0,6,6])
        self.assertEqual(json.loads(self.output.read_text())["windows"],8)

    def test_cancel_and_retry(self):
        # Block on stdin only in interactive mode. Managed jobs require closed files.
        p = subprocess.Popen([*APP,"analyze","-","--output",str(self.output)],
                             stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                             env=dict(os.environ,TMPDIR=str(self.root)))
        try:
            import time
            for _ in range(200):
                if list(self.root.glob(".noxvante-*")):
                    break
                time.sleep(0.02)
            self.assertTrue(list(self.root.glob(".noxvante-*")))
            p.send_signal(signal.SIGTERM)
            p.wait(timeout=10)
            self.assertEqual(p.returncode,143)
        finally:
            if p.poll() is None:
                p.kill()
            p.communicate()
        self.assertEqual(list(self.root.iterdir()),[self.config])
        self.run_job()

    def test_source_mutation(self):
        with self.assertRaises(StopBatch):
            with snapshot(self.config) as f:
                f.read()
                with self.config.open("ab") as writer:
                    writer.write(b"# appended\n")

    def test_source_replacement(self):
        with self.assertRaises(StopBatch):
            with snapshot(self.config):
                new = self.root/"replacement"
                new.write_bytes(CFG.read_bytes())
                os.replace(new,self.config)

    def test_fifo_refused(self):
        source = self.root/"pipe"
        os.mkfifo(source)
        self.run_job(source=source,code=2)

    def test_strict_config(self):
        for a,b in (("schema = 2","schema = true"),("min_ratio = 0.50","min_ratio = nan"),
                    ("sensor =", "unsupported ="),("offset = 0","offset = 300"),
                    ("max_lines = 10000000","max_lines = -20"), ("schema = 2","schema = [")):
            self.config.write_bytes(CFG.read_bytes())
            self.edit(a,b)
            with self.subTest(field=a):
                self.assertRaises(StopBatch,Policy.load,self.config)

    def test_override_refused(self):
        self.run_job("--min-sites","1",code=2)

    def test_stdin_managed_refused(self):
        self.run_job(source="-",code=2)

    def test_bytes_limit(self):
        self.edit("2147483648","512")
        self.assertEqual(self.run_job(code=5)["reason"],"source_size_limit")

    def test_lines_limit(self):
        self.edit("10000000","15")
        self.assertEqual(self.run_job(code=5)["reason"],"line_count_limit")

    def test_database_limit(self):
        self.edit("max_db_mib = 2048","max_db_mib = 1")
        source = self.root/"large.jsonl"
        with source.open("w") as f:
            for n in range(20000):
                f.write(json.dumps({"ts":n*300,"id.orig_h":"192.0.2.1",
                                    "query":"example.org","rcode":0})+"\n")
        self.assertEqual(self.run_job(source=source,code=5)["reason"],"SQLITE_FULL")

    def test_late_quality_failure_discards_rows(self):
        self.edit("max_missing = 0.05","max_missing = 0.01")
        self.assertEqual(self.run_job("--all",code=3)["failed"],["missing"])

    def test_bad_input_rate(self):
        source = self.root/"mixed"
        source.write_bytes(INPUT.read_bytes()+b"invalid\n")
        self.assertEqual(self.run_job(source=source,code=3)["failed"],["rejected"])

    def test_fallback_rate(self):
        source = self.root/"unknown"
        source.write_bytes(INPUT.read_bytes().replace(b".com",b".test"))
        self.assertEqual(self.run_job(source=source,code=3)["failed"],["fallback"])

    def test_psl_pin(self):
        self.edit(PSL.digest, "0"*64)
        self.assertEqual(self.run_job(code=3)["reason"],"psl_digest_mismatch")

    def test_watch_pin(self):
        self.run_job("--watch","examples/watch.tsv",code=2)
        watch = self.root/"watch.tsv"
        watch.write_bytes(Path("examples/watch.tsv").read_bytes()+b"\n")
        self.run_job("--watch",str(watch),policy="examples/replay.toml",code=3)

    def test_unqualified_report(self):
        self.run_job("--truth","examples/truth.jsonl","--watch","examples/watch.tsv",
                     "--bootstrap","1000","--summary-only",policy="examples/replay.toml",code=7)
        obj = json.loads(self.output.read_text())
        self.assertFalse(obj["qualification"]["passed"])
        self.assertFalse(obj["qualification"]["checks"]["positive_support"])
        self.assertEqual(obj["bootstrap"]["clients"],8)
        self.assertNotIn("192.0.2.",self.output.read_text())

    def test_screen_pass_and_undefined(self):
        policy,_ = Policy.load(CFG)
        evaluation = Evaluation()
        self.assertFalse(policy.qualify(evaluation.metrics())["passed"])
        evaluation.counts["combined"].update(tp=200,tn=20000)
        self.assertTrue(policy.qualify(evaluation.metrics())["passed"])

    def test_bootstrap_requires_truth(self):
        self.run_job("--bootstrap","1000",code=2)

    def test_bootstrap_client_grouping(self):
        sample = ClientSample(500)
        for ip in ["192.0.2.1","192.0.2.2"]:
            for _ in range(10):
                sample.add(dict(client=ip,review=True),1)
                sample.add(dict(client=ip,review=False),1)
        self.assertEqual(sample.intervals()["recall"]["interval"],[0.5,0.5])
        self.assertIsNone(sample.intervals()["false_positive_rate"]["interval"])
        self.assertEqual(sample.intervals(),sample.intervals())

    def test_single_client(self):
        sample = ClientSample(500)
        sample.add(dict(client="::1",review=True),1)
        self.assertEqual(sample.intervals()["status"],"insufficient_clients")

    def test_eve_batch(self):
        self.run_job("--all",source="examples/eve.jsonl",policy="deploy/eve.toml")
        row,report = map(json.loads,self.output.read_text().splitlines())
        self.assertEqual((row["events"],row["start"]),(2,1798351500))
        self.assertNotIn("client",row)
        self.assertEqual(report["input"]["excluded"],dict(non_dns=1,dns_request=1))
        self.assertEqual(row["nx_fraction"],0.5)

    def test_eve_wrong_version_or_bad_question(self):
        for value in ({"version":2},{"version":True},{"queries":[]},
                      {"queries":[{},{}]},{"queries":[{"rrname_truncated":True}]},
                      {"tc":True},{"qr":False},{"rcode":None}):
            data = {**EVE,"dns":{**EVE["dns"],**value}}
            self.assertRaises(Invalid,event,json.dumps(data),PSL,300,0,"eve3")

    def test_eve_non_dns_or_request(self):
        for row in ({"event_type":"alert"},{**EVE,"dns":{**EVE["dns"],"type":"request"}}):
            self.assertRaises(Excluded,event,json.dumps(row),PSL,300,0,"eve3")

    def test_eve_timezone_required(self):
        data = {**EVE,"timestamp":"2026-12-27T01:00:00"}
        self.assertRaises(Invalid,event,json.dumps(data),PSL,300,0,"eve3")


class ReleaseCandidateTests(unittest.TestCase):
    def test_v3_answer_and_response_equivalence(self):
        def parse(kind):
            row = {**EVE,"dns":{**EVE["dns"],"type":kind,"qr":True}}
            return event(json.dumps(row),PSL,300,0,"eve3")
        self.assertEqual(parse("answer"),parse("response"))
        self.assertEqual(parse("answer")[1],"192.0.2.9")
        self.assertRaises(Invalid,parse,"unknown")

    def test_reject_unexpected_key_permissions_and_links(self):
        from privacy import token_key
        with tempfile.TemporaryDirectory() as folder:
            key=Path(folder)/"key"
            key.write_bytes(os.urandom(32))
            key.chmod(0o700)
            self.assertRaises(StopBatch,token_key,key)
            key.chmod(0o400)
            self.assertEqual(len(token_key(key)),32)
            (Path(folder)/"second").hardlink_to(key)
            self.assertRaises(StopBatch,token_key,key)
