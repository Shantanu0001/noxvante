"""Offline assertions for the optional replay. No Suricata installation needed."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ci import suricata_replay as replay


def records():
    events = []
    for i, name in enumerate(replay.NAMES):
        client = dict(src_ip="192.0.2.1", src_port=50000+i, dest_ip="192.0.2.53", dest_port=53)
        server = dict(src_ip=client["dest_ip"], src_port=53, dest_ip=client["src_ip"], dest_port=50000+i)
        stamp = f"2026-12-27T00:00:0{i}.100000+0000"
        if i < 2:
            events.append(dict(client, event_type="alert", alert=dict(signature_id=9200011, rev=1)))
        dns = dict(version=3, id=100+i, queries=[dict(rrname=name, rrtype="A")])
        events.append(dict(client, timestamp=stamp, event_type="dns", dns=dict(dns, type="request")))
        answer = dict(dns, type="answer", qr=True, rcode="NOERROR" if i < 2 else "NXDOMAIN")
        events.append(dict(server, timestamp=stamp, event_type="dns", dns=answer))
    return events


class ReplayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lab = Path(tmp.name).resolve()
        self.eve = self.lab / "eve.json"
        self.events = records()
        self.env = dict(replay.SAFE, HOME=tmp.name, TMPDIR=tmp.name)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def check(self, replies=True):
        self.eve.write_text("".join(json.dumps(r)+"\n" for r in self.events))
        replay.inspect(self.eve, replies)

    def test_replay_fixture_identity(self):
        queries, paired = replay.samples(Path.cwd())
        self.assertEqual(hashlib.sha256(queries).hexdigest(),
                         "7622aa00a0157c92d49727dd93978527e227b76ff50da72ddc79d999d8d29deb")
        self.assertEqual(hashlib.sha256(paired).hexdigest(),
                         "7ee35d09ad751c4887ee7a85635976ab06c9003983fe6745dcaaa7ae5d44efdd")
        self.assertEqual(hashlib.sha256(replay.CONFIG.encode()).hexdigest(),
                         "b3bc595fad2fba759aefd4eb3b21c788c14fdeafcd535ce9a7b54a55ed7693c8")

    def test_replay_query_only(self):
        self.events = [e for e in self.events if e.get("dns", {}).get("type") != "answer"]
        self.check(False)

    def test_replay_managed_ingestion(self):
        self.check()
        replay.ingestion(Path.cwd(), self.env, self.eve, self.lab)

    def test_replay_wrong_sid(self):
        self.events[0]["alert"]["signature_id"] += 1
        with self.assertRaisesRegex(replay.Stop, "alert identity"):
            self.check()

    def test_replay_negative_control(self):
        self.events[0]["src_port"] = 50002
        with self.assertRaisesRegex(replay.Stop, "exact matches"):
            self.check()

    def test_replay_duplicate_reply(self):
        self.events[-1] = self.events[-3]
        with self.assertRaisesRegex(replay.Stop, "duplicated DNS"):
            self.check()

    def test_replay_response_metadata(self):
        for field, value in (("qr", False), ("rcode", "NOERROR"), ("version", 2)):
            with self.subTest(field=field):
                self.events = records()
                self.events[-1]["dns"][field] = value
                with self.assertRaises(replay.Stop):
                    self.check()
        self.events = records()
        self.events[-1]["dest_ip"] = "192.0.2.53"
        with self.assertRaisesRegex(replay.Stop, "reply direction"):
            self.check()

    def test_replay_engine_failure(self):
        with patch.object(replay, "ENGINE", Path("/usr/bin/false")):
            with self.assertRaisesRegex(replay.Stop, "exit 1"):
                replay.engine(self.env, self.lab, "syntax")
