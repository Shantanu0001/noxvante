"""Offline handling-policy regression tests using only synthetic MISP data."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

APP = [sys.executable, "-I", "-S", "dist/noxvante.pyz"]
OTHER = "a44a7e43-aa1b-4487-9c1d-f4ec6f42fece"


class MispPolicy(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.src = self.root / "source"
        self.approval = self.root / "approval"
        self.dest = self.root / "approved.tsv"
        self.src.write_bytes(Path("examples/misp.json").read_bytes())
        self.approval.write_bytes(Path("examples/misp-approval.json").read_bytes())
        self.data = json.loads(self.src.read_bytes())
        self.event = self.data["Event"]
        self.attr = self.event["Attribute"][0]
        self.policy = json.loads(self.approval.read_bytes())
        self.args = ["convert", self.src, "--source", "misp", "--owner", "lab",
                     "--valid-from", self.policy["valid_from"], "--valid-until", self.policy["valid_until"],
                     "--misp-approval", self.approval, "--audience-org", self.policy["audience_org"],
                     "--output", self.dest]

    def approve_fixture(self):
        self.src.write_text(json.dumps(self.data))
        self.policy["source_sha256"] = sha256(self.src.read_bytes()).hexdigest()
        self.approval.write_text(json.dumps(self.policy))

    def convert(self, status=2, args=None):
        result = subprocess.run(APP + (args or self.args), capture_output=True, timeout=20)
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertFalse(result.stdout)
        for marker in (b"watch.example.net", b"Traceback", b"1f08c406-", b"c879f85c-"):
            self.assertNotIn(marker, result.stderr)
        if status == 2:
            self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.root.glob(".noxvante-*")))

    def test_internal_roundtrip(self):
        self.convert(0)
        text = self.dest.read_text()
        self.assertIn("# misp_scope=internal-detection audience_org=" + self.policy["audience_org"], text)
        self.assertIn("approval_sha256=" + sha256(self.approval.read_bytes()).hexdigest(), text)
        self.assertIn("source_sha256=" + self.policy["source_sha256"], text)
        self.assertIn("event_uuid=" + self.event["uuid"] + " event_distribution=0", text)
        self.assertIn("# misp_sid=9200011 attribute_distribution=5 effective_distribution=0", text)
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o600)
        detected = subprocess.check_output(APP + ["detect", "examples/dns.jsonl", "--watch", self.dest,
                                                  "--summary-only"], timeout=20)
        self.assertEqual(json.loads(detected)["watchlist_exact"], 1)
        self.convert(6)
        self.assertEqual(text, self.dest.read_text())

    def test_most_restrictive_parent_or_child(self):
        for parent, child, expected in [("0", "3", "0"), ("3", "1", "1"), ("2", "5", "2")]:
            self.event["distribution"], self.attr["distribution"] = parent, child
            self.approve_fixture()
            self.convert(0)
            self.assertIn(f"attribute_distribution={child} effective_distribution={expected}",
                          self.dest.read_text())
            self.dest.unlink()

    def test_reject_implicit_or_unsupported_scope(self):
        from intel import misp
        for node in (self.event, self.attr):
            for code in (None, True, False, 0, 1.0, [], {}, "00", "-1", "4", "6", " 0"):
                original = node["distribution"]
                node["distribution"] = code
                with self.subTest(code=code):
                    with self.assertRaises(ValueError):
                        list(misp(self.data, self.policy["valid_from"], self.policy["valid_until"]))
                node["distribution"] = original
            original = node.pop("distribution")
            self.approve_fixture()
            self.convert()
            node["distribution"] = original
        self.event["distribution"] = "5"
        self.approve_fixture()
        self.convert()

    def test_sharing_group_and_markings(self):
        for node in (self.event, self.attr):
            for field, value in (("sharing_group_id", "7"), ("SharingGroup", {"id": "7"}),
                                 ("Tag", [{"name": "tlp:red"}]), ("unexpected", True)):
                original = dict(node)
                node[field] = value
                self.approve_fixture()
                self.convert()
                node.clear()
                node.update(original)
            original = dict(node)
            node.update(distribution="4", sharing_group_id="7")
            self.approve_fixture()
            self.convert()
            node.update(original)

    def test_late_restriction_rejects_whole_event(self):
        other = dict(self.attr, uuid=OTHER, value="another.example.org",
                     x_noxvante_sid=9200012, distribution="4", sharing_group_id="7")
        self.event["Attribute"].append(other)
        self.approve_fixture()
        self.convert()

    def test_wrong_org_or_creator(self):
        for field in ("Org", "Orgc"):
            original = self.event[field]
            self.event[field] = {"uuid": OTHER}
            self.approve_fixture()
            self.convert()
            self.event[field] = original
        self.event.update(Org={"uuid": OTHER}, Orgc={"uuid": OTHER})
        self.approve_fixture()
        self.convert()

    def test_destination_and_approval_required(self):
        for index in ("--misp-approval", "--audience-org", "--output"):
            pos = self.args.index(index)
            self.convert(args=self.args[:pos] + self.args[pos+2:])
        self.args[self.args.index("--audience-org")+1] = OTHER
        self.convert()

    def test_approval_binding(self):
        for name, value in (("schema", True), ("scope", "public"), ("owner", "other"),
                            ("audience_org", OTHER), ("source_sha256", "0"*64),
                            ("valid_from", "2025-01-01T00:00:00Z"),
                            ("valid_until", "2031-01-01T00:00:00Z"), ("extra", False)):
            self.approval.write_text(json.dumps({**self.policy, name: value}))
            self.convert()
        self.approval.write_text('{"schema":1,' + json.dumps(self.policy)[1:])
        self.convert()

    def test_rules_export_blocked_even_without_headers(self):
        self.convert(0)
        row = self.dest.read_text().splitlines()[-1]
        for raw in (self.dest.read_text(), row + "\n"):
            self.dest.write_text(raw)
            result = subprocess.run(APP + ["rules", self.dest], capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"misp_rules_export_disabled", result.stderr)
            self.assertFalse(result.stdout)

    def test_duplicate_identity(self):
        extra = deepcopy(self.attr)
        extra.update(uuid=extra["uuid"].upper(), value="other.example.org", x_noxvante_sid=9200012)
        self.event["Attribute"].append(extra)
        self.approve_fixture()
        self.convert()

    def test_reject_misp_options_on_stix(self):
        self.convert(args=["convert", "examples/stix.json", "--source", "stix", "--owner", "lab",
                           "--output", self.dest, "--misp-approval", self.approval])
