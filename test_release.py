"""NOXVANTE controls tested on synthetic, reserved names only."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from deploy.retention import expire

APP = [sys.executable,"-I","-S","dist/noxvante.pyz"]
DNS = ["detect","examples/dns.jsonl","--min-sites","3","--watch","examples/watch.tsv"]
START = 1798329600


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cli(*args,status=0):
    p = subprocess.run([*APP,*args],capture_output=True,timeout=20)
    if p.returncode!=status or b"Traceback" in p.stderr or (status not in (0,7) and p.stdout):
        raise AssertionError((p.returncode,p.stdout[:150],p.stderr[:400]))
    return p


def cohort(root,overlap=False):
    data,truth = root/"events",root/"labels"
    with data.open("w") as f, truth.open("w") as t:
        for i in range(80):
            ip = "192.0.2."+str(1+(i%40 if overlap else i))
            tick = START + (i//40)*300
            label = i%2
            # Fixed names and deterministic, imperfect labels for testing only.
            for host in ("example.com","example.net","example.org"):
                code = 3 if label != int(i%7==0) else 0
                print(json.dumps({"ts":tick+5,"id.orig_h":ip,"query":host,"rcode":code}),file=f)
            print(json.dumps(dict(start=tick,client=ip,label=label)),file=t)
    return data,truth


class NewControls(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.out = self.d/"report"

    def test_default_redaction(self):
        p=cli(*DNS,"--audit")
        for x in (b"192.0.2.",b"example.",b"client\"",b"exact_example"):
            self.assertNotIn(x,p.stdout+p.stderr)
        self.assertEqual(json.loads(p.stdout.splitlines()[-1])["reviews"],3)

    def test_hidden_metadata(self):
        src = self.d/"src"
        src.write_text(json.dumps({"ts":1,"id.orig_h":"192.0.2.100","query":"private.example.net",
                                   "rcode":3,"unrelated":"ignore_this_marker"}))
        r=cli("detect",src,"--all","--audit")
        for marker in (b"ignore_this_marker",b"private.example.net",b"192.0.2.100"):
            self.assertNotIn(marker,r.stdout+r.stderr)

    def test_token_stable_and_scoped(self):
        key=self.d/"protected"
        key.write_bytes(os.urandom(32))
        key.chmod(0o600)
        task=[*DNS,"--privacy","token","--token-key",key]
        a=cli(*task)
        self.assertEqual(a.stdout,cli(*task).stdout)
        self.assertNotIn(b"192.0.2.",a.stdout)
        self.assertNotIn(b"example.",a.stdout)
        self.assertEqual(len(json.loads(a.stdout.splitlines()[0])["client_token"]),64)
        key.write_bytes(os.urandom(32))
        self.assertNotEqual(a.stdout,cli(*task).stdout)

    def test_token_rejects_public_key_file(self):
        key=self.d/"key"
        key.write_bytes(os.urandom(32))
        key.chmod(0o644)
        cli(*DNS,"--privacy","token","--token-key",key,status=2)
        key.chmod(0o600)
        key.write_bytes(b"short")
        cli(*DNS,"--privacy","token","--token-key",key,status=2)

    def test_managed_disclosure_cannot_be_relaxed(self):
        cli("detect","examples/dns.jsonl","--config","deploy/pilot.toml","--privacy","raw",
            "--output",self.out,status=2)
        self.assertFalse(self.out.exists())

    def test_ecs_and_hec(self):
        for layout in ("ecs","hec"):
            dest=self.d/layout
            cli(*DNS,"--layout",layout,"--output",dest)
            rows=list(map(json.loads,dest.read_text().splitlines()))
            self.assertEqual(len(rows),3)
            self.assertNotIn("192.0.2.",dest.read_text())
            if layout=="ecs":
                self.assertEqual(rows[0]["event"]["kind"],"alert")
            else:
                self.assertTrue(rows[0]["event"]["review"])

    def test_siem_guard(self):
        cli(*DNS,"--layout","ecs","--all","--output",self.out,status=2)
        cli(*DNS,"--layout","hec",status=2)

    def test_valid_stix(self):
        r=cli("convert","examples/stix.json","--source","stix","--owner","soc")
        self.assertIn(b"watch.example.net\t1767225600\t1893456000\tsoc\tindicator--",r.stdout)

    def test_excluded_stix(self):
        for change in [{"revoked":True},{"pattern":"[url:value = 'example']"},
                       {"valid_until":"2025-01-01T00:00:00Z"},{"object_marking_refs":["restricted"]}]:
            data=json.loads(Path("examples/stix.json").read_bytes())
            data["objects"][0].update(change)
            src=self.d/"bundle"
            src.write_text(json.dumps(data))
            cli("convert",src,"--source","stix","--owner","soc",status=2)

    def test_misp(self):
        cli("convert","examples/misp.json","--source","misp","--owner","soc",status=2)
        # The former invocation must fail even with a validity period and destination.
        cli("convert", "examples/misp.json", "--source", "misp", "--owner", "soc",
            "--valid-from", "2026-01-01T00:00:00Z", "--valid-until", "2030-01-01T00:00:00Z",
            "--output", self.out, status=2)
        self.assertFalse(self.out.exists())

    def test_misp_source_ids(self):
        from intel import misp
        data = json.loads(Path("examples/misp.json").read_bytes())
        item = data["Event"]["Attribute"][0]
        args = (data, "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z")
        original = item["uuid"]
        item["uuid"] = original.upper()
        self.assertEqual(next(misp(*args))[-1], "misp:"+original)
        for invalid in ("", None, "x", "00000000-0000-0000-0000-000000000000"):
            item["uuid"] = invalid
            self.assertRaises(ValueError, list, misp(*args))

    def test_stix_source_ids(self):
        from intel import stix
        data = json.loads(Path("examples/stix.json").read_bytes())
        item = data["objects"][0]
        original = item["id"]
        for ident in ("indicator--", "indicator--bad", "indicator--"+"0"*36):
            item["id"] = ident
            self.assertRaises(ValueError, list, stix(data))
        item["id"] = original
        data["objects"].append(dict(item, id="indicator--"+original.split("--")[1].upper()))
        self.assertRaises(ValueError, list, stix(data))

    def test_legacy_watch_refused(self):
        self.out.write_text("9200011\t1\twatch.example.net\n")
        cli("rules",self.out,status=2)

    def test_temporal_matching(self):
        for begin,end,matches in [(START,START+300,1),(START+1,START+300,0),(0,START+299,0)]:
            self.out.write_text(f"9200011\t1\twatch.example.net\t{begin}\t{end}\tsoc\ttest\n")
            result=cli("detect","examples/dns.jsonl","--summary-only","--watch",self.out)
            self.assertEqual(json.loads(result.stdout)["watchlist_exact"],matches)

    def test_inactive_rule_filter(self):
        self.out.write_text("9200011\t1\twatch.example.net\t0\t100\tsoc\ttest\n")
        cli("rules",self.out,status=3)

    def test_old_config_refused(self):
        self.out.write_text(Path("deploy/pilot.toml").read_text().replace("schema = 2","schema = 1"))
        cli("detect","examples/dns.jsonl","--config",self.out,"--output",self.d/"x",status=2)

    def test_cms_round_trip(self):
        cert,key=self.d/"recipient.pem",self.d/"key.pem"
        subprocess.run(["/usr/bin/openssl","req","-x509","-newkey","rsa:2048","-nodes",
                        "-keyout",key,"-out",cert,"-days","1","-subj","/CN=Test"],
                       check=True,capture_output=True)
        cli(*DNS,"--privacy","raw","--recipient",cert,"--recipient-pin",sha(cert),"--output",self.out)
        self.assertNotIn(b"192.0.2.",self.out.read_bytes())
        plain=subprocess.check_output(["/usr/bin/openssl","cms","-decrypt","-binary","-inform","DER",
                                       "-in",self.out,"-recip",cert,"-inkey",key])
        self.assertEqual(plain,cli(*DNS,"--privacy","raw").stdout)

    def test_bad_cert_no_output(self):
        cert=self.d/"bad"
        cert.write_bytes(b"invalid")
        for pin in ("0"*64,sha(cert)):
            cli(*DNS,"--recipient",cert,"--recipient-pin",pin,"--output",self.out,status=3)
            self.assertFalse(self.out.exists())

    def test_training_shadow_and_holdout(self):
        events,truth=cohort(self.d)
        job=["detect",events,"--truth",truth,"--min-sites","3"]
        cli(*job,"--fit-until",str(START+300),"--output",self.out)
        model=json.loads(self.out.read_bytes())
        self.assertEqual(model["train_clients"],40)
        self.assertEqual(model["holdout"]["windows"],40)
        self.assertNotIn("192.0.2.",self.out.read_text())
        self.assertGreater(model["holdout"]["logistic"]["tp"],0)
        self.assertGreater(model["holdout"]["logistic"]["fp"],0)
        a=json.loads(cli(*job,"--summary-only").stdout)
        b=json.loads(cli(*job,"--summary-only","--model",self.out,"--model-pin",sha(self.out)).stdout)
        self.assertEqual(a["evaluation"],b["evaluation"])
        self.assertIn("shadow_evaluation",b)
        cli(*job,"--model",self.out,"--model-pin","0"*64,status=3)
        cli(*job,"--model",self.out,"--model-pin",sha(self.out),"--psl","public_suffix_list.dat",
            "--sensor","zeek","--all")

    def test_training_baseline_provenance(self):
        events, truth = cohort(self.d)
        policy = Path("examples/replay.toml")
        watch = Path("examples/watch.tsv")
        cli("detect", events, "--truth", truth, "--watch", watch, "--config", policy,
            "--fit-until", str(START+300), "--output", self.out)
        model = json.loads(self.out.read_bytes())
        self.assertEqual(model["baseline_policy"], {
            "seconds":300, "offset":0, "min_sites":3, "min_ratio":0.5,
            "watch_sha256":sha(watch), "config_sha256":sha(policy),
            "version":cli("--version").stdout.decode().strip()
        })

    def test_client_leakage_blocked(self):
        e,t=cohort(self.d,True)
        cli("detect",e,"--truth",t,"--fit-until",str(START+300),"--output",self.out,status=3)
        self.assertFalse(self.out.exists())

    def test_insufficient_support(self):
        cli(*DNS,"--truth","examples/truth.jsonl","--fit-until",str(START+300),
            "--output",self.out,status=3)
        self.assertFalse(self.out.exists())

    def test_retention_dry_run_and_scope(self):
        old=self.d/"noxvante_old.jsonl"
        other=self.d/"other.jsonl"
        new=self.d/"noxvante_fresh.cms"
        for f in (old,new,other):
            f.write_bytes(b"fixture")
            f.chmod(0o600)
        for f in (old,other):
            os.utime(f,(1,1))
        (self.d/"noxvante_link.jsonl").symlink_to(other)
        self.assertEqual(expire(self.d,30)["eligible"],1)
        self.assertTrue(old.exists())
        self.assertEqual(expire(self.d,30,True)["removed"],1)
        self.assertTrue(new.exists() and other.exists())



class MonitorTests(unittest.TestCase):
    def test_healthy(self):
        from deploy.monitor import measure
        result=measure(Path("evidence/ecs-audit.jsonl").read_text().splitlines(),0.5)
        self.assertEqual((result["attention"],result["reviews"],result["windows"]),(0,3,8))

    def test_budget(self):
        from deploy.monitor import measure
        result=measure(Path("evidence/ecs-audit.jsonl").read_text().splitlines(),0.3)
        self.assertEqual(result["attention"],1)

    def test_unfinished(self):
        from deploy.monitor import measure
        result=measure(Path("evidence/ecs-audit.jsonl").read_text().splitlines()[:1],1)
        self.assertEqual((result["unfinished"],result["attention"]),(1,1))

    def test_monitor_identity(self):
        from deploy.monitor import measure
        base = [json.loads(row) for row in Path("evidence/ecs-audit.jsonl").read_text().splitlines()]
        def job(run, **fields):
            return [json.dumps(dict(base[0], run=run)), json.dumps(dict(base[1], run=run, **fields))]
        managed = dict(sensor="zeek", config_sha256="a"*64)
        first = job("first", **managed)
        self.assertEqual(measure(first + job("second", **managed), 1)["windows"], 16)
        for other in ({}, {"sensor":"zeek"}, dict(managed, sensor="eve3"),
                      dict(managed, config_sha256="b"*64)):
            self.assertRaises(ValueError, measure, first + job("second", **other), 1)
        for bad in ({"config_sha256":"a"*64}, {"sensor":"zeek","config_sha256":"bad"}):
            self.assertRaises(ValueError, measure, job("bad", **bad), 1)

    def test_monitor_impossible_counts(self):
        from deploy.monitor import measure
        start, end = Path("evidence/ecs-audit.jsonl").read_text().splitlines()
        for fields in ({"accepted":1}, {"windows":0, "reviews":0}, {"status":False},
                       {"reviews":9}, {"missing_responses":27}):
            row = json.dumps(dict(json.loads(end), **fields))
            self.assertRaises(ValueError, measure, [start, row], 1)

    def test_duplicated_job(self):
        from deploy.monitor import measure
        self.assertRaises(ValueError,measure,Path("evidence/ecs-audit.jsonl").read_text().splitlines()*2,1)


class ReleaseIdentity(unittest.TestCase):
    def test_inventory_consistency(self):
        from contextlib import chdir
        from ci.inventory import main as inventory
        from idna.package_data import __version__ as version

        source = Path.cwd()
        with tempfile.TemporaryDirectory() as folder, chdir(folder):
            for name in ("ci/inputs.lock.json", "dist/noxvante.pyz"):
                Path(name).parent.mkdir()
                Path(name).write_bytes((source / name).read_bytes())
            inventory([])
            inventory(["--check"])
            for name in ("ci/requirements.txt", "ci/inventory.txt", "dist/sbom.cdx.json"):
                with self.subTest(inventory=name):
                    path = Path(name)
                    expected = (source / name).read_bytes()
                    self.assertEqual(path.read_bytes(), expected)
                    path.unlink()
                    with self.assertRaisesRegex(SystemExit, "Missing or stale inventory"):
                        inventory(["--check"])
                    self.assertFalse(path.exists())
                    path.write_bytes(expected + b" ")
                    with self.assertRaisesRegex(SystemExit, "Missing or stale inventory"):
                        inventory(["--check"])
                    self.assertEqual(path.read_bytes(), expected + b" ")
                    path.write_bytes(expected)

            manifest = Path("ci/requirements.txt")
            pins = [line for line in manifest.read_text().splitlines() if not line.startswith("#")]
            self.assertEqual(pins, [f"idna=={version}"])
            manifest.write_text(manifest.read_text().replace(pins[0], "idna==0.0"))
            with self.assertRaisesRegex(SystemExit, "ci/requirements"):
                inventory(["--check"])
            inventory([])
            inventory(["--check"])
            lock = Path("ci/inputs.lock.json")
            data = json.loads(lock.read_bytes())
            data["wheel"]["name"] = "idna-0.0-py3-none-any.whl"
            lock.write_text(json.dumps(data))
            with self.assertRaisesRegex(SystemExit, "locked wheel"):
                inventory(["--check"])

    def test_product_version(self):
        version = cli("--version").stdout.decode("ascii").strip()
        self.assertEqual(version, "1.0.2-dev")
        for entry in ("dga.py", "noxvante_live.py", "noxvante_pcap.py"):
            result = subprocess.check_output([sys.executable, "-B", "-S", entry, "--version"],
                                             text=True, timeout=15)
            self.assertEqual(result.strip(), version)
        published = "1.0.1"
        markers = {
            "README.md": f"## Release {published}",
            "SECURITY.md": f"NOXVANTE {published} ",
            "docs/RELEASE.md": f"# NOXVANTE {version} ",
            "docs/GITHUB.md": f"`v{published}`",
            "docs/OPERATIONS.md": f"/opt/noxvante/releases/{published}.",
            "docs/SUPPLY_CHAIN.md": f"NOXVANTE-{published}-source.zip",
            "docs/COMPARISON.md": f"NOXVANTE {version}",
            "docs/CONTROLS.md": f"NOXVANTE {version}",
        }
        for name in ("README.md", "SECURITY.md", "docs/GITHUB.md", "docs/OPERATIONS.md",
                     "docs/SUPPLY_CHAIN.md"):
            self.assertIn(version, Path(name).read_text(), name)
        for name, marker in markers.items():
            with self.subTest(document=name):
                self.assertIn(marker, Path(name).read_text(encoding="utf8"))
        headings = [line for line in Path("CHANGELOG.md").read_text(encoding="utf8").splitlines()
                    if line.startswith("## ") and line[3:4].isdigit()]
        self.assertTrue(headings and headings[0].startswith(f"## {version} "))

    def test_distribution_metadata(self):
        version = cli("--version").stdout.decode("ascii").strip()
        app = sha(Path("dist/noxvante.pyz"))
        bom = json.loads(Path("dist/sbom.cdx.json").read_text())["metadata"]["component"]
        self.assertEqual((bom["name"], bom["version"]), ("NOXVANTE", version))
        self.assertEqual(bom["hashes"], [{"alg":"SHA-256","content":app}])
        for path in ("load", "repeat", "research"):
            data = json.loads(Path("evidence", path + ".json").read_text())
            if path != "research":
                self.assertEqual(data["app_sha256"], app)
            if path != "repeat":
                self.assertEqual(data.get("summary", data)["version"], version)
