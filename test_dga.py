"""Run from this folder with python3 -m unittest -v."""
import json
from pathlib import Path
import random
import sqlite3
import subprocess
import sys
import unittest
from types import SimpleNamespace

from domains import Suffixes, canonical, entropy, Invalid
from telemetry import event, response, obj, initialize, ingest, windows, wilson, Evaluation

PSL = Suffixes()


def cli(*opts, raw=b"", fail=False):
    run = subprocess.run([sys.executable, "dga.py", *opts], input=raw, capture_output=True)
    if run.returncode != (2 if fail else 0):
        raise AssertionError(run.stderr)
    if fail and (run.stdout or b"Traceback" in run.stderr):
        raise AssertionError((run.stdout, run.stderr))
    return (run.stderr if fail else run.stdout).decode()


def lines(*args, **kwargs):
    return [json.loads(row) for row in cli(*args, **kwargs).splitlines()]


class HostTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(canonical("WWW.Example.ORG."), "www.example.org")

    def test_international(self):
        for host in ("BÜCHER.de", "xn--bcher-kva.de.", "bücher。de"):
            self.assertEqual(canonical(host), "xn--bcher-kva.de")
        self.assertEqual(canonical("faß.de"), "xn--fa-hia.de")

    def test_limits(self):
        name = ".".join(["a"*63]*3 + ["b"*61])
        self.assertEqual(canonical(name+"."), name)
        for bad in (name+"b", "a"*64+".org"):
            self.assertRaises(Invalid, canonical, bad)

    def test_malformed(self):
        for bad in (None, True, 12, "", "local", "bad..name", "127.0.0.1", "::1", ".a.com",
                    "http://example.org", "invalid@example.org", "-bad.com", "bad-.com", "_tcp.a.org",
                    "a.b..", "xn--a.com", "x y.org", "a.\x00net", "*.*", "a.com:443"):
            with self.subTest(name=bad):
                self.assertRaises(Invalid, canonical, bad)

    def test_suffixes(self):
        for host, expected in [("a.b.example.co.uk","example.co.uk"), ("a.team.github.io","team.github.io"),
                               ("www.city.kobe.jp","city.kobe.jp"), ("a.b.c.kobe.jp","b.c.kobe.jp"),
                               ("www.www.ck","www.ck"), ("a.b.test.ck","b.test.ck")]:
            self.assertEqual(PSL.site(host), (expected, True))

    def test_bare_suffix(self):
        for name in ("co.uk", "test.ck", "github.io"):
            self.assertRaises(Invalid, PSL.site, name)

    def test_fallback(self):
        self.assertEqual(PSL.site("api.example.test"), ("example.test", False))

    def test_entropy(self):
        self.assertEqual(entropy("aaaa"), 0)
        self.assertEqual(entropy("abcd"), 2)
        self.assertEqual(entropy("abba"), 1)

    def test_unsupported_list(self):
        self.assertRaises(ValueError, Suffixes, "examples/hosts.txt")


class TelemetryTests(unittest.TestCase):
    def test_documented_zeek_fields(self):
        # Synthetic A and AAAA transactions with the Zeek JSON field layout.
        for ts, qtype in [(1774911641.78917,"AAAA"),(1774911641.803041,"A")]:
            line = json.dumps({"ts":ts,"id.orig_h":"192.0.2.20","query":"example.org",
                               "qtype_name":qtype,"rcode":0,"rcode_name":"NOERROR"})
            self.assertEqual(event(line, PSL, 300, 0),
                             (1774911600,"192.0.2.20","example.org","example.org",True,"ok"))

    def test_response(self):
        for row, value in [({}, "missing"), ({"rcode_name":"-"},"missing"), ({"rcode":3},"nx"),
                           ({"rcode_name":"NXDOMAIN"},"nx"), ({"rcode":0},"ok"),
                           ({"rcode":2},"other"), ({"rcode_name":"REFUSED"},"other")]:
            self.assertEqual(response(row), value)

    def test_bad_response(self):
        for record in [{"rcode":False}, {"rcode":-1}, {"rcode":0,"rcode_name":"NXDOMAIN"},
                       {"rcode":3,"rcode_name":"SERVFAIL"}, {"rcode_name":[]}, {"rcode":"3"}]:
            self.assertRaises(Invalid, response, record)

    def test_bad_json(self):
        for item in ('{"a":1,"a":2}', '{"b":NaN}', "[]", "{", "["*2000):
            self.assertRaises(Invalid, obj, item)

    def test_invalid_fields(self):
        base={"ts":0,"id.orig_h":"::1","query":"example.org"}
        for key, value in [("ts",True), ("ts",-1), ("ts","1"), ("ts",10**100),
                           ("id.orig_h",45), ("id.orig_h","foo"), ("query","1.0.0.127.in-addr.arpa")]:
            self.assertRaises(Invalid,event,json.dumps({**base,key:value}),PSL,300,0)

    def test_shift_and_boundary(self):
        for stamp, start in [(149.9,-150), (150,150), (449.99,150), (450,450)]:
            line = json.dumps({"ts":stamp,"id.orig_h":"2001:db8:0::1","query":"example.org"})
            self.assertEqual(event(line,PSL,300,150)[:2], (start,"2001:db8::1"))

    def test_precise_zeek_boundaries(self):
        for offset in (0, 37):
            boundary = 1798329900 + offset
            for stamp, expected in ((f"{boundary-1}.999999999", boundary-300),
                                    (f"{boundary}.000000000", boundary),
                                    (f"{boundary}.000000001", boundary)):
                line = '{"ts":' + stamp + ',"id.orig_h":"192.0.2.1","query":"example.net"}'
                self.assertEqual(event(line, PSL, 300, offset)[0], expected)
        line = '{"ts":1e99999999999999999999999,"id.orig_h":"192.0.2.1","query":"example.org"}'
        self.assertRaises(Invalid, event, line, PSL, 300, 0)

    def test_numeric_response_names(self):
        for name in ("0", "3", "003", "9999"):
            self.assertRaises(Invalid, response, {"rcode_name": name})
        self.assertEqual(response({"rcode_name":"RCODE2"}), "other")
        self.assertEqual(response({"rcode_name":"NxDomain"}), "nx")

    def test_zero_denominator(self):
        self.assertIsNone(wilson(0,0))
        self.assertIsNone(Evaluation().metrics()["combined"]["recall"])

    def test_wilson_reference(self):
        self.assertAlmostEqual(wilson(0,5)[1], 0.43448246)
        self.assertAlmostEqual(wilson(2,3)[0], 0.2076596)

    def test_unordered_batch_against_reference(self):
        rng = random.Random(20261227)
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        initialize(db)
        expected = {}
        for _ in range(5000):
            t = rng.randrange(1800)
            ip = rng.choice(["192.0.2.1","192.0.2.2","192.0.2.3"])
            host = rng.choice(["example.com","a.example.com","example.net","example.org","foo.test"])
            code = rng.choice([0,3,3,2,None])
            e = json.dumps({"ts":t,"id.orig_h":ip,"query":host,"rcode":code})
            ingest(db, event(e,PSL,300,0))
            expected.setdefault((t//300*300,ip),[]).append((host,code))
        cfg=SimpleNamespace(seconds=300,min_sites=3,min_ratio=0.5)
        results=list(windows(db,cfg))
        self.assertEqual(len(results),len(expected))
        for row,_ in results:
            source=expected[row["start"],row["client"]]
            sites={tuple(h.split(".")[-2:]) for h,c in source if c==3 and not h.endswith(".test")}
            ratio=sum(c==3 for _,c in source)/sum(c is not None for _,c in source)
            self.assertEqual(row["events"],len(source))
            self.assertEqual(row["distinct_nx_sites"],len(sites))
            self.assertEqual(row["nx_fraction"],ratio)
            self.assertEqual(row["review"],len(sites)>=3 and ratio>=0.5)


class InterfaceTests(unittest.TestCase):
    def test_analysis(self):
        *hosts, report=lines("analyze","examples/hosts.txt","--details")
        self.assertEqual([len(hosts), report["duplicates"],report["input"]["rejected"]],[5,2,3])
        self.assertEqual(report["fallback_hosts"],1)
        self.assertEqual(report["avg_length"],6.8)

    def test_strict(self):
        self.assertIn("line 9",cli("analyze","examples/hosts.txt","--strict","--details",fail=True))

    def test_stream_limits(self):
        data=b"\xef\xbb\xbfexample.org\n\xff\n"+b"a"*140000+b"\nexample.com\n"
        r=json.loads(cli("analyze","-",raw=data))
        self.assertEqual(r["input"]["rejected"],2)
        self.assertEqual(r["count"],2)
        self.assertEqual(r["input"]["lines"],4)

    def test_empty(self):
        self.assertIn("no usable",cli("analyze","-",raw=b"# header\n",fail=True))

    def test_thresholds(self):
        for flag,value in [("--seconds","0"),("--min-ratio","nan"),("--offset","300"),("--min-sites","0")]:
            cli("detect","examples/dns.jsonl",flag,value,fail=True)

    def test_fixture(self):
        *rows,r=lines("detect","examples/dns.jsonl","--min-sites","3","--watch","examples/watch.tsv",
                      "--truth","examples/truth.jsonl","--all","--privacy","raw")
        self.assertEqual((len(rows),r["reviews"],r["missing_responses"]),(8,3,1))
        self.assertEqual([x["client"][-1] for x in rows if x["review"]],list("145"))
        self.assertEqual(rows[1]["distinct_nx_sites"],1)
        self.assertEqual(rows[2]["other_response"],3)
        self.assertEqual(rows[6]["exact_hosts"],0)
        self.assertEqual(rows[7]["nx_fraction"],3/7)
        for mode,counts in (("combined",[2,1,4,1]),("exact",[1,0,5,2]),("burst",[1,1,4,2])):
            self.assertEqual([r["evaluation"][mode][k] for k in ("tp","fp","tn","fn")],counts)

    def test_missing_response_and_unknown(self):
        raw=b'{"ts":1,"id.orig_h":"::1","query":"a.test"}\n'
        row,_=lines("detect","-","--all",raw=raw)
        self.assertIsNone(row["nx_fraction"])
        row,_=lines("detect","-","--all","--min-sites","1",raw=raw.replace(b'}',b',"rcode":3}'))
        self.assertEqual(row["unlisted_nx_sites"],1)
        self.assertFalse(row["review"])

    def test_label_checks(self):
        raw=Path("examples/truth.jsonl").read_bytes()
        for entry in (raw.splitlines()[0],raw+raw,raw.replace(b'1798329600',b'1798329601'),
                      raw.replace(b'192.0.2.1',b'192.0.2.11'), raw.replace(b'"label": 1',b'"label": true')):
            cli("detect","examples/dns.jsonl","--truth","-",raw=entry,fail=True)

    def test_private_summary(self):
        result=cli("detect","examples/dns.jsonl","--summary-only","--min-sites","3")
        self.assertNotIn("192.0.2.", result)
        self.assertNotIn("example.", result)
        self.assertEqual(json.loads(result)["reviews"],2)

    def test_invalid_rules(self):
        raw=b"9100000\t1\ta.example.com\n"
        for extra in (raw, b"9100001\t1\tA.EXAMPLE.COM.\n",b"9100002\t1\tx\".net\n",
                      b"9100003\t1\tco.uk\n", b"1\t1\texample.org\n", b"9100004\t0\ta.net"):
            timed = b"".join(line+b"\t0\t253402300799\towner\tsource\n" for line in (raw+extra).splitlines())
            cli("rules","-",raw=timed,fail=True)

    def test_rule_count_and_order(self):
        data="".join(f"{9100000+i}\t1\ttest{i}.example.org\t0\t253402300799\towner\tsource-{i}\n" for i in reversed(range(75)))
        rules=cli("rules","-",raw=data.encode()).splitlines()[2:]
        self.assertEqual(len(rules),75)
        self.assertIn('content:"test0.example.org"; nocase; bsize:17; sid:9100000;',rules[0])
        self.assertIn("sid:9100074;",rules[-1])

    def test_stdin_conflict(self):
        cli("detect","-","--truth","-",fail=True)


if __name__=="__main__":
    unittest.main()
