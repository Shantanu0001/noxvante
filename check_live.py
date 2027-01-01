import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import ipaddress
import struct
import tempfile
import time
import unittest
from unittest.mock import patch
import noxvante_live as m
import noxvante_pcap as offline

base=Path.cwd()
m.APP = base/'dist/noxvante.pyz'
def read_rows():
    rows=[]
    with io.BytesIO(m.threshold_fixture()) as f:
        f.read(24)
        while head:=f.read(16):
            sec,us,n,k=struct.unpack('<4I',head)
            pkt=f.read(n)
            parts=[]; pos=54
            while pkt[pos]:
                size=pkt[pos]; parts.append(pkt[pos+1:pos+1+size].decode());pos+=size+1
            rows.append(f"{sec}.000000000\t{ipaddress.ip_address(pkt[30:34])}\t\t{'.'.join(parts)}\t\t{pkt[45]&15}".encode())
    return rows

rows = read_rows()
class Test(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=base)
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.env=m.environment(tmp.name)
        self.cap=self.root/'dumpcap'
        self.decoder=self.root/'tshark'
        m.CAP=str(self.cap)
        m.TSHARK=str(self.decoder)
        m.STOP=False
        self.log=io.StringIO()
        redir=contextlib.redirect_stdout(self.log)
        redir.__enter__()
        self.addCleanup(redir.__exit__, None, None, None)
    def exec(self,p,cmd):
        p.write_text('#!/usr/bin/python3 -I\nimport os,time,sys,signal\n'+cmd+'\n')
        p.chmod(0o700)
    def stub(self,drop=0):
        self.exec(self.cap, f"""assert sys.argv[-2:]==['-w','-']
assert sys.argv[sys.argv.index('-f')+1]=={m.LAB!r}
print("Packets received/dropped on interface 'any': 20/{drop} (pcap:0)",file=sys.stderr)
for line in {rows!r}:
    print(str(int(time.time()))+'\\t'+line.decode().split('\\t',1)[1],flush=True)
""")
        self.exec(self.decoder, """assert '-r' in sys.argv and '-n' in sys.argv
for data in sys.stdin.buffer:
    for i in range(0,len(data),4):
        os.write(1,data[i:i+4])
""")
    def hist(self):
        h=m.History(self.root/'out')
        self.addCleanup(os.close,h.fd)
        return h
    def test_positive_negative(self):
        for case,expect in [(rows,1),(rows[:9],0),(rows+rows[-1:],0)]:
            r=m.analyze(b''.join(m.convert(x)[1] for x in case),self.env)
            self.assertEqual((r['accepted'],r['reviews']),(len(case),expect))
    def test_reject(self):
        bad=[b'',b'bad\t\t\t\t', rows[0]+b',1',rows[0].replace(b'192.0.2.1',b'192.0.2.1,192.0.2.1'),rows[0].replace(b'.com',b'.com\\000')]
        for row in bad:
            with self.assertRaises(ValueError):
                m.convert(row)
    def test_edns_fields(self):
        fields = ("frame.time_epoch", "ip.dst", "ipv6.dst", "dns.qry.name",
                  "dns.resp.ext_rcode", "dns.flags.rcode")
        self.assertEqual(m.FIELDS, fields)
        self.assertEqual(offline.FIELDS, fields)
        cmd = m.decoder()
        self.assertEqual(tuple(cmd[i+1] for i, v in enumerate(cmd) if v == "-e"), fields)

    def test_edns_all_codes(self):
        prefix = rows[0].rsplit(b"\t", 2)[0].decode()
        for full in range(4096):
            high, low = divmod(full, 16)
            row = f"{prefix}\t{high}\t{low}"
            expected = {0:"NOERROR", 3:"NXDOMAIN"}.get(full, f"RCODE{full}")
            self.assertEqual(offline.convert(row+"\n")["dns"]["rcode"], expected)
            self.assertEqual(json.loads(m.convert(row.encode())[1])["dns"]["rcode"], expected)

    def test_edns_empty_zero_and_hex(self):
        for decode in (m.response_code, offline.response_code):
            for high in ("", "0", "0x00"):
                self.assertEqual(decode(high, "0x0003"), 3)
            self.assertEqual(decode("0x01", "0"), 16)
            self.assertEqual(decode("0Xff", "0xF"), 4095)

    def test_edns_invalid_fields(self):
        prefix = rows[0].rsplit(b"\t", 2)[0].decode()
        for tail in ("3", "1\t", "1\t3\t4", "1,1\t3", "\t3,3", "256\t0", "0x100\t0",
                     "0\t16", "\t0x10", "-1\t0", "1\t-1", " 1\t3", "+1\t0",
                     "0_1\t3", "x\t0", "0\t0x", "0x\t3", "1\t 0"):
            line = prefix + "\t" + tail
            with self.subTest(tail=tail):
                with self.assertRaises(ValueError):
                    m.convert(line.encode())
                with self.assertRaises(ValueError):
                    offline.convert(line)

    def test_edns_skip_accounting(self):
        bad = rows[0].rsplit(b"\t", 2)[0] + b"\t1,1\t3"
        sec = 1798329600
        batch = m.Batches(self.env, "lab", None, sec)
        batch.add(bad, sec)
        self.assertEqual(batch.counts()["skipped"], 1)
        result = offline.analyze([bad.decode(), rows[1].decode()], self.env)
        self.assertEqual((result["skipped_ambiguous_or_invalid"], result["accepted"]), (1, 1))

    def test_edns_threshold(self):
        # An extended code of 19 has low bits 3 but must not produce a tenth NXDOMAIN.
        changed = [rows[0].rsplit(b"\t", 2)[0] + b"\t1\t3"] + rows[1:]
        for case, expected in ((rows, 1), (changed, 0)):
            pc = offline.analyze([row.decode() for row in case], self.env)
            stream = m.analyze(b"".join(m.convert(row)[1] for row in case), self.env)
            for result in (pc, stream):
                self.assertEqual((result["accepted"], result["rejected"], result["windows"],
                                  result["reviews"]), (20, 0, 1, expected))

    def test_ipv6(self):
        r=rows[0].replace(b'192.0.2.1\t',b'\t2001:db8::1')
        self.assertEqual(json.loads(m.convert(r)[1])['dest_ip'],'2001:db8::1')
    def test_boundary(self):
        sec=1798329600
        b=m.Batches(self.env,'lab',None,sec)
        for i,row in enumerate(rows[:10]):
            t=sec+299+(i>=5)
            b.add(str(t).encode()+b'.999999999\t'+row.split(b'\t',1)[1],t)
        b.close_due(sec+304)
        self.assertEqual(b.counts()['accepted'],0)
        b.close_due(sec+305)
        self.assertEqual(b.counts()['accepted'],5)
        b.close_due(sec+310,True)
        self.assertEqual(b.counts()['windows'],2)
        self.assertEqual(b.counts()['reviews'],0)
        self.assertEqual(b.counts()['accepted'],10)
    def test_late(self):
        sec=1798329600
        b=m.Batches(self.env,'lab',None,sec)
        b.close_due(sec+310)
        with self.assertRaises(m.Failure): b.add(rows[0],sec+311)
    def test_idle(self):
        self.stub()
        self.exec(self.cap,'print("received/dropped: 0/0", file=sys.stderr)')
        self.assertEqual(m.live(self.env,1,False,None),2)
        self.assertIn('no_data',self.log.getvalue())
    def test_overload(self):
        sec=1798329600
        b=m.Batches(self.env,'lab',None,sec)
        with patch.object(m,'LIMIT',1):
            b.add(rows[0],sec)
            with self.assertRaises(m.Failure): b.add(rows[0],sec)
    def test_pipe(self):
        self.stub()
        h=self.hist()
        self.assertEqual(m.live(self.env,1,False,h),0)
        last=json.loads(self.log.getvalue().splitlines()[-1])
        self.assertEqual((last['reviews'],last['accepted'],last['dropped']),(1,20,0))
        self.assertEqual(h.path.stat().st_mode & 0o777,0o600)
        for data in [h.path.read_text(),self.log.getvalue()]:
            for name in ['example.org','noxvante-fixture','192.0.2.1']:
                self.assertNotIn(name,data)
    def test_loss(self):
        self.stub(drop=1)
        self.assertEqual(m.live(self.env,1,False,None),3)
        self.assertIn("degraded",self.log.getvalue())
    def test_broken_capture(self):
        self.stub()
        self.exec(self.cap,'sys.exit(5)')
        with self.assertRaises(m.Failure): m.live(self.env,1,False,None)
    def test_broken_reader(self):
        self.stub()
        self.exec(self.decoder,'sys.exit(2)')
        with self.assertRaises(m.Failure): m.live(self.env,1,False,None)
    def test_reader_early_exit(self):
        self.exec(self.cap,"time.sleep(40)")
        self.exec(self.decoder,"sys.exit(0)")
        start=time.monotonic()
        with self.assertRaises(m.Failure): m.live(self.env,30,False,None)
        self.assertLess(time.monotonic()-start,6)
    def test_stop(self):
        self.stub()
        self.exec(self.cap,'signal.signal(signal.SIGINT,lambda *_:sys.exit(0))\ntime.sleep(20)')
        import threading
        t=threading.Timer(.3,m.request_stop); t.start()
        try: self.assertEqual(m.live(self.env,10,False,None),3)
        finally: t.join()
    def test_history(self):
        h=self.hist()
        def entry(written):
            return dict(written=written,event="idle",scope="lab_53053",start_utc=0,
                        skipped_session=0,partial=False,accepted=0,rejected=0,
                        windows=0,reviews=0,fallback_events=0)
        now=int(time.time())
        h.path.write_text(''.join(json.dumps(entry(written=now-i))+'\n' for i in range(305)))
        h.path.chmod(0o600)
        h.update()
        self.assertEqual(len(h.path.read_text().splitlines()),288)
        h.path.write_text(json.dumps(entry(written=now-86402))+'\n')
        h.update(entry(written=now))
        self.assertEqual(len(h.path.read_text().splitlines()),1)
        h.update(purge=True)
        self.assertFalse(h.path.exists())
    def test_history_lock(self):
        h=self.hist()
        with self.assertRaises(m.Failure): m.History(h.path.parent)
    def test_history_link(self):
        h=self.hist()
        h.path.symlink_to(m.APP)
        with self.assertRaises(m.Failure): h.update(purge=True)
    def fixture_decoder(self):
        self.exec(self.decoder, f"""import hashlib
fields = tuple(sys.argv[i+1] for i,v in enumerate(sys.argv) if v == '-e')
assert fields == {m.FIELDS!r}
assert hashlib.sha256(sys.stdin.buffer.read()).hexdigest() == {m.PCAP_PIN!r}
for line in {rows!r}:
    print(line.decode())
""")
    def test_self(self):
        self.fixture_decoder()
        m.self_test(self.env)
        self.assertIn('self_test_pass',self.log.getvalue())
    def test_history_custom_field(self):
        h=self.hist()
        with self.assertRaises(m.Failure):
            h.update(dict(written=int(time.time()),host="private.example.org"))
        self.assertFalse(h.path.exists())
    def test_missing_drop_stats(self):
        self.stub()
        self.exec(self.cap,"pass")
        self.assertEqual(m.live(self.env,1,False,None),3)
        self.assertIn('"dropped":null',self.log.getvalue())
    def test_offline_capture(self):
        source=self.root/"synthetic.pcap"
        source.write_bytes(m.threshold_fixture())
        self.fixture_decoder()
        with patch.object(offline,"TSHARK",str(self.decoder)):
            result=offline.read_capture(source)
        self.assertEqual((result["accepted"],result["reviews"]), (20,1))

    def test_offline_reject_link(self):
        source=self.root/"link.pcap"
        source.symlink_to(m.APP)
        with self.assertRaises(SystemExit):
            offline.read_capture(source)

    def test_both_adapter_pins(self):
        self.assertEqual(m.PIN,offline.EXPECTED)
        self.assertEqual(m.PIN,hashlib.sha256(m.APP.read_bytes()).hexdigest())

    def test_bad_pin(self):
        with patch.object(m,"PIN","0"*64):
            with self.assertRaises(m.Failure): m.analyze(b'',self.env)
if __name__=='__main__':
    os.umask(0o077)
    unittest.main(verbosity=2)
