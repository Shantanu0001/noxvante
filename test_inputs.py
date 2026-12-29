"""Supply-chain controls tested only in fresh, disposable source copies."""
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import subprocess
import sys
import unittest


class BuildChecks(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("idna","licenses"):
            shutil.copytree(name,self.root/name)
        for name in ("ci/inputs.lock.json","LICENSE","NOTICE","public_suffix_list.dat","build.py",
                     "dga.py","domains.py","ops.py","telemetry.py","research.py","learning.py",
                     "privacy.py","intel.py"):
            path = self.root/name
            path.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(name,path)
        self.app = self.root/"dist/noxvante.pyz"

    def run_build(self, ok=False, existing=False):
        result = subprocess.run([sys.executable,"-I","-S","build.py"],cwd=self.root,
                                timeout=15,capture_output=True)
        self.assertEqual(result.returncode == 0, ok, result.stderr[:200])
        if not ok:
            self.assertIn(b"ValueError", result.stderr)
            if not existing:
                self.assertFalse(self.app.exists())

    def test_altered_dependency(self):
        path=self.root/"idna/core.py"
        path.write_bytes(path.read_bytes()+b"\n")
        self.run_build()

    def test_altered_suffixes(self):
        path=self.root/"public_suffix_list.dat"
        path.write_bytes(path.read_bytes()+b"\n")
        self.run_build()

    def test_altered_lock(self):
        path=self.root/"ci/inputs.lock.json"
        path.write_bytes(path.read_bytes()+b"\n")
        self.run_build()

    def test_extra_vendor_file(self):
        (self.root/"idna/extra.py").write_text("# synthetic test")
        self.run_build()

    def test_linked_input(self):
        path=self.root/"idna/core.py"
        path.unlink()
        path.symlink_to(Path("idna/core.py").resolve())
        self.run_build()

    def test_existing_artifact_preserved(self):
        self.app.parent.mkdir()
        self.app.write_bytes(b"unrelated")
        self.run_build(existing=True)
        self.assertEqual(self.app.read_bytes(),b"unrelated")

    def test_fresh_build(self):
        self.run_build(ok=True)
        self.assertEqual(self.app.read_bytes(),Path("dist/noxvante.pyz").read_bytes())


class CancelDuringCreation(unittest.TestCase):
    def test_term_during_scratch_and_stage_creation(self):
        import os
        import signal
        import tempfile
        from unittest.mock import patch
        from ops import scratch, publish
        class Cancelled(Exception):
            pass
        def interrupt(*_):
            raise Cancelled
        with TemporaryDirectory() as root:
            old_handler = signal.signal(signal.SIGTERM, interrupt)
            old_mask = signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})
            try:
                for which, context in [("TemporaryDirectory",scratch),
                                       ("NamedTemporaryFile",lambda: publish(Path(root)/"out"))]:
                    original=getattr(tempfile,which)
                    def during(*args,**kwargs):
                        kwargs["dir"]=root
                        resource=original(*args,**kwargs)
                        os.kill(os.getpid(),signal.SIGTERM)
                        return resource
                    with self.subTest(which=which), patch("ops.tempfile."+which,side_effect=during):
                        with self.assertRaises(Cancelled):
                            with context():
                                self.fail("pending signal did not interrupt acquisition")
                        self.assertEqual(list(Path(root).iterdir()),[])
                        self.assertNotIn(signal.SIGTERM,signal.pthread_sigmask(signal.SIG_BLOCK,set()))
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK,old_mask)
                signal.signal(signal.SIGTERM,old_handler)
