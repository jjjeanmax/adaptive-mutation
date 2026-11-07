"""Actual local Windows processes only; no EVE, SSH, disks or credentials."""
import ctypes
from ctypes import wintypes
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/eve-ng-operator'))
import local_owned_row_job_v4 as watchdog


@unittest.skipUnless(os.name=='nt','requires actual Windows Job Object/process handles')
class LocalOwnedRowJobTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='lab02-owned-job-software-test-')
        self.root=Path(self.temp.name).resolve();self.addCleanup(self.temp.cleanup)
        self.target=self.root/'target.py';self.marker=self.root/'target-started.json'
    def run_child(self,**kwargs):
        return watchdog.run_owned_child([sys.executable,'-B',str(self.target),'public-argument'],
            stdout_file=self.root/'stdout.raw',stderr_file=self.root/'stderr.raw',**kwargs)
    def test_actual_child_success_after_assignment_and_venv_site_restored(self):
        self.target.write_text('import json,os,sys\nfrom pathlib import Path\n'
            'assert sys.argv[1]=="public-argument"\n'
            'assert len(os.environ["SOFTWARE_TEST_RAM_VALUE"])==11\n'
            'assert "LAB02_LOCAL_OWNED_ROW_BOOTSTRAP_NONCE"not in os.environ\n'
            'Path('+repr(str(self.marker))+').write_text(json.dumps({"prefix":sys.prefix,"image":sys.executable}))\n',encoding='utf-8')
        result=self.run_child(timeout_seconds=10,env=dict(os.environ,SOFTWARE_TEST_RAM_VALUE='dummy-value'))
        self.assertEqual(result['status'],'completed',result)
        self.assertEqual(result['exit_code'],0);self.assertTrue(result['assigned_before_target_release'])
        self.assertTrue(result['target_released']);self.assertTrue(result['owned_local_job_empty'])
        self.assertEqual(json.loads(self.marker.read_text())['prefix'],sys.prefix)
        self.assertTrue(os.path.samefile(json.loads(self.marker.read_text())['image'],Path(sys.base_prefix)/'python.exe'))
        self.assertNotIn('dummy-value',json.dumps(result));self.assertFalse(result['remote_owned_exit_verified_here'])
    def test_actual_timeout_kills_descendant_but_unrelated_peer_survives(self):
        self.target.write_text('import json,os,subprocess,sys,time\nfrom pathlib import Path\n'
            'child=subprocess.Popen([sys.executable,"-I","-S","-c","import time;time.sleep(120)"])\n'
            'Path('+repr(str(self.marker))+').write_text(json.dumps({"target":os.getpid(),"descendant":child.pid}))\n'
            'time.sleep(120)\n',encoding='utf-8')
        peer=subprocess.Popen([sys.executable,'-I','-S','-c','import time;time.sleep(120)'],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW)
        kernel=ctypes.WinDLL('kernel32',use_last_error=True)
        kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];kernel.OpenProcess.restype=wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD];kernel.WaitForSingleObject.restype=wintypes.DWORD
        kernel.CloseHandle.argtypes=[wintypes.HANDLE];kernel.CloseHandle.restype=wintypes.BOOL
        handles=[]
        try:
            with ThreadPoolExecutor(max_workers=1)as pool:
                future=pool.submit(self.run_child,timeout_seconds=3)
                deadline=time.monotonic()+2.5
                while not self.marker.exists()and time.monotonic()<deadline:time.sleep(.01)
                self.assertTrue(self.marker.exists(),'owned target did not reach descendant startup')
                ids=json.loads(self.marker.read_text())
                for pid in ids.values():
                    handle=kernel.OpenProcess(0x00100000|0x1000,False,pid)
                    self.assertTrue(handle,'own exact process handle must be retained before timeout');handles.append(handle)
                result=future.result(timeout=10)
            self.assertTrue(result['timed_out'],result);self.assertEqual(result['status'],'HOLD')
            self.assertTrue(result['owned_local_job_empty'],result)
            self.assertTrue(all(kernel.WaitForSingleObject(handle,0)==0 for handle in handles))
            self.assertIsNone(peer.poll(),'unrelated retained process handle must remain active')
        finally:
            for handle in handles:kernel.CloseHandle(handle)
            if peer.poll()is None:peer.kill()
            peer.wait(timeout=5)
    def test_assignment_failure_never_loads_target_and_cleans_only_blocked_child(self):
        self.target.write_text('from pathlib import Path\nPath('+repr(str(self.marker))+').write_text("TARGET_MUST_NOT_START")\n',encoding='utf-8')
        with patch.object(watchdog._WindowsJob,'assign',side_effect=OSError('forced software assignment failure')):
            result=self.run_child(timeout_seconds=5)
        self.assertEqual(result['status'],'HOLD');self.assertFalse(result['target_released'])
        self.assertFalse(result['assigned_before_target_release']);self.assertTrue(result['owned_local_job_empty'])
        self.assertFalse(self.marker.exists());self.assertIsNotNone(result['exit_code'])
    def test_fast_success_cannot_bypass_final_output_size_cap(self):
        self.target.write_text('import sys\nsys.stdout.write("X"*8192)\nsys.stdout.flush()\n',encoding='utf-8')
        result=self.run_child(timeout_seconds=5,max_output_bytes=1024)
        self.assertEqual(result['status'],'HOLD');self.assertTrue(result['owned_local_job_empty'])
        self.assertEqual(result['failure_type'],'owned_output_limit_exceeded')
        self.assertGreater(result['output_bytes'][0],1024)


if __name__=='__main__':unittest.main()
