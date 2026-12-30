"""Compile only the local timing harness, preserving the original index."""
from pathlib import Path
import os
import subprocess
from hashlib import sha256
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from build351 import ROOT
DLL = ROOT/'listen351c.dll'


def build():
    if ROOT.resolve(strict=True).drive.upper()!='G:' or DLL.exists():
        raise ValueError('check build directory')
    env = dict(os.environ, TEMP=str(ROOT), TMP=str(ROOT), TMPDIR=str(ROOT),
               ZIG_GLOBAL_CACHE_DIR=str(ROOT/'global'), ZIG_LOCAL_CACHE_DIR=str(ROOT/'local'))
    cc = HERE.parents[1]/'.venv'/'tools143'/'ziglang'/'zig.exe'
    src = HERE/'listen351c.c'
    subprocess.run([str(cc),'cc','-O3','-Wall','-Werror','-std=c11','-shared',str(src),
                    '-o',str(DLL)],cwd=ROOT,env=env,check=True)
    print(sha256(DLL.read_bytes()).hexdigest())


if __name__=='__main__':
    build()
