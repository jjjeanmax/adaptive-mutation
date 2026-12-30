"""Build the local read-only phase projection on the designated data drive."""
from pathlib import Path
import os
import subprocess
from hashlib import sha256

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
ROOT = Path('G:/dissertation/Lab02/series351')
DLL = ROOT/'projection351.dll'


def build():
    if ROOT.resolve(strict=True).drive.upper()!='G:' or DLL.exists():
        raise ValueError('check build directory')
    env = dict(os.environ, TEMP=str(ROOT), TMP=str(ROOT), TMPDIR=str(ROOT),
               ZIG_GLOBAL_CACHE_DIR=str(ROOT/'global'), ZIG_LOCAL_CACHE_DIR=str(ROOT/'local'))
    cc = HERE.parents[1]/'.venv'/'tools143'/'ziglang'/'zig.exe'
    src = LAB/'phase_request_trie.c'
    subprocess.run([str(cc),'cc','-O3','-Wall','-Werror','-std=c11','-shared',str(src),
                    '-o',str(DLL)],cwd=ROOT,env=env,check=True)
    print(sha256(DLL.read_bytes()).hexdigest())


if __name__=='__main__':
    build()
