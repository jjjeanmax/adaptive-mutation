"""Build the optional local CPython accelerator into a separate directory.

The default compiler on Linux/macOS is cc. On Windows pass a Zig executable.
No package installation or compilation occurs when importing the observer.
"""
from pathlib import Path
import argparse
import subprocess
import sys
import sysconfig


def build(out,zig):
    if sys.implementation.name!='cpython' or sys.version_info<(3,10):
        raise SystemExit('CPython 3.10+ required')
    source = Path(__file__).with_name('phase_request_native.c')
    out = Path(out).resolve()
    out.mkdir(exist_ok=True,parents=True)
    lib = out/('_phase_receive'+sysconfig.get_config_var('EXT_SUFFIX'))
    cmd = [str(zig),'cc'] if zig else ['cc']
    cmd += ['-O3','-DNDEBUG','-std=c11','-I',sysconfig.get_path('include'),
            '-shared',str(source),'-o',str(lib)]
    if sys.platform=='win32':
        if not zig:
            raise SystemExit('Use --zig path/to/zig.exe')
        libs = Path(sys.base_prefix)/'libs'
        cmd += [str(libs/f'python{sys.version_info.major}{sys.version_info.minor}.lib')]
    else:
        cmd.append('-fPIC')
        if sys.platform=='darwin':
            cmd += ['-undefined','dynamic_lookup']
    subprocess.run(cmd,check=True,cwd=out)
    print(lib)


if __name__=='__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('out',type=Path)
    ap.add_argument('--zig',type=Path)
    args = ap.parse_args()
    build(args.out,args.zig.resolve() if args.zig else None)
