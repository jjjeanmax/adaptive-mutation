"""Build the two optional CPython modules into a separate directory."""
import argparse
from pathlib import Path
import subprocess
import sys
import sysconfig
from build_phase_receive import build


def both(out,zig):
    build(out,zig)
    target = out.resolve()/('_phase_inline'+sysconfig.get_config_var('EXT_SUFFIX'))
    src = Path(__file__).with_name('phase_request_inline.c').resolve()
    cmd = [str(zig),'cc'] if zig else ['cc']
    cmd += ['-O3','-DNDEBUG','-std=c11','-I',sysconfig.get_path('include'),
            '-shared',str(src),'-o',str(target)]
    if sys.platform=='win32':
        cmd += [str(Path(sys.base_prefix)/'libs'/f'python{sys.version_info.major}{sys.version_info.minor}.lib')]
    else:
        cmd.append('-fPIC')
        if sys.platform=='darwin':
            cmd += ['-undefined','dynamic_lookup']
    subprocess.run(cmd,check=True,cwd=out)
    print(target)


if __name__=='__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('out',type=Path)
    ap.add_argument('--zig',type=Path)
    args = ap.parse_args()
    both(args.out,args.zig.resolve() if args.zig else None)
