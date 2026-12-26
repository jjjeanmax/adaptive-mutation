"""Optional 64-bit Windows CPython 3.12 binding for the local passive trial."""
from pathlib import Path
import subprocess
import sys
import sysconfig


def build(zig, sqlite, output):
    if sys.platform!='win32' or sys.version_info[:2]!=(3,12):
        raise SystemExit('use Windows CPython 3.12')
    output.mkdir(exist_ok=True,parents=True)
    target=output/('_phase_direct_catalog'+sysconfig.get_config_var('EXT_SUFFIX'))
    src=Path(__file__).with_name('phase_request_direct_catalog.c').resolve()
    cmd=[str(zig),'cc','-O3','-DNDEBUG','-std=c11','-I',sysconfig.get_path('include'),
         '-I',str(sqlite),'-shared',str(src),str(sqlite/'sqlite164.o'),
         str(Path(sys.base_prefix)/'libs'/'python312.lib'),'-o',str(target)]
    subprocess.run(cmd,check=True,cwd=output)
    print(target)


if __name__=='__main__':
    build(*(Path(x).resolve() for x in sys.argv[1:]))
