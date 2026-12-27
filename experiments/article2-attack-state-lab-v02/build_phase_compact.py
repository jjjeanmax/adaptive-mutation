"""Explicit local build. Never invoked by the observer or the tests."""
from pathlib import Path
import subprocess
import sys
import sysconfig


HERE = Path(__file__).resolve().parent
VENV = HERE.parents[1] / '.venv'


def build():
    if sys.implementation.name != 'cpython' or sys.version_info < (3, 10):
        raise SystemExit('Requires CPython 3.10+')
    out = VENV / 'local230'
    out.mkdir(exist_ok=True)
    lib = out / ('_phase_compact' + sysconfig.get_config_var('EXT_SUFFIX'))
    if sys.platform == 'win32':
        zig = VENV / 'tools143' / 'ziglang' / 'zig.exe'
        cmd = [str(zig), 'cc']
        extra = [str(Path(sys.base_prefix) / 'libs' /
                     f'python{sys.version_info.major}{sys.version_info.minor}.lib')]
    else:
        cmd, extra = ['cc'], ['-fPIC']
        if sys.platform == 'darwin':
            extra += ['-undefined', 'dynamic_lookup']
    subprocess.run([*cmd, '-O3', '-DNDEBUG', '-std=c11', '-I', sysconfig.get_path('include'),
                    '-shared', str(HERE / 'phase_request_compact_tree.c'),
                    '-o', str(lib), *extra], check=True, cwd=out)
    print(lib)


if __name__ == '__main__':
    build()
