"""Use the same offline toolchain as 265, in an isolated output directory."""
import build_phase_incremental as original
from pathlib import Path
import sys
import sysconfig
import subprocess

HERE=Path(__file__).resolve().parent
OUT=original.VENV/'local277'


def build():
    if len(sys.argv)>1:
        sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
    from Cython.Compiler.Main import compile as cython_compile
    OUT.mkdir(exist_ok=True)
    name='phase_request_compact_receiver'
    src=OUT/(name+'.c')
    target=OUT/(name+sysconfig.get_config_var('EXT_SUFFIX'))
    result=cython_compile(str(HERE/(name+'.pyx')),output_file=str(src),language_level=3)
    if result.num_errors:
        raise SystemExit('Cython translation failed')
    if sys.platform=='win32':
        cmd=[str(original.VENV/'tools143'/'ziglang'/'zig.exe'),'cc']
        extra=[str(Path(sys.base_prefix)/'libs'/f'python{sys.version_info.major}{sys.version_info.minor}.lib')]
    else:
        cmd,extra=['cc'],['-fPIC']
        if sys.platform=='darwin':
            extra+=['-undefined','dynamic_lookup']
    subprocess.run([*cmd,'-O3','-DNDEBUG','-std=c11','-I',sysconfig.get_path('include'),
                    '-shared',str(src),'-o',str(target),*extra],check=True,cwd=OUT)
    print(target.name)


if __name__=='__main__':
    build()
