"""Compile an isolated, explicitly gated copy of the archived Cython core on G:."""
from pathlib import Path
import os
import subprocess
import sys
import sysconfig
from hashlib import sha256

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
VENV = HERE.parents[1]/'.venv'
NAME = 'duration334c'
PIN = '01e0503af61a44ffd071d365becf5cae987de27fa8e0040834554ff218b459ee'


def variant():
    raw = (LAB/'phase_request_dense.pyx').read_bytes()
    if sha256(raw).hexdigest()!=PIN:
        raise ValueError('check original source')
    src = raw.decode('utf8').replace('\r\n','\n')
    for old,new in [
        ('    def __init__(self, tree, rules):',
         '    cdef bint absolute, relative\n\n'
         '    def __init__(self, tree, rules, bint absolute, bint relative):\n'
         '        self.absolute=absolute\n        self.relative=relative'),
        ('(10*age>=9*scale if scale else mask==2 and age>=1985111060)',
         '(self.relative and 10*age>=9*scale if scale else self.absolute and mask==2 and age>=1985111060)'),
        ('p.post_start>=0 and at-p.post_start>=1704883532',
         'self.absolute and p.post_start>=0 and at-p.post_start>=1704883532')]:
        if src.count(old)!=1:
            raise ValueError('unexpected source')
        src = src.replace(old,new)
    return src


def build(directory):
    if directory.drive.upper()!='G:':
        raise ValueError('wrong volume')
    os.environ.update(TEMP=str(directory),TMP=str(directory),TMPDIR=str(directory),
                      ZIG_GLOBAL_CACHE_DIR=str(directory/'global'),
                      ZIG_LOCAL_CACHE_DIR=str(directory/'local'))
    sys.path.insert(0,str(VENV/'build269'))
    from Cython.Compiler.Main import compile as cython_compile
    source = directory/(NAME+'.pyx')
    target = directory/(NAME+sysconfig.get_config_var('EXT_SUFFIX'))
    if target.exists():
        raise FileExistsError(target)
    source.write_text(variant(),encoding='utf8',newline='\n')
    cc = directory/(NAME+'.c')
    result = cython_compile(str(source),output_file=str(cc),language_level=3)
    if result.num_errors:
        raise ValueError('Cython translation')
    lib = Path(sys.base_prefix)/'libs'/f'python{sys.version_info.major}{sys.version_info.minor}.lib'
    subprocess.run([str(VENV/'tools143'/'ziglang'/'zig.exe'),'cc','-O3','-DNDEBUG','-std=c11',
                    '-I',sysconfig.get_path('include'),'-shared',str(cc),'-o',str(target),str(lib)],
                   check=True,cwd=directory)
    print(sha256(target.read_bytes()).hexdigest())


if __name__=='__main__':
    build(Path(sys.argv[1]).resolve(strict=True))
