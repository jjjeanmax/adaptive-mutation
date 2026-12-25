"""Reproducible, source-only offline package for a holder. Python 3.12."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
FILES = ('EXTERNAL_HOLDER170.md', 'review170.py','observe170.py','episodes170.py',
         'matched163.py','review161.py','observe161.py','assure151.py','review157.py',
         'observe149.py','review149.py','intervals149.py','request139.py','measure138.py',
         'prepare138.py','prepare135.py','ownership108.py','measure135.py',
         'model160.json','model160b.json','model161.json')
ENGINES = ('history','series','series_boundary','recurrence','tasks','deferred','checked',
           'ready','switch','observer','partial','run','receive','transition','context',
           'recovery','visible','visible_ready','continuity','bridge')
TESTS = ('test_review170','test_observe170','test_episodes170','test_review161','test_matched163')


def inputs():
    for name in (*FILES, *(x+'.py' for x in TESTS)):
        yield HERE/name
    for name in ENGINES:
        yield LAB/f'phase_request_{name}.py'


def bundle():
    package = {}
    for p in inputs():
        if p.is_symlink() or p.resolve().parent!=p.parent:
            raise ValueError('unexpected path')
        name = p.relative_to(HERE.parents[1]).as_posix()
        data = p.read_bytes().replace(b'\r\n',b'\n')
        data.decode('utf-8')
        package[name] = data
    hashes = {k:sha256(v).hexdigest() for k,v in package.items()}
    package['SHA256SUMS.json'] = (json.dumps(hashes,sort_keys=True,indent=2)+'\n').encode()
    return package


def build(path):
    files = bundle()
    with TemporaryDirectory() as work:
        root = Path(work)
        staged = root/'holder170.zip'
        with ZipFile(staged,'x') as out:
            for name,data in sorted(files.items()):
                entry = ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = 0o100644<<16
                out.writestr(entry,data,compress_type=ZIP_DEFLATED,compresslevel=9)
        with ZipFile(staged) as kit:
            if len(kit.namelist())!=len(files) or any(kit.read(k)!=v for k,v in files.items()):
                raise ValueError('bad archive')
            kit.extractall(root)
        cwd = root/HERE.relative_to(HERE.parents[1])
        subprocess.run([sys.executable,'-E','-s','-B','-m','unittest','-q',*TESTS],
                       cwd=cwd,check=True)
        data = staged.read_bytes()
        if path.exists():
            if path.read_bytes()!=data:
                raise ValueError('existing copy is different')
        else:
            with path.open('xb') as f:
                f.write(data)
        print(len(files),sha256(data).hexdigest())


if __name__=='__main__':
    build(Path(sys.argv[1]))
