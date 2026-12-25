"""Build a reproducible offline kit for review161 and matched163, no traces."""
from hashlib import sha256
from pathlib import Path
import json
import subprocess
import sys
import tempfile
from zipfile import ZipFile, ZipInfo

import review161
from assure151 import require, HERE, LAB
from prepare135 import pack

FILES = (
    'matched163.py','test_matched163.py','review161.py','test_review161.py','observe161.py',
    'assure151.py','review157.py','observe149.py','review149.py','intervals149.py','request139.py',
    'measure138.py','prepare138.py','prepare135.py','ownership108.py','measure135.py',
    'model160.json','model160b.json','model161.json',
    'EXTERNAL149.md','EXTERNAL151.md','EXTERNAL157.md','EXTERNAL161.md','EXTERNAL163.md',
)
MODULES = ('history','series','series_boundary','recurrence','tasks','deferred','checked',
           'ready','switch','observer','partial','run','receive','transition','context')


def members():
    require(review161.profile()==review161.PIN and '_phase_inline' not in sys.modules)
    files = [HERE/name for name in FILES]+[LAB/('phase_request_'+k+'.py') for k in MODULES]
    payload = {}
    for path in files:
        require(path.is_file() and not path.is_symlink())
        name = path.relative_to(HERE.parents[1]).as_posix()
        payload[name] = path.read_bytes().replace(b'\r\n',b'\n')
    require(len(payload)==len(FILES)+len(MODULES))
    payload['SHA256SUMS.json'] = pack({k:sha256(v).hexdigest() for k,v in payload.items()})+b'\n'
    return payload


def build(path):
    payload = members()
    with tempfile.TemporaryDirectory() as td:
        target = Path(td)/'review.zip'
        with ZipFile(target,'x') as out:
            for name,raw in sorted(payload.items()):
                entry = ZipInfo(name,(1980,1,1,0,0,0))
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                out.writestr(entry,raw)
        with ZipFile(target) as src:
            require(sorted(payload)==sorted(src.namelist()))
            for name,raw in payload.items():
                require(src.read(name)==raw)
            src.extractall(td)
        trial = Path(td)/HERE.relative_to(HERE.parents[1])
        subprocess.run([sys.executable,'-E','-B','-m','unittest','-q','test_review161',
                        'test_matched163'],cwd=trial,check=True,timeout=60)
        data = target.read_bytes()
        if path.exists():
            require(path.read_bytes()==data)
        else:
            with path.open('xb') as f:
                f.write(data)
        return dict(sha256=sha256(data).hexdigest(), bytes=len(data), files=len(payload))


if __name__=='__main__':
    print(json.dumps(build(Path(sys.argv[1]))))
