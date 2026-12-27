"""Build from an explicit source allowlist, then test in a clean temporary tree."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

import review241 as r

TESTS = ('test_review239','test_judge239','test_review240','test_judge240',
         'test_review241','test_judge241')
EXTRAS = ('HOLDER241.md','JUDGE241.md','HOLDER240.md','HOLDER239.md','JUDGE239.md','JUDGE240.md','package241.py',*(m+'.py' for m in TESTS))
ROOT = r.HERE.parents[1]


def bundle():
    package = {}
    for p in [*r.code_paths(),*(r.HERE/name for name in EXTRAS)]:
        r.require(not p.is_symlink() and p.resolve().parent==p.parent)
        data = p.read_bytes().replace(b'\r\n',b'\n')
        data.decode('utf-8')
        package[p.relative_to(ROOT).as_posix()] = data
    package['README.md'] = package[(r.HERE/'HOLDER241.md').relative_to(ROOT).as_posix()]
    package['PROFILE.txt'] = (r.profile()+'\n').encode()
    package['SHA256SUMS.json'] = r.pack({k:r.digest(v) for k,v in package.items()})
    return package


def build(path):
    files = bundle()
    with TemporaryDirectory() as work:
        root = Path(work)
        staged = root/'holder241.zip'
        with ZipFile(staged,'x') as out:
            for name,data in sorted(files.items()):
                entry = ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = 0o100644<<16
                out.writestr(entry,data,compress_type=ZIP_DEFLATED,compresslevel=9)
        with ZipFile(staged) as kit:
            r.require(len(kit.namelist())==len(files) and
                      all(kit.read(k)==v for k,v in files.items()))
            kit.extractall(root)
        cwd = root/r.HERE.relative_to(ROOT)
        cmd = [sys.executable,'-E','-S','-B']
        subprocess.run([*cmd,'-m','unittest','-q',*TESTS],cwd=cwd,check=True)
        result = subprocess.check_output([*cmd,'review241.py','profile'],cwd=cwd)
        r.require(result.strip().decode('ascii')==r.profile())
        data = staged.read_bytes()
        if path.exists():
            r.require(path.read_bytes()==data)
        else:
            with path.open('xb') as f:
                f.write(data)
        print(len(files),r.digest(data))


if __name__=='__main__':
    build(Path(sys.argv[1]))
