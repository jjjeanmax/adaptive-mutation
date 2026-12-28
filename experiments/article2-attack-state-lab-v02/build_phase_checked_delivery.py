"""Build the optional delivery extension offline with the fixed local toolchain."""
import base64
import csv
import hashlib
from pathlib import Path
import subprocess
import sys
import sysconfig
import tempfile

LAB = Path(__file__).resolve().parent
VENV = LAB.parents[1] / '.venv'
OUT = VENV / 'local269'
NAME = 'phase_request_checked_delivery'
VERSION = '3.1.4'
RECORD = 'c6bf523f8532b07155ff8bd04761e5950d8ea742ed5ff35e4c3676a700800be2'
ZIG = '2e44af5bbf7a72ef8cbdae370284687c95d65a19affa469d2ad0364d905b8e84'


def verify(root):
    """Check the exact local Cython installation before importing its compiler."""
    manifest = root / f'cython-{VERSION}.dist-info' / 'RECORD'
    if root != (VENV / 'build269').resolve() or hashlib.sha256(manifest.read_bytes()).hexdigest() != RECORD:
        raise SystemExit('unexpected local Cython release')
    expected = {}
    for path, digest, _ in csv.reader(manifest.read_text('utf8').splitlines()):
        if digest and not path.startswith('../'):
            expected[path] = digest
    for item in root.rglob('*'):
        if not item.is_file() or item.suffix == '.pyc' or item == manifest or item.parent == root / 'bin':
            continue
        h = hashlib.sha256(item.read_bytes()).digest()
        if expected.pop(item.relative_to(root).as_posix(), None) != (
                'sha256=' + base64.urlsafe_b64encode(h).decode('ascii').rstrip('=')):
            raise SystemExit('unexpected Cython file')
    if expected:
        raise SystemExit('incomplete local Cython installation')


def build():
    if len(sys.argv) != 2 or sys.platform != 'win32':
        raise SystemExit('expected the local Windows build269 toolchain directory')
    root = Path(sys.argv[1]).resolve()
    verify(root)
    compiler = VENV / 'tools143' / 'ziglang' / 'zig.exe'
    if hashlib.sha256(compiler.read_bytes()).hexdigest() != ZIG:
        raise SystemExit('unexpected compiler')
    OUT.mkdir(exist_ok=True)
    target = OUT / (NAME + sysconfig.get_config_var('EXT_SUFFIX'))
    source = OUT / (NAME + '.c')
    with tempfile.TemporaryDirectory(dir=OUT) as cache:
        sys.pycache_prefix = cache
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(root))
        import Cython
        if Cython.__version__ != VERSION or Path(Cython.__file__).resolve().parent != root / 'Cython':
            raise SystemExit('wrong Cython version or package')
        from Cython.Compiler.Main import compile as cython_compile
        result = cython_compile(str(LAB / (NAME + '.pyx')), output_file=str(source), language_level=3)
        if result.num_errors:
            raise SystemExit('Cython translation failed')
    library = Path(sys.base_prefix) / 'libs' / f'python{sys.version_info.major}{sys.version_info.minor}.lib'
    subprocess.run([str(compiler), 'cc', '-O3', '-DNDEBUG', '-std=c11', '-I', sysconfig.get_path('include'),
                    '-shared', str(source), '-o', str(target), str(library)], check=True, cwd=OUT)
    print(target.name)


if __name__ == '__main__':
    build()
