"""Guest-only timed rollback of the exact owned native candidate.

The private state directory must contain the original enrollment.json,
before-kernel.json and base-policy.nft. No path from those JSON values is used
for file deletion. New versioned config/helper files are retained for review.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys


def protected(path, maximum=1048576):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("canonical protected path required")
    for item in (path,*path.parents):
        info=item.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("root-owned protected path required")
    info=path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= maximum:
        raise ValueError("bounded single regular file required")
    return path.read_bytes()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('state_directory',type=Path)
    args=parser.parse_args()
    if sys.platform!='linux' or os.geteuid()!=0:raise SystemExit('guest root only')
    source=Path(__file__).resolve().parent/'native_migration.py'
    protected(source)
    spec=importlib.util.spec_from_file_location('owned_native_migration',source)
    migration=importlib.util.module_from_spec(spec);spec.loader.exec_module(migration)
    original=protected(Path('/usr/local/libexec/lab02-guest-boundary.py'))
    if migration.sha(original)!=migration.HELPER_SHA:raise ValueError('original helper changed')
    boundary=migration.helper_module(original)
    directory=args.state_directory
    if directory.resolve(strict=True)!=directory or directory.stat().st_mode & 0o077:
        raise ValueError('private canonical state directory required')
    profile=boundary.load_json(protected(directory/'enrollment.json'))
    role=boundary.validate_profile(profile)
    if role not in migration.ROLES or profile['batch_sha256']!=migration.BASE_SHA[role]:
        raise ValueError('reviewed base enrollment required')
    baseline=protected(directory/'base-policy.nft')
    if migration.sha(baseline)!=migration.BASE_SHA[role]:raise ValueError('baseline bytes changed')
    before=boundary.load_json(protected(directory/'before-kernel.json'))
    if boundary.fingerprint(before,role)!=profile['kernel_fingerprint']:raise ValueError('baseline kernel differs')
    runtime=boundary.Runtime()
    if runtime.identity()!=profile['identity']:raise ValueError('wrong rollback guest')
    if runtime.tables()!=[('inet',profile['table'])]:raise ValueError('unknown table set preserved')
    current=runtime.table(profile['table'])
    if boundary.fingerprint(current,role)!=profile['kernel_fingerprint']:
        observed=directory/'candidate-kernel.json'
        if observed.exists():
            recorded=boundary.load_json(protected(observed))
            if boundary.fingerprint(current,role)!=boundary.fingerprint(recorded,role):
                raise ValueError('candidate drift preserved for console review')
        else:migration.validate_kernel_delta(role,before,current,boundary)
        transaction=f'delete table inet {profile["table"]}\n'.encode()+baseline
        for check in (True,False):
            command=['/usr/sbin/nft',*(['--check'] if check else []),'--file','-']
            subprocess.run(command,input=transaction,check=True,capture_output=True,timeout=20)
        if boundary.fingerprint(runtime.table(profile['table']),role)!=profile['kernel_fingerprint']:
            raise ValueError('rollback kernel verification failed')
    changed=False
    for unit,phase in ((migration.LOAD,'load'),(migration.VERIFY,'verify')):
        path=Path(f'/etc/systemd/system/{unit}.d/{migration.OVERRIDE}')
        if path.exists() or path.is_symlink():
            expected=f'[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I {migration.HELPER} {phase}\n'.encode()
            if protected(path)!=expected:raise ValueError('foreign override preserved')
            path.unlink();changed=True
    if changed:subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True,timeout=20)
    print('{"status":"original_owned_policy_and_boot_selection_restored","versioned_files_retained":true}')


if __name__=='__main__':main()
