"""Stage one normal client's files only into the stopped mutable USERS COW.

Run locally as root on EVE. Never operates on a sealed/shared image, starts a
node, changes guest SSH or includes the CA private key or another user's secret.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from operator_console import REMOTE_INVENTORY
from operator_contract import (BACKING_HASHES, NORMAL_CLIENT_SHA256, RUNTIME_ROOT,
                               Refused, digest, subset_credentials, validate_users_chain)

QEMU_IMG = "/opt/qemu-9.2.2/bin/qemu-img"


def regular(path, private=False):
    path = Path(path)
    if (not path.is_absolute() or path.resolve(strict=True) != path
            or any(parent.is_symlink() for parent in (path, *path.parents))
            or not path.is_file() or path.stat().st_nlink != 1
            or path.stat().st_uid != 0 or path.stat().st_mode & 0o022):
        raise Refused("canonical_root_owned_regular_file_required")
    if private and path.stat().st_mode & 0o077:
        raise Refused("private_operator_file_required")
    return path


def sha(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):result.update(block)
    return result.hexdigest()


def command(argv, *, input=None, timeout=120):
    result = subprocess.run(argv, input=input, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        # Native stderr can name credential-bearing files. Do not print it;
        # customization logs are retained separately in the private workdir.
        raise Refused("native_stage_command_failed")
    return result.stdout


def stopped(image):
    processes = json.loads(command(["/usr/bin/python3", "-"], input=REMOTE_INVENTORY, timeout=15))
    runtime = str(image.parent)
    for process in processes:
        if (process.get("root") == runtime or str(process.get("cwd", "")).rstrip("/") == runtime
                or any(str(image) in value for value in process.get("argv", []))):
            raise Refused("users_runtime_must_be_stopped")
    result = subprocess.run(["fuser", "--", str(image)], capture_output=True, text=True, timeout=10)
    if result.returncode != 1:
        raise Refused("runtime_in_use_or_open_file_check_failed")


def verify_backings(image):
    chain = json.loads(command([QEMU_IMG, "info", "--backing-chain", "--output=json", str(image)]))
    validate_users_chain(chain, str(image.parent))
    for path, expected in BACKING_HASHES.items():
        source = regular(path)
        if source.stat().st_mode & 0o222 or sha(source) != expected:
            raise Refused("sealed_users_backing_changed")


def private_source(bundle, username, client):
    bundle = Path(bundle)
    if (not re.fullmatch(r"/root/lab02-corporate-private-[0-9]{8}T[0-9]{6}Z", str(bundle))
            or not bundle.is_dir() or bundle.resolve(strict=True) != bundle
            or bundle.stat().st_uid != 0 or stat.S_IMODE(bundle.stat().st_mode) != 0o700):
        raise Refused("expected_private_service_bundle_required")
    manifest_path = regular(bundle / "manifest.json", private=True)
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("schema_version") != 1 or manifest.get("status") != "private_service_bundle_not_deployed":
        raise Refused("private_service_manifest_differs")
    sources = {}
    for name in ("operator-only/users.json", "operator-only/client-trust-ca.crt"):
        path = regular(bundle / name, private=True)
        raw = path.read_bytes()
        if len(raw) > 32768 or digest(raw) != manifest.get("files", {}).get(name):
            raise Refused("operator_source_digest_differs")
        sources[name] = raw
    users = subset_credentials(json.loads(sources["operator-only/users.json"]), username)
    ca = sources["operator-only/client-trust-ca.crt"]
    if ca.count(b"-----BEGIN CERTIFICATE-----") != 1 or b"PRIVATE KEY" in ca:
        raise Refused("only_one_public_ca_certificate_may_be_staged")
    raw_client = regular(client).read_bytes().replace(b"\r\n", b"\n")
    if len(raw_client) > 32768 or digest(raw_client) != NORMAL_CLIENT_SHA256:
        raise Refused("normal_client_revision_not_enrolled")
    return users, ca, raw_client, sha(manifest_path)


def guest_install_program(username, configure_dns):
    # Values embedded below come only from the fixed principal enum/boolean.
    if username not in ("alice", "bob") or type(configure_dns) is not bool:
        raise Refused("invalid_stage_selection")
    return f'''import hashlib,json,os,pathlib,pwd,stat
root=pathlib.Path('/var/lib/lab02-operator')
account=pwd.getpwnam('lab02')
if account.pw_uid==0 or account.pw_dir!='/home/lab02':raise SystemExit('Unexpected local operator account')
def directory(path,uid,gid,mode):
 path=pathlib.Path(path)
 if path.exists():
  if not path.is_dir() or path.is_symlink() or path.stat().st_uid!=uid or path.stat().st_mode&0o022:raise SystemExit('Unexpected existing parent')
 else:path.mkdir(mode=mode);os.chown(path,uid,gid)
directory('/opt/lab02-operator',0,0,0o755)
directory('/home/lab02/.config',account.pw_uid,account.pw_gid,0o700)
directory('/home/lab02/.config/lab02-normal',account.pw_uid,account.pw_gid,0o700)
def install(source,destination,mode,uid,gid):
 destination=pathlib.Path(destination)
 if destination.exists() or destination.is_symlink():raise SystemExit('Destination exists; retain for inspection')
 data=(root/source).read_bytes()
 fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
 with os.fdopen(fd,'wb') as handle:handle.write(data);handle.flush();os.fsync(handle.fileno())
 os.chown(destination,uid,gid);os.chmod(destination,mode)
 (root/source).unlink()
install('normal_client.py','/opt/lab02-operator/normal_client.py',0o644,0,0)
install('client-trust-ca.crt','/opt/lab02-operator/client-trust-ca.crt',0o644,0,0)
install('users.json','/home/lab02/.config/lab02-normal/users.json',0o600,account.pw_uid,account.pw_gid)
if {configure_dns!r}:
 directory('/etc/systemd/resolved.conf.d',0,0,0o755)
 path=pathlib.Path('/etc/systemd/resolved.conf.d/90-lab02-users.conf')
 if path.exists() or path.is_symlink():raise SystemExit('Owned DNS destination exists')
 with path.open('x') as handle:handle.write('[Resolve]\\nDNS=10.10.30.10\\nDomains=~lab.test\\nFallbackDNS=\\n')
 os.chmod(path,0o644)
receipt={{'kind':'operator_stage_not_observation','normal_user':{username!r},'dns_dropin_staged':{configure_dns!r},'normal_client_sha256':{NORMAL_CLIENT_SHA256!r}}}
(root/'stage-receipt.json').write_text(json.dumps(receipt,indent=2)+'\\n')
os.chmod(root/'stage-receipt.json',0o600)
'''


def stage(args):
    if os.name != "posix" or os.geteuid() != 0:
        raise Refused("run_locally_as_root_on_eve")
    import fcntl
    runtime = Path(args.runtime)
    if str(runtime) != f"{RUNTIME_ROOT}/6" or runtime.resolve(strict=True) != runtime:
        raise Refused("only_actual_users_runtime_is_eligible")
    image = regular(runtime / "virtioa.qcow2")
    if not image.stat().st_mode & 0o200:raise Refused("mutable_runtime_cow_required")
    if not re.fullmatch(r"[a-f0-9]{64}", args.expected_runtime_sha256) or sha(image) != args.expected_runtime_sha256:
        raise Refused("runtime_revision_differs_from_reviewed_digest")
    os.umask(0o077)
    lock_path = Path("/root/lab02-users-operator-stage.lock")
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "r+") as lock:
        if lock_path.stat().st_uid != 0 or lock_path.stat().st_nlink != 1 or lock_path.stat().st_size:
            raise Refused("unexpected_operator_stage_lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        stopped(image)
        verify_backings(image)
        users, ca, client, manifest_sha = private_source(args.operator_bundle, args.username, args.normal_client)
        hostname = command(["virt-cat", "--format=qcow2", "-a", str(image), "/etc/hostname"]).strip()
        if hostname != "USERS-QA":raise Refused("users_first_boot_identity_not_ready")
        present = command(["guestfish", "--ro", "--format=qcow2", "-a", str(image), "-i", "exists", "/var/lib/lab02-operator"]).strip()
        if present != "false":raise Refused("operator_stage_destination_already_exists")
        if shutil.disk_usage("/root").free < image.stat().st_size + 512 * 1024**2:
            raise Refused("insufficient_space_for_runtime_backup")
        work = Path(tempfile.mkdtemp(prefix="lab02-users-stage-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-", dir="/root"))
        backup = work / "virtioa.before-operator-stage.qcow2"
        with image.open("rb") as source, backup.open("xb") as destination:
            shutil.copyfileobj(source, destination, 1024 * 1024)
            destination.flush();os.fsync(destination.fileno())
        if sha(backup) != args.expected_runtime_sha256:raise Refused("runtime_backup_verification_failed")
        for name, data in (("normal_client.py", client), ("client-trust-ca.crt", ca),
                           ("users.json", (json.dumps(users) + "\n").encode()),
                           ("install-client.py", guest_install_program(args.username, args.configure_lab_dns).encode())):
            path = work / name
            with path.open("xb") as handle:handle.write(data)
            path.chmod(0o600)
        stopped(image)
        argv = ["virt-customize", "--no-network", "--format", "qcow2", "-a", str(image),
                "--mkdir", "/var/lib/lab02-operator"]
        for name in ("normal_client.py", "client-trust-ca.crt", "users.json", "install-client.py"):
            argv += ["--upload", f"{work/name}:/var/lib/lab02-operator/{name}"]
        argv += ["--run-command", "chmod 0700 /var/lib/lab02-operator && /usr/bin/python3 /var/lib/lab02-operator/install-client.py"]
        environment = os.environ.copy();environment["LIBGUESTFS_BACKEND"] = "direct"
        result = subprocess.run(argv, capture_output=True, text=True, timeout=240, env=environment)
        (work / "virt-customize.stdout").write_text(result.stdout)
        (work / "virt-customize.stderr").write_text(result.stderr)
        if result.returncode:raise Refused("offline_customization_failed_keep_runtime_stopped_and_review_private_backup")
        stopped(image)
        verify_backings(image)
        check = json.loads(command([QEMU_IMG, "check", "--output=json", str(image)]))
        if any(check.get(key, 0) for key in ("check-errors", "corruptions")):
            raise Refused("runtime_qcow_check_failed")
        receipt = {"kind": "operator_stage_not_observation", "status": "offline_staged_not_boot_verified",
                   "node": 6, "runtime": str(runtime), "normal_user": args.username,
                   "runtime_before_sha256": args.expected_runtime_sha256, "runtime_after_sha256": sha(image),
                   "normal_client_sha256": NORMAL_CLIENT_SHA256, "public_ca_sha256": digest(ca),
                   "source_manifest_sha256": manifest_sha, "private_evidence_directory": str(work),
                   "dns_dropin_staged": args.configure_lab_dns, "shared_backings_unchanged": True,
                   "completed_utc": datetime.now(timezone.utc).isoformat()}
        (work / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, help="actual stopped node6 directory from native inventory")
    parser.add_argument("--expected-runtime-sha256", required=True)
    parser.add_argument("--operator-bundle", required=True)
    parser.add_argument("--normal-client", required=True)
    parser.add_argument("--username", choices=("alice", "bob"), default="alice")
    parser.add_argument("--configure-lab-dns", action="store_true")
    args = parser.parse_args()
    try:print(json.dumps(stage(args), indent=2))
    except Exception as exc:
        reason = str(exc) if isinstance(exc, Refused) else type(exc).__name__
        print(json.dumps({"kind": "operator_stage_not_observation", "status": "refused", "reason": reason}))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
