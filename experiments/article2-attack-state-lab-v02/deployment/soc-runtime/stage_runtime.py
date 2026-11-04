"""Stage an explicit r07 inference release on the authorized SOC over pinned SSH.

This installs a separate venv and performs a deployment fixture check. It starts
no collector/listener, trains no model and copies no dataset or ground truth.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import stat

LAB = Path(__file__).resolve().parents[2]
FROZEN = Path("results/published/r07_review_20261104/independent_candidate")
MODEL_SHA256 = "a22e7400497ee8bff7ba4b5c634ea5fd7cacdb06dea8dcc28f0d7d2297a3a2f5"
MODULES = (
    "anomaly_model.py", "authz_context.py", "authorization_evidence.py", "behavior_features.py", "enterprise_applicability.py",
    "enterprise_context.py", "evaluator_runtime.py", "eve_telemetry_ingest.py", "q2_support.py", "r07_features.py", "r07_models.py",
    "sequence_model.py", "session_analysis.py", "source_trust.py", "state_estimator.py",
    "technique_classifier.py", "telemetry_adapter.py", "uncertainty.py")
CONFIGS = ("config/behavior_taxonomy_r07.json", "config/enterprise_profile_r07.json",
           "config/enterprise_profile_r07_v5_q2_support.json",
           "config/enterprise_profile_native_collection_v1.json")
Q2_HELPERS = ("deployment/corporate-services/capture_observations.py",
              "deployment/corporate-services/prepare_measured_windows.py")
REMOTE = "/opt/lab02/estimator"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def payload(lab=LAB):
    frozen = lab / FROZEN
    original = (frozen / "manifest.json").read_bytes()
    manifest = json.loads(original)
    model = (frozen / "models.joblib").read_bytes()
    if sha256(model) != MODEL_SHA256 or manifest.get("models_sha256") != MODEL_SHA256:
        raise ValueError("Frozen selected model checksum mismatch; no deployment attempted")
    files = {name: (lab / name).read_bytes().replace(b"\r\n", b"\n")
             for name in (*MODULES, *CONFIGS, *Q2_HELPERS, "requirements-lock.txt")}
    for name in ("verify_runtime.py", "install-runtime.sh"):
        files[name] = (Path(__file__).parent / name).read_bytes().replace(b"\r\n", b"\n")
    provenance = {key: manifest[key] for key in
                  ("protocol_id", "seed", "experiment_variant", "dataset_sha256", "models_sha256")}
    provenance.update(source_artifact=FROZEN.as_posix(),
                      original_manifest_sha256=sha256(original),
                      training_environment=manifest["environment"],
                      scope="Existing frozen synthetic-trained candidate; enterprise transferability unvalidated.",
                      selection_basis="Explicit deployment artifact path; no enterprise test or retuning.")
    files["models/models.joblib"] = model
    files["models/provenance.json"] = (json.dumps(provenance, indent=2) + "\n").encode()
    hashes = {name: sha256(data) for name, data in sorted(files.items())}
    release_id = "r07-" + sha256(json.dumps(hashes, sort_keys=True).encode())[:16]
    record = {"schema_version": 1, "release_id": release_id, "files_sha256": hashes,
              "model_sha256": MODEL_SHA256, "source_manifest_sha256": sha256(original),
              "dataset_copied": False, "ground_truth_copied": False,
              "public_listener_started": False, "source_text_encoding": "UTF-8 canonical LF"}
    files["runtime-manifest.json"] = (json.dumps(record, indent=2) + "\n").encode()
    return release_id, files, record


def run_python(client, script):
    _, out, err = client.exec_command("python3 -", timeout=30)
    out.channel.sendall(script.encode()); out.channel.shutdown_write()
    stdout = out.read().decode(); stderr = err.read().decode(); code = out.channel.recv_exit_status()
    if code:
        raise RuntimeError("SOC staging failed: " + stdout + stderr)
    return stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", default="lab02", choices=["lab02"])
    ap.add_argument("--key", required=True, type=Path)
    ap.add_argument("--known-hosts", required=True, type=Path)
    ap.add_argument("--manifest-out", required=True, type=Path)
    args = ap.parse_args()
    release_id, files, record = payload()
    import paramiko
    key = paramiko.Ed25519Key.from_private_key_file(str(args.key))
    client = paramiko.SSHClient(); client.load_host_keys(str(args.known_hosts))
    client.connect(args.host, username=args.user, pkey=key, look_for_keys=False,
                   allow_agent=False, timeout=10)
    init = r'''from pathlib import Path
import json,os,pwd
p=Path('/opt/lab02/estimator');profile='lab02-soc-r07-runtime-v1'
for item in (Path('/opt'),p.parent,p):
    if item.is_symlink():raise SystemExit('Managed path is a symlink')
if p.exists() and any(p.iterdir()) and not (p/'.managed-soc-runtime').is_file():
    raise SystemExit('Unexpected existing estimator directory; unchanged')
p.mkdir(parents=True,exist_ok=True)
marker=p/'.managed-soc-runtime'
if marker.is_symlink():raise SystemExit('Unexpected marker symlink')
if marker.exists() and marker.read_text().strip()!=profile:raise SystemExit('Different managed profile')
if not marker.exists():marker.write_text(profile)
user=pwd.getpwnam('lab02')
for item in (p,marker,p/'releases',p/'venvs',p/'logs'):
    if item.is_symlink():raise SystemExit('Unexpected managed child symlink')
    if item.suffix=='' and item.name!='.managed-soc-runtime':item.mkdir(exist_ok=True)
    os.chown(item,user.pw_uid,user.pw_gid)
    os.chmod(item,0o755 if item.is_dir() else 0o644)
'''
    # Privileged initialization is restricted to the fixed dedicated tree.
    _, out, err = client.exec_command("sudo -n python3 -", timeout=30)
    out.channel.sendall(init.encode()); out.channel.shutdown_write()
    stdout=out.read().decode();stderr=err.read().decode()
    if out.channel.recv_exit_status():raise RuntimeError(stdout+stderr)
    sftp = client.open_sftp(); directory = REMOTE + "/releases/" + release_id
    try:sftp.mkdir(directory)
    except OSError:
        if not sftp.stat(directory):raise
    if not stat.S_ISDIR(sftp.lstat(directory).st_mode) or sftp.normalize(directory)!=directory:
        raise RuntimeError("Unexpected release directory or symlink")
    for sub in ("config", "models", "deployment", "deployment/corporate-services"):
        try:sftp.mkdir(directory+"/"+sub)
        except OSError:pass
        path=directory+"/"+sub
        if not stat.S_ISDIR(sftp.lstat(path).st_mode) or sftp.normalize(path)!=path:
            raise RuntimeError("Unexpected release subdirectory or symlink")
    for name, data in files.items():
        destination = directory + "/" + name
        try:
            if not stat.S_ISREG(sftp.lstat(destination).st_mode):
                raise RuntimeError("Unexpected existing release file type: "+name)
            with sftp.open(destination, "r") as handle: existing = handle.read()
        except FileNotFoundError:existing = None
        if existing is not None:
            if existing != data:raise RuntimeError("Existing release differs; retained: "+name)
            continue
        with sftp.open(destination, "wx") as handle:handle.write(data)
        with sftp.open(destination, "r") as handle:
            if handle.read() != data:raise RuntimeError("Uploaded file verification failed: "+name)
    # Validate names, hashes and path containment on SOC before execution.
    run_python(client, "import pathlib,hashlib,json\np=pathlib.Path("+repr(directory)+")\n"
               "assert p.resolve()==p\nm=json.loads((p/'runtime-manifest.json').read_text())\n"
               "for name,sha in m['files_sha256'].items():\n"
               " f=p/name\n assert f.resolve()==f and f.is_file() and not f.is_symlink()\n"
               " assert hashlib.sha256(f.read_bytes()).hexdigest()==sha,name\n")
    log = REMOTE + "/logs/" + release_id + ".install.log"
    command = ("setsid -f bash " + shlex.quote(directory + "/install-runtime.sh") + " " +
               shlex.quote(release_id) + " >" + shlex.quote(log) + " 2>&1 </dev/null")
    _, out, err = client.exec_command(command, timeout=10)
    stdout=out.read().decode();stderr=err.read().decode()
    if out.channel.recv_exit_status():raise RuntimeError(stdout+stderr)
    record.update(host=args.host, user=args.user, remote_release=directory, install_log=log,
                  status="install_started_not_yet_verified")
    args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
    args.manifest_out.write_text(json.dumps(record, indent=2)+"\n", encoding="utf-8")
    print(json.dumps({key:record[key] for key in
                     ("status", "release_id", "model_sha256", "remote_release", "install_log")}, indent=2))
    client.close()


if __name__ == "__main__":
    main()
