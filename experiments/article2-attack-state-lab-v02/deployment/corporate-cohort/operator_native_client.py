"""Separate QA native wire client: closed staging and one fixed action only."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import secrets
import shlex
import shutil
import ssl
import subprocess

HERE = Path(__file__).resolve().parent
specification = importlib.util.spec_from_file_location("cohort_native_console_helpers", HERE / "operator_client.py")
console_helper = importlib.util.module_from_spec(specification);specification.loader.exec_module(console_helper)
Refused = console_helper.Refused
SOURCE = HERE.parent / "native-state-sensor"
PUBLIC_PINS = {"client.py": "1dca83bb02e620acfae11e4d55914a454991492be17a2706860f152eb8ede616",
    "contract.py": "b6ffbc4cfd5e7ee4e0e2cbca599c8cc5fb39731f149d059413c0b7603b381653",
    "service.py": "d8c1b1377c9bf086ecafc51559cc48019599b8db721df4d7b152cd2e091c3cef"}
CA_SHA = "290ca416f74e3d79907c98eb5515f25b385c457f5fcca8346dd821862d523aca"
QA = {"qa_tr", "qa_va", "qa_te"}
LEAF_FILES = {"ca.crt", "client.crt", "client.key"}
ACTIONS = {"inventory", "remote_inventory", "read_fixture"}
PUBLIC_ROOT = "/home/lab02/.local/lib/lab02-corporate-native-client"
PRIVATE_ROOT = "/home/lab02/.config/lab02-corporate-native"


def public_sources():
    result = {}
    for name, expected in PUBLIC_PINS.items():
        path = SOURCE / name
        if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:raise Refused("cohort_native_reviewed_public_source_required")
        raw = path.read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(raw).hexdigest() != expected:raise Refused("cohort_native_public_source_changed")
        result[name] = raw
    return result


def _openssl():
    executable = shutil.which("openssl")
    if executable:return executable
    candidate = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
    if candidate.is_file():return str(candidate)
    raise Refused("cohort_native_openssl_required")


def _public_key(arguments, raw):
    try:result = subprocess.run([_openssl(), *arguments], input=raw, capture_output=True, timeout=5)
    except Exception:raise Refused("cohort_native_certificate_key_encoding") from None
    if result.returncode or not result.stdout.startswith(b"-----BEGIN PUBLIC KEY-----"):
        raise Refused("cohort_native_certificate_key_encoding")
    return result.stdout.strip()


def validate_payload(payload, certificates):
    if (not isinstance(payload, dict) or set(payload) != {"public", "credentials"} or set(payload["public"]) != set(PUBLIC_PINS)
            or set(payload["credentials"]) != QA or not isinstance(certificates, dict) or set(certificates) != QA
            or len(set(certificates.values())) != 3 or any(not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{64}", v) for v in certificates.values())):
        raise Refused("cohort_native_exact_three_qa_public_inventory_required")
    def decode(value):
        if not isinstance(value, str) or len(value) > 65536:raise Refused("cohort_native_payload_size")
        try:raw = base64.b64decode(value, validate=True)
        except ValueError:raise Refused("cohort_native_payload_encoding") from None
        if not 0 < len(raw) <= 49152:raise Refused("cohort_native_payload_size")
        return raw
    public = {name: decode(value) for name, value in payload["public"].items()}
    if public != public_sources():raise Refused("cohort_native_unreviewed_public_source")
    leaves = {}
    for principal in sorted(QA):
        entry = payload["credentials"][principal]
        if not isinstance(entry, dict) or set(entry) != LEAF_FILES:raise Refused("cohort_native_qa_leaf_inventory")
        leaf = {name: decode(value) for name, value in entry.items()}
        if hashlib.sha256(leaf["ca.crt"]).hexdigest() != CA_SHA:raise Refused("cohort_native_ca_pin")
        try:
            der = ssl.PEM_cert_to_DER_cert(leaf["client.crt"].decode("ascii"))
            public_key = _public_key(["x509", "-pubkey", "-noout"], leaf["client.crt"])
            actual_key = _public_key(["pkey", "-pubout"], leaf["client.key"])
        except Exception:raise Refused("cohort_native_certificate_key_encoding") from None
        if hashlib.sha256(der).hexdigest() != certificates[principal] or actual_key != public_key:
            raise Refused("cohort_native_certificate_or_keypair_pin")
        leaves[principal] = leaf
    if sum(len(raw) for entry in [public, *leaves.values()] for raw in entry.values()) > 131072:
        raise Refused("cohort_native_payload_size")
    return public, leaves


INSTALL_PROGRAM = r'''import base64,hashlib,json,os,pathlib,pwd,ssl,stat
if os.geteuid()!=1000 or pwd.getpwuid(1000).pw_dir!='/home/lab02':raise SystemExit(1)
public=payload['public'];credentials=payload['credentials'];qa={'qa_tr','qa_va','qa_te'}
if set(payload)!={'public','credentials'}or set(public)!=set(source_pins)or set(credentials)!=qa or set(certificates)!=qa:raise SystemExit(2)
public={n:base64.b64decode(v,validate=True)for n,v in public.items()}
leaves={p:{n:base64.b64decode(v,validate=True)for n,v in row.items()}for p,row in credentials.items()}
if any(hashlib.sha256(raw).hexdigest()!=source_pins[n]for n,raw in public.items()):raise SystemExit(3)
for p,row in leaves.items():
 if set(row)!={'ca.crt','client.crt','client.key'}or hashlib.sha256(row['ca.crt']).hexdigest()!=ca_sha:raise SystemExit(4)
 if hashlib.sha256(ssl.PEM_cert_to_DER_cert(row['client.crt'].decode('ascii'))).hexdigest()!=certificates[p]:raise SystemExit(5)
home=pathlib.Path('/home/lab02');code=home/'.local/lib/lab02-corporate-native-client';private=home/'.config/lab02-corporate-native'
if any(p.exists()or p.is_symlink()for p in(code,private)):raise SystemExit(6)
targets={code/n:raw for n,raw in public.items()}
targets.update({private/p/n:raw for p,row in leaves.items()for n,raw in row.items()})
for path in targets:
 for parent in path.parents:
  if parent.exists()or parent.is_symlink():
   st=parent.lstat()
   if parent.is_symlink()or not stat.S_ISDIR(st.st_mode)or st.st_uid not in{0,1000}or st.st_mode&0o022:raise SystemExit(7)
folders=[home/'.local',home/'.local/lib',code,home/'.config',private,*[private/p for p in sorted(qa)]]
for path in folders:
 if not path.exists():path.mkdir(mode=0o700)
 st=path.lstat()
 if path.is_symlink()or st.st_uid!=1000 or st.st_mode&0o022 or path in{code,private,*[private/p for p in qa]}and st.st_mode&0o077:raise SystemExit(8)
for path,raw in targets.items():
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb')as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
for principal in sorted(qa):
 context=ssl.create_default_context(cafile=str(private/principal/'ca.crt'))
 context.load_cert_chain(str(private/principal/'client.crt'),str(private/principal/'client.key'))
print(json.dumps({'status':'cohort_native_client_staged_not_executed','node':6,'uid':1000,'source_sha256':source_pins,'native_client_certificate_sha256':certificates,'qa_leaf_count':3,'ssl_keypairs_verified':True,'private_payload_in_receipt':False}))
'''


def _stage(console, payload, certificates):
    validate_payload(payload, certificates)
    encoded = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
    if len(encoded) > 240000:raise Refused("cohort_native_payload_size")
    console._prepare_private_stdin()
    chunks = "\n".join(repr(encoded[i:i+512]) for i in range(0, len(encoded), 512))
    program = ("import base64,json\npayload=json.loads(base64.b64decode((\n" + chunks + "\n)))\nsource_pins=" + repr(PUBLIC_PINS)
               + "\ncertificates=" + repr(certificates) + "\nca_sha=" + repr(CA_SHA) + "\n" + INSTALL_PROGRAM)
    delimiter = "LAB02_NATIVE_COHORT_PRIVATE_STDIN_" + secrets.token_hex(16)
    result = console._fixed_frame("/usr/bin/python3 - <<'" + delimiter + "'\n" + program + "\n" + delimiter, restore_echo=True)
    expected = {"status": "cohort_native_client_staged_not_executed", "node": 6, "uid": 1000,
                "source_sha256": PUBLIC_PINS, "native_client_certificate_sha256": certificates, "qa_leaf_count": 3,
                "ssl_keypairs_verified": True, "private_payload_in_receipt": False}
    if result != expected:raise Refused("cohort_native_stage_receipt_invalid")
    return expected


def stage(args, payload, certificates, *, expected_process=None):
    validate_payload(payload, certificates)
    return console_helper._with_console(args, lambda console: _stage(console, payload, certificates), expected_process=expected_process)


def run_case(args, split, action, staging_receipt, *, expected_process=None):
    if split not in {"tr", "va", "te"} or action not in ACTIONS:raise Refused("cohort_native_one_fixed_split_action_required")
    certificates = staging_receipt.get("native_client_certificate_sha256", {}) if isinstance(staging_receipt, dict) else {}
    if (not isinstance(staging_receipt, dict) or staging_receipt.get("status") != "cohort_native_client_staged_not_executed"
            or staging_receipt.get("source_sha256") != PUBLIC_PINS or staging_receipt.get("ssl_keypairs_verified") is not True
            or staging_receipt.get("qa_leaf_count") != 3 or set(certificates) != QA
            or any(not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{64}", v) for v in certificates.values())):
        raise Refused("cohort_native_reviewed_stage_receipt_required")
    public_sources()
    credential_root = PRIVATE_ROOT + "/qa_" + split
    program = ("import hashlib,json,os,pathlib,runpy,ssl,stat,sys;root=pathlib.Path(" + repr(PUBLIC_ROOT) + ");creds=pathlib.Path(" + repr(credential_root) + "); "
        "pins=" + repr(PUBLIC_PINS) + ";files=[*[root/n for n in pins],*[creds/n for n in ('ca.crt','client.crt','client.key')]]; "
        "assert all(not p.is_symlink() and p.resolve()==p and p.is_file() and p.stat().st_uid==os.geteuid()==1000 and p.stat().st_nlink==1 and stat.S_IMODE(p.stat().st_mode)==0o600 for p in files); "
        "assert all(hashlib.sha256((root/n).read_bytes()).hexdigest()==h for n,h in pins.items()); "
        "assert hashlib.sha256((creds/'ca.crt').read_bytes()).hexdigest()==" + repr(CA_SHA) + "; "
        "assert hashlib.sha256(ssl.PEM_cert_to_DER_cert((creds/'client.crt').read_text())).hexdigest()==" + repr(certificates["qa_" + split]) + "; "
        "sys.path.insert(0,str(root));sys.argv=['client.py','--source-ip','10.10.20.10','--credentials',str(creds)," + repr(action) + "];runpy.run_path(str(root/'client.py'),run_name='__main__')")
    body = "/usr/bin/timeout --signal=TERM --kill-after=2 25s /usr/bin/python3 -B -c " + shlex.quote(program)
    if len(body.encode()) > 3200:raise Refused("cohort_native_public_tty_line_limit")
    def perform(console):
        result = console._fixed_frame(body)
        if (not isinstance(result, list) or len(result) != 2 or [row.get("operation") for row in result] != ["open_session", action]
                or any(row.get("native_evidence") is not False or row.get("response", {}).get("result") != "success" for row in result)):
            raise Refused("cohort_native_one_action_not_completed")
        return {"kind": "operator_control_not_observation", "status": "cohort_native_one_action_completed", "split": split,
                "action": action, "native_client_certificate_sha256": certificates["qa_" + split], "source_sha256": PUBLIC_PINS,
                "responses": result, "native_evidence": False, "private_payload_in_receipt": False}
    return console_helper._with_console(args, perform, expected_process=expected_process)
