"""Fixed two-guest case publication. Import never connects or changes policy.

All policy consumers are stopped across publication. This is a checked
transaction with explicit rollback, not a distributed atomic filesystem.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import re
import ssl
import sys
import uuid

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
if str(LAB) not in sys.path:sys.path.insert(0, str(LAB))
import authz_context

COLLECTOR_UPDATE_RECEIPT=HERE.parent/"corporate-services-v2/validation/api-collector-only-update-20261104.json"
COLLECTOR_UPDATE_RECEIPT_LF_SHA="06d9c491df021479c9c6c2bb37b1eff3fe130fae37c21f04f1218b60b3663e2d"
INITIAL_COLLECTOR_SHA="26125c0208dc876a0641b070631506ab159f0946e6ce9ec8423473046715e0a2"
POSIX_COLLECTOR_SHA="a2d33d5c84bbde664399f767d606538d0d4ceb30ebaa2603c7626aa9c582eb47"


def derive_policy(asset, transport, enrollment, qa_fp, service_fp):
    """Change exactly one fixed peer and the DMZ's own outgoing selection."""
    import copy
    if asset not in {"DMZ", "INTERNAL"} or transport.get("asset_id") != asset or enrollment.get("asset_id") != asset:
        raise ValueError("fixed native role required")
    if (not isinstance(transport.get("allowed_peers"), list) or len(transport["allowed_peers"]) != 1
            or set(transport["allowed_peers"][0]) != {"ip", "certificate_sha256"}
            or transport["allowed_peers"][0]["ip"] != ("10.10.20.10" if asset == "DMZ" else "10.10.10.10")):
        raise ValueError("exact existing one-peer transport required")
    new_transport, new_enrollment = copy.deepcopy(transport), copy.deepcopy(enrollment)
    new_transport["allowed_peers"] = [{"ip": "10.10.20.10" if asset == "DMZ" else "10.10.10.10",
                                       "certificate_sha256": qa_fp if asset == "DMZ" else service_fp}]
    new_enrollment["outgoing_credentials"] = [] if asset == "INTERNAL" else [{"peer_certificate_sha256": qa_fp,
        "certificate_sha256": service_fp, "certificate_path": "/etc/lab02-native-context-v2/tls/active.crt",
        "private_key_path": "/etc/lab02-native-context-v2/tls/active.key"}]
    if {k: v for k, v in new_transport.items() if k != "allowed_peers"} != {k: v for k, v in transport.items() if k != "allowed_peers"}:
        raise ValueError("native server address/UID/TLS paths must remain unchanged")
    return new_transport, new_enrollment


def validate_subjects(registry, split, qa_fp, service_fp):
    if split not in {"tr", "va", "te"}:raise ValueError("fixed split required")
    for fingerprint, principal, kind in ((qa_fp, "qa_"+split, "tester"), (service_fp, "dmz_svc_"+split, "service")):
        value = registry.subjects.get(("certificate_sha256", fingerprint))
        if value is None or value["principal_id"] != principal or value["principal_type"] != kind:
            raise ValueError("signed registry does not bind this exact QA/service pair")
    allowed = {"emp_"+split, "qa_"+split, "dmz_svc_"+split}
    if any(subject["principal_id"] not in allowed for subject in registry.subjects.values()):
        raise ValueError("registry includes another cohort identity")


def certificate_pin(raw):
    import hashlib, ssl
    if (not isinstance(raw, bytes) or not 0<len(raw)<=16384 or raw.count(b"-----BEGIN CERTIFICATE-----")!=1
            or raw.count(b"-----END CERTIFICATE-----")!=1 or b"PRIVATE KEY"in raw):raise ValueError("one public certificate only")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(raw.decode("ascii"))).hexdigest()


def legacy_custody(path):
    """Exact original installer contract: public CA differs from private config."""
    expected={"/etc/lab02-native/ca.crt":(0o644,0),"/etc/lab02-native/config.json":(0o640,62020)}
    if path not in expected:raise ValueError("unknown legacy policy input")
    return expected[path]


def _worker(p):
    """Root Linux worker, shipped as fixed source; payload is stdin only."""
    import base64, grp, hashlib, json, os, re, ssl, stat, subprocess, sys, uuid
    from pathlib import Path
    if set(p) != {"phase", "asset", "case_id", "split", "issuer_id", "public_key_sha256", "registry", "issuer_public",
                  "qa_certificate", "service_certificate", "dmz_private_key", "sources", "units", "initial_api_v1_stop"}:
        raise ValueError("closed case-policy payload required")
    asset, phase = p["asset"], p["phase"]
    if asset not in {"DMZ", "INTERNAL"} or phase not in {"prepare", "quiesce", "publish", "start", "restore", "resume", "verify"} or str(uuid.UUID(p["case_id"])) != p["case_id"]:
        raise ValueError("fixed role/phase/case required")
    if not isinstance(p["issuer_id"],str)or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",p["issuer_id"])or type(p["initial_api_v1_stop"])is not bool:raise ValueError("closed issuer/initial transition required")
    if os.geteuid() != 0 or Path("/etc/hostname").read_text().strip() != asset:raise ValueError("wrong policy target")
    if asset == "INTERNAL" and p["dmz_private_key"] is not None:raise ValueError("INTERNAL cannot receive DMZ private key")
    sha = lambda raw: hashlib.sha256(raw).hexdigest()
    def canonical(value):return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()+b"\n"
    def secure(path, mode=None, gid=None):
        path=Path(path);info=path.lstat()
        if path.resolve(strict=True)!=path or path.is_symlink() or info.st_uid!=0 or info.st_mode&0o022:raise ValueError("policy root custody invalid")
        for parent in path.parents:
            st=parent.lstat()
            if parent.is_symlink()or not stat.S_ISDIR(st.st_mode)or st.st_uid!=0 or st.st_mode&0o022:raise ValueError("policy ancestor invalid")
        if not stat.S_ISREG(info.st_mode)or info.st_nlink!=1 or info.st_size>131072:raise ValueError("policy source type/link/size invalid")
        if mode is not None and stat.S_IMODE(info.st_mode)!=mode or gid is not None and info.st_gid!=gid:raise ValueError("policy file mode/group invalid")
        return path.read_bytes(),info
    def command(argv, *, raw=None):
        result=subprocess.run(argv,input=raw,capture_output=True,timeout=15)
        if result.returncode:raise ValueError("fixed case-policy command failed")
        return result.stdout
    native_root=Path("/opt/lab02/native-state-sensor-v2")
    allowed_roots={str(native_root),"/opt/lab02/native-state-sensor"}|({"/opt/lab02-services-v2/release-v2"}if asset=="INTERNAL"else set())
    if set(p["sources"])!=allowed_roots:raise ValueError("fixed source inventory roots required")
    for root,names in p["sources"].items():
        root=Path(root)
        if str(root)!="/opt/lab02/native-state-sensor" and {x.name for x in root.iterdir()}!=set(names):raise ValueError("unexpected public source extras")
        for name,pin in names.items():
            if not re.fullmatch(r"[A-Za-z0-9_]+\.py",name)or not re.fullmatch(r"[a-f0-9]{64}",pin)or sha(secure(root/name,0o644,0)[0])!=pin:raise ValueError("reviewed source changed")
    unit_names={"lab02-data-agent-v2.service"}|({"lab02-api-v2.service"}if asset=="INTERNAL"else set())
    if set(p["units"])!=unit_names:raise ValueError("fixed reviewed unit inventory required")
    for unit,pin in p["units"].items():
        if sha(secure(Path("/etc/systemd/system")/unit,0o644,0)[0])!=pin:raise ValueError("reviewed unit changed")
    sys.path.insert(0,str(native_root));import authz_context,native_v2_contract
    context=Path("/etc/lab02-native-context-v2");api=Path("/etc/lab02-api-v2")
    for directory,gid in [(context,62020)]+([(context/"tls",62020)]if asset=="DMZ"else[(api,grp.getgrnam("lab02api").gr_gid)]):
        info=directory.lstat()
        if directory.resolve()!=directory or directory.is_symlink()or not stat.S_ISDIR(info.st_mode)or info.st_uid!=0 or info.st_gid!=gid or stat.S_IMODE(info.st_mode)!=0o750:raise ValueError("policy directory custody changed")
    expected={"enrollment.json","native-transport.json","signed-registry.json","issuer.pub"}|({"tls"}if asset=="DMZ"else set())
    if {x.name for x in context.iterdir()}!=expected or asset=="DMZ"and{x.name for x in(context/"tls").iterdir()}!={"active.crt","active.key"}:raise ValueError("native context inventory changed")
    if asset=="INTERNAL"and{x.name for x in api.iterdir()}!={"registry.json","issuer.pub","case.env"}:raise ValueError("API context inventory changed")
    raw=base64.b64decode(p["registry"],validate=True);pub=base64.b64decode(p["issuer_public"],validate=True)
    registry=authz_context.verify_registry(raw,pub,expected_issuer=p["issuer_id"],expected_public_key_sha256=p["public_key_sha256"])
    if secure(context/"issuer.pub",0o640,62020)[0]!=pub:raise ValueError("native issuer cannot change per case")
    if asset=="INTERNAL"and secure(api/"issuer.pub",0o640,grp.getgrnam("lab02api").gr_gid)[0]!=pub:raise ValueError("API issuer cannot change per case")
    qa=base64.b64decode(p["qa_certificate"],validate=True);svc=base64.b64decode(p["service_certificate"],validate=True)
    qa_fp=certificate_pin(qa);svc_fp=certificate_pin(svc)
    validate_subjects(registry,p["split"],qa_fp,svc_fp)
    if sha(secure("/etc/lab02-native/ca.crt",*legacy_custody("/etc/lab02-native/ca.crt"))[0])!="290ca416f74e3d79907c98eb5515f25b385c457f5fcca8346dd821862d523aca":raise ValueError("existing public CA changed")
    for cert in(qa,svc):command(["/usr/bin/openssl","verify","-CAfile","/etc/lab02-native/ca.crt","-purpose","sslclient","/dev/stdin"],raw=cert)
    transport=json.loads(secure(context/"native-transport.json",0o640,62020)[0]);enrollment=json.loads(secure(context/"enrollment.json",0o640,62020)[0])
    base=native_v2_contract.load_base("contract.py",runtime=True);base.validate_config(transport);native_v2_contract.validate_enrollment(enrollment)
    legacy=json.loads(secure("/etc/lab02-native/config.json",*legacy_custody("/etc/lab02-native/config.json"))[0]);base.validate_config(legacy)
    if {k:v for k,v in transport.items()if k!="allowed_peers"}!={k:v for k,v in legacy.items()if k!="allowed_peers"}:raise ValueError("native legacy server paths/identity drift")
    if transport.get("uid")!=62020 or enrollment["issuer_id"]!=p["issuer_id"]or enrollment["public_key_sha256"]!=p["public_key_sha256"]:raise ValueError("native identity/issuer changed")
    new_transport,new_enrollment=derive_policy(asset,transport,enrollment,qa_fp,svc_fp)
    base.validate_config(new_transport);native_v2_contract.validate_enrollment(new_enrollment)
    split_change=new_transport!=transport or new_enrollment!=enrollment
    private=None
    if asset=="DMZ"and split_change:
        if p["dmz_private_key"] is None:raise ValueError("new split requires only DMZ own service key")
        private=base64.b64decode(p["dmz_private_key"],validate=True)
        if not 0<len(private)<=16384 or command(["/usr/bin/openssl","pkey","-passin","pass:","-pubout"],raw=private)!=command(["/usr/bin/openssl","x509","-pubkey","-noout"],raw=svc):raise ValueError("new own service keypair mismatch")
    backup=Path("/root/lab02-case-policy-"+p["case_id"]+"-"+asset.lower())
    paths={"native-registry":context/"signed-registry.json","native-transport":context/"native-transport.json","native-enrollment":context/"enrollment.json"}
    if asset=="DMZ":paths.update({"active.crt":context/"tls/active.crt","active.key":context/"tls/active.key"})
    else:paths.update({"api-registry":api/"registry.json","api-case.env":api/"case.env"})
    units=sorted(unit_names);protected=["ssh.service","systemd-networkd.service","auditd.service","lab02-guest-boundary-verify.service"]+(["apache2.service"]if asset=="DMZ"else["lab02-ldap.service","lab02-db.service","lab02-dns.service"])
    def unit_state(name):
        output=command(["/usr/bin/systemctl","show",name,"--property=ActiveState,SubState,MainPID,InvocationID,TasksCurrent,UnitFileState","--no-pager"])
        return dict(line.split("=",1)for line in output.decode().splitlines()if"="in line)
    def idle(name):
        state=unit_state(name)
        if state["ActiveState"]=="active"and(state["SubState"]!="running"or state["TasksCurrent"]!="1"):raise ValueError("active request/worker prevents case publication")
        if state["ActiveState"]not in{"active","inactive"}:raise ValueError("unit is transitioning or failed")
        if state["ActiveState"]=="active":
            process=Path("/proc")/state["MainPID"];sockets=set()
            for fd in(process/"fd").iterdir():
                try:value=os.readlink(fd)
                except FileNotFoundError:continue
                if value.startswith("socket:["):sockets.add(value[8:-1])
            for family in("tcp","tcp6"):
                for line in(process/"net"/family).read_text().splitlines()[1:]:
                    row=line.split()
                    if row[3]=="01"and row[9]in sockets:raise ValueError("active owned connection prevents case publication")
        return state
    def protected_state(name):return{k:v for k,v in unit_state(name).items()if k!="TasksCurrent"}
    def atomic(path,content,gid,mode):
        secure(path,mode,gid);temporary=path.with_name(".lab02-case-"+p["case_id"]+"-"+path.name)
        fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb")as stream:stream.write(content);stream.flush();os.fsync(stream.fileno())
        os.chown(temporary,0,gid);os.chmod(temporary,mode);os.replace(temporary,path)
        directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
        if secure(path,mode,gid)[0]!=content:raise ValueError("atomic policy verification failed")
    if phase=="prepare":
        if backup.exists()or backup.is_symlink():raise ValueError("case backup already exists")
        states={name:idle(name)for name in units}
        if any(state["UnitFileState"]!="disabled"for state in states.values()):raise ValueError("V2 units must remain disabled")
        old_native=unit_state("lab02-data-agent.service")
        if old_native["ActiveState"]!="inactive":raise ValueError("native V1 must already be safely stopped")
        if asset=="INTERNAL":
            states["lab02-api.service"]=idle("lab02-api.service")
            if states["lab02-api.service"]["ActiveState"]=="active"and not p["initial_api_v1_stop"]:raise ValueError("initial API V1 stop requires explicit scope")
        backup.mkdir(mode=0o700)
        original={}
        for name,path in paths.items():
            data,info=secure(path,0o640,62020 if name.startswith("native")or asset=="DMZ"else grp.getgrnam("lab02api").gr_gid)
            fd=os.open(backup/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb")as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
            original[name]={"path":str(path),"sha256":sha(data),"gid":info.st_gid,"mode":stat.S_IMODE(info.st_mode)}
        metadata={"case_id":p["case_id"],"asset":asset,"files":original,"units":states,"protected":{name:protected_state(name)for name in protected}}
        (backup/"manifest.json").write_bytes(canonical(metadata));(backup/"manifest.json").chmod(0o600)
        return {"phase":"prepared_no_services_stopped","asset":asset,"backup":str(backup),"split_change":split_change,"registry_sha256":registry.registry_sha256}
    backup_info=backup.lstat()
    if backup.resolve()!=backup or backup.is_symlink()or not stat.S_ISDIR(backup_info.st_mode)or backup_info.st_uid!=0 or backup_info.st_gid!=0 or stat.S_IMODE(backup_info.st_mode)!=0o700:raise ValueError("private case backup directory custody changed")
    metadata=json.loads(secure(backup/"manifest.json",0o600,0)[0])
    if (set(metadata)!={"case_id","asset","files","units","protected"}or metadata["case_id"]!=p["case_id"]or metadata["asset"]!=asset
            or set(metadata["files"])!=set(paths)or set(metadata["units"])!=set(units)|({"lab02-api.service"}if asset=="INTERNAL"else set())
            or set(metadata["protected"])!=set(protected)or{x.name for x in backup.iterdir()}!=set(paths)|{"manifest.json"}):raise ValueError("backup inventory changed")
    for name,entry in metadata["files"].items():
        expected_gid=62020 if name.startswith("native")or asset=="DMZ"else grp.getgrnam("lab02api").gr_gid
        if set(entry)!={"path","sha256","gid","mode"}or entry["gid"]!=expected_gid or entry["mode"]!=0o640 or entry["path"]!=str(paths[name])or sha(secure(backup/name,0o600,0)[0])!=entry["sha256"]:raise ValueError("backup custody changed")
    if phase=="quiesce":
        for name in units:
            state=idle(name)
            if state["ActiveState"]=="active":command(["/usr/bin/systemctl","stop",name])
        if asset=="INTERNAL"and p["initial_api_v1_stop"]and idle("lab02-api.service")["ActiveState"]=="active":command(["/usr/bin/systemctl","stop","lab02-api.service"])
    if phase=="quiesce":
        if any(unit_state(name)["ActiveState"]!="inactive"for name in units):raise ValueError("listener did not stop before publication")
        return {"phase":"all_role_listeners_stopped_before_publication","asset":asset,"backup":str(backup)}
    if phase=="restore":
        if any(unit_state(name)["ActiveState"]!="inactive"for name in units):raise ValueError("all role listeners must be stopped before restoration")
        for name,entry in metadata["files"].items():atomic(paths[name],secure(backup/name,0o600,0)[0],entry["gid"],entry["mode"])
        return {"phase":"prior_policy_bytes_restored_listeners_stopped","asset":asset,"backup":str(backup)}
    if phase=="resume":
        for name,state in metadata["units"].items():
            if state["ActiveState"]=="active":command(["/usr/bin/systemctl","start",name])
        for name,prior in metadata["protected"].items():
            if protected_state(name)!=prior:raise ValueError("protected unit changed during rollback")
        if any(unit_state(name)["ActiveState"]!=state["ActiveState"]for name,state in metadata["units"].items()):raise ValueError("prior unit activity not restored")
        return {"phase":"prior_unit_activity_restored_and_verified","asset":asset,"backup":str(backup)}
    if phase=="publish":
        if any(unit_state(name)["ActiveState"]!="inactive"for name in units):raise ValueError("all role listeners must be stopped before publication")
        for name,entry in metadata["files"].items():
            if sha(secure(paths[name],entry["mode"],entry["gid"])[0])!=entry["sha256"]:raise ValueError("policy drift after prepare")
        contents={"native-registry":raw}
        if split_change:contents.update({"native-transport":canonical(new_transport),"native-enrollment":canonical(new_enrollment)})
        if asset=="DMZ"and split_change:contents.update({"active.crt":svc,"active.key":private})
        if asset=="INTERNAL":
            if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",p["issuer_id"]):raise ValueError("unsafe issuer environment")
            env=("LAB02_CASE_ID="+p["case_id"]+"\nLAB02_REGISTRY_ISSUER="+p["issuer_id"]+"\nLAB02_PUBLIC_KEY_SHA256="+p["public_key_sha256"]+"\n").encode()
            contents.update({"api-registry":raw,"api-case.env":env})
        for name,data in contents.items():
            entry=metadata["files"][name];atomic(paths[name],data,entry["gid"],entry["mode"])
        if asset=="DMZ":
            tls=ssl.create_default_context(cafile="/etc/lab02-native/ca.crt");tls.load_cert_chain(str(context/"tls/active.crt"),str(context/"tls/active.key"))
        return {"phase":"policy_published_listeners_stopped","asset":asset,"backup":str(backup),"registry_sha256":registry.registry_sha256,"split_change":split_change}
    if phase=="start":
        for name in units:command(["/usr/bin/systemctl","start",name])
    for name in units:
        state=idle(name)
        if state["ActiveState"]!="active"or state["UnitFileState"]!="disabled":raise ValueError("V2 service not active/disabled after case publication")
    for name,prior in metadata["protected"].items():
        if protected_state(name)!=prior:raise ValueError("unrelated service identity changed")
    if authz_context.load_registry(context/"signed-registry.json",context/"issuer.pub",expected_issuer=p["issuer_id"],expected_public_key_sha256=p["public_key_sha256"]).registry_sha256!=registry.registry_sha256:raise ValueError("native case registry differs")
    if asset=="INTERNAL"and authz_context.load_registry(api/"registry.json",api/"issuer.pub",expected_issuer=p["issuer_id"],expected_public_key_sha256=p["public_key_sha256"]).registry_sha256!=registry.registry_sha256:raise ValueError("API case registry differs")
    return {"phase":"case_policy_active_disabled_verified","asset":asset,"case_id":p["case_id"],"registry_sha256":registry.registry_sha256,"services":{name:unit_state(name)for name in units},"backup":str(backup)}


def worker_source():
    return "import json,sys\n"+inspect.getsource(derive_policy)+"\n"+inspect.getsource(validate_subjects)+"\n"+inspect.getsource(certificate_pin)+"\n"+inspect.getsource(legacy_custody)+"\n"+inspect.getsource(_worker)+"\nprint(json.dumps(_worker(json.load(sys.stdin))))\n"


def approved_v1_live_pins(*, install_path=None, service_path=None):
    """Use independently pinned deployment history, never offline mapper HEAD."""
    path=HERE.parent/"native-state-sensor/native_pilot_operator.py"
    spec=importlib.util.spec_from_file_location("case_policy_native_live_history",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    options={}
    if install_path is not None:options["install_path"]=install_path
    if service_path is not None:options["service_path"]=service_path
    matrix,history=module.approved_live_source_matrix(**options)
    return {name:matrix[name]for name in("contract.py","service.py","evidence.py")},history


def validate_live_native_files(observed):
    expected,_=approved_v1_live_pins()
    if observed!=expected:raise ValueError("unknown or differently staged V1 runtime source")
    return expected


def approved_collector_update(initial_producer_pins, *, receipt_path=COLLECTOR_UPDATE_RECEIPT):
    raw=Path(receipt_path).read_bytes()
    if hashlib.sha256(raw.replace(b"\r\n",b"\n")).hexdigest()!=COLLECTOR_UPDATE_RECEIPT_LF_SHA:raise ValueError("unreviewed collector-only update receipt")
    receipt=json.loads(raw);native=receipt.get("native",{})
    if (receipt.get("kind")!="api_v2_collector_only_posix_version_update"or native.get("status")!="collector_only_atomic_update_verified"
            or native.get("old_collector_sha256")!=INITIAL_COLLECTOR_SHA or native.get("new_collector_sha256")!=POSIX_COLLECTOR_SHA
            or native.get("producer_sources_before")!=initial_producer_pins or native.get("producer_sources_after")!=initial_producer_pins
            or native.get("producer_journal_registry_env_unchanged")is not True or native.get("service_actions")is not False
            or receipt.get("producer_metadata_or_bodies_rewritten")is not False
            or receipt.get("old_source_pins")!={"capture_source_sha256":INITIAL_COLLECTOR_SHA,"producer_sources":initial_producer_pins}
            or receipt.get("new_source_pins")!={"capture_source_sha256":POSIX_COLLECTOR_SHA,"producer_sources":initial_producer_pins}):
        raise ValueError("collector update changes unknown source or producer")
    return POSIX_COLLECTOR_SHA


def source_pins():
    native=json.loads((HERE.parent/"native-state-sensor-v2/validation/native-v2-public-source-stage-20261104T192528Z.json").read_bytes())
    api=json.loads((HERE.parent/"corporate-services-v2/validation/api-v2-source-stage-20261104T191529Z.json").read_bytes())["native"]
    base,_=approved_v1_live_pins()
    validate_live_native_files(base)
    common={"/opt/lab02/native-state-sensor-v2":native["module_sha256"],"/opt/lab02/native-state-sensor":base}
    api_files={name.split("/",1)[1]:entry["sha256"]for name,entry in api["files"].items()if name.startswith("release-v2/")}
    if api_files["capture_observations_v2.py"]!=INITIAL_COLLECTOR_SHA:raise ValueError("original collector stage differs")
    api_files["capture_observations_v2.py"]=approved_collector_update(api["imports"]["source_sha256"])
    internal={**common,"/opt/lab02-services-v2/release-v2":api_files}
    return {"DMZ":common,"INTERNAL":internal},{"DMZ":{"lab02-data-agent-v2.service":native["unit_sha256"]},"INTERNAL":{"lab02-data-agent-v2.service":native["unit_sha256"],"lab02-api-v2.service":api["files"]["units/lab02-api-v2.service"]["sha256"]}}


def _helpers():
    directory=HERE.parent/"native-state-sensor";sys.path.insert(0,str(directory))
    try:
        spec=importlib.util.spec_from_file_location("case_policy_pinned_ssh",directory/"operator_prepare_install.py")
        helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
    finally:sys.path.remove(str(directory))
    return helper


def switch_case(registry_bytes, case_uuid, split, issuer_id, issuer_public_key, public_key_sha256,
                qa_certificate, service_certificate, *, dmz_service_private_key=None, initial_api_v1_stop=False):
    """Explicitly invoked operator transaction; never accepts caller targets/paths."""
    if (str(uuid.UUID(case_uuid))!=case_uuid or split not in{"tr","va","te"}or type(initial_api_v1_stop)is not bool
            or not isinstance(issuer_id,str)or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",issuer_id)):raise ValueError("fixed case/split/issuer required")
    registry=authz_context.verify_registry(registry_bytes,issuer_public_key,expected_issuer=issuer_id,expected_public_key_sha256=public_key_sha256)
    qa_fp=certificate_pin(qa_certificate);svc_fp=certificate_pin(service_certificate)
    validate_subjects(registry,split,qa_fp,svc_fp)
    helper=_helpers()
    sources,units=source_pins();encoded=lambda raw:base64.b64encode(raw).decode()
    common={"case_id":case_uuid,"split":split,"issuer_id":issuer_id,"public_key_sha256":public_key_sha256,"registry":encoded(registry_bytes),
        "issuer_public":encoded(issuer_public_key),"qa_certificate":encoded(qa_certificate),"service_certificate":encoded(service_certificate),"initial_api_v1_stop":initial_api_v1_stop}
    _,live_history=approved_v1_live_pins()
    offline_evidence=hashlib.sha256((HERE.parent/"native-state-sensor/evidence.py").read_bytes().replace(b"\r\n",b"\n")).hexdigest()
    ssh=helper.ssh_client(helper.GUEST_PINS);guests={};channels=[];prepared=[];publication_started=False;report={"case_id":case_uuid,"registry_sha256":registry.registry_sha256,"roles":{},"success":False,
        "v1_live_source_history":live_history,"offline_mapper_evidence_sha256":offline_evidence,"offline_mapper_copied_to_guests":False}
    try:
        ssh.connect("192.168.125.20",username="lab02",key_filename=str(helper.KEY),allow_agent=False,look_for_keys=False,timeout=10,auth_timeout=10,banner_timeout=10)
        for asset,ip in(("DMZ","10.10.40.4"),("INTERNAL","10.10.40.5")):
            channel=ssh.get_transport().open_channel("direct-tcpip",(ip,22),("192.168.125.1",0),timeout=10);channels.append(channel)
            guest=helper.ssh_client(helper.GUEST_PINS);guests[asset]=guest;guest.connect(ip,username="lab02",key_filename=str(helper.KEY),sock=channel,allow_agent=False,look_for_keys=False,timeout=10,auth_timeout=10,banner_timeout=10)
        def phase(asset,name):
            payload={**common,"asset":asset,"phase":name,"sources":sources[asset],"units":units[asset],
                "dmz_private_key":encoded(dmz_service_private_key)if asset=="DMZ"and dmz_service_private_key is not None else None}
            return helper.execute(guests[asset],["sudo","-n","/usr/bin/python3","-B","-c",worker_source()],source=json.dumps(payload),timeout=50)
        for asset in("DMZ","INTERNAL"):
            report["roles"][asset]={"prepare":phase(asset,"prepare")};prepared.append(asset)
        publication_started=True
        for asset in("DMZ","INTERNAL"):report["roles"][asset]["quiesce"]=phase(asset,"quiesce")
        for asset in("DMZ","INTERNAL"):report["roles"][asset]["publish"]=phase(asset,"publish")
        for asset in("INTERNAL","DMZ"):report["roles"][asset]["start"]=phase(asset,"start")
        for asset in("DMZ","INTERNAL"):report["roles"][asset]["verify"]=phase(asset,"verify")
        report["success"]=True;report["status"]="case_policy_published_active_disabled"
    except Exception:
        report["status"]="case_publication_failed"
        if not publication_started:
            report["rollback_status"]="preflight_failed_no_services_stopped_backups_preserved"
        else:
            recoverable=True
            for recovery_phase in("quiesce","restore","resume"):
                if not recoverable:break
                for asset in reversed(prepared):
                    try:report["roles"][asset]["rollback_"+recovery_phase]=phase(asset,recovery_phase)
                    except Exception:
                        report["roles"][asset]["rollback_"+recovery_phase]={"phase":"rollback_failed_preserve_backup_no_success"};recoverable=False
            report["rollback_status"]="prior_bytes_and_unit_activity_verified"if recoverable else"rollback_incomplete_preserve_backups_no_success"
    finally:
        for guest in guests.values():guest.close()
        for channel in channels:channel.close()
        ssh.close()
    return report
