"""New read-only root capture and durable acquisition series for native V3.

No installation, key creation, service control or activity generation occurs.
The operator enrolls the audit inode/start offset before a new bounded run.
Local root/SSH and the external inventory reservation are an explicit TCB;
these records are not cryptographic remote attestation of a compromised host.
"""
from __future__ import annotations

import base64
import inspect
import os
from pathlib import Path
import time

import contract_v3 as c
import producer_v3 as p

KERNEL_PROOF_CONTRACT = "required-positive-records-no-group-completeness-v3a"
KIND = "root_native_delegated_positive_capture_v3a"
RECEIPT_KIND = "root_native_delegated_positive_first_acquisition_v3a"
SERIES_KIND = "durable_root_native_delegated_positive_series_v3a"
AUDIT_KEY = "lab02_native_v3_uid"
MAX_FILE = 8 * 1024 * 1024
MAX_REPLY = 24 * 1024 * 1024


def _write_new(path, raw):
    flags = os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0)
    fd = os.open(path,flags,0o600)
    with os.fdopen(fd,"wb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())


def _sync(path):
    if os.name == "posix":
        fd = os.open(path,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)


def source_pins():
    here = Path(__file__).resolve().parent
    return {name:c.sha((here/name).read_bytes()) for name in
        ("contract_v3.py","native_service_v3.py","producer_v3.py","capture_v3.py","evidence_v3.py",c.UNIT,"lab02-native-capture-v3.service")}


def root_snapshot(query):
    """Fixed Linux reader; only the explicitly new source/unit/audit key.

    query is the separately root-enrolled source baseline, never an event,
    role, caller identity or activity instruction. A cumulative prefix lets
    later polls complete earlier Journal/kernel prerequisites without retiming.
    """
    import json,stat,subprocess
    if os.name != "posix" or os.geteuid() != 0:raise ValueError("actual Linux root reader required")
    required = {"asset_id","boot_id","producer_id","context_enrollment_raw_sha256","source_sha256",
                "audit_device","audit_inode","audit_start_offset","source_start_epoch","python_executable_sha256"}
    if (not isinstance(query,dict) or set(query)!=required or query["asset_id"] not in c.ASSETS
            or query["source_sha256"]!=source_pins()):raise ValueError("new independently enrolled capture baseline required")
    # Logical asset attribution is independently enrolled with the source
    # boot/context/transport and pinned SSH host; it is not a Linux hostname.
    boot = c.process_identity()["boot_id"]
    if boot!=query["boot_id"]:raise ValueError("actual enrolled source boot required")
    custody={}
    def read(name,path,*,secret=False,maximum=131072):
        path=Path(path);before=path.lstat();raw=c.trusted_file(path,secret=secret,maximum=maximum);after=path.lstat()
        if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError("protected source changed during read")
        custody[name]={"path":str(path),"uid":before.st_uid,"gid":before.st_gid,"mode":stat.S_IMODE(before.st_mode),
            "device":before.st_dev,"inode":before.st_ino,"nlink":before.st_nlink,"bytes":len(raw),"sha256":c.sha(raw)}
        return raw
    source_before={name:read(name,c.CODE/name) for name in query["source_sha256"] if name not in {c.UNIT,"lab02-native-capture-v3.service"}}
    for name in (c.UNIT,"lab02-native-capture-v3.service"):
        source_before[name]=read(name,Path("/etc/systemd/system")/name)
    if {name:c.sha(raw) for name,raw in source_before.items()}!=query["source_sha256"]:raise ValueError("actual new source code/unit changed")
    authz_raw=read("authz_context.py",Path("/opt/lab02/authz_context.py"))
    if c.sha(authz_raw)!=p.AUTHZ_SHA:raise ValueError("authorization dependency changed")
    context_raw=read("context-enrollment.json",p.CONFIG)
    if c.sha(context_raw)!=query["context_enrollment_raw_sha256"]:raise ValueError("actual context not independently enrolled")
    context=p.validate_enrollment(c.strict_json(context_raw))
    if context["asset_id"]!=query["asset_id"] or context["producer_id"]!=query["producer_id"] or context["source_boot_id"]!=boot:
        raise ValueError("actual source epoch differs")
    transport_raw=read("native-transport.json",c.CONFIG);transport=c.validate_config(c.strict_json(transport_raw))
    if context["transport_sha256"]!=c.sha(transport_raw) or transport["asset_id"]!=query["asset_id"]:raise ValueError("transport source differs")
    protected={"context-enrollment.json":context_raw,"native-transport.json":transport_raw,
        "signed-registry.json":read("signed-registry.json",p.REGISTRY),"issuer.pub":read("issuer.pub",p.PUBLIC_KEY,maximum=16384)}
    registry=p.authz_module().verify_registry(protected["signed-registry.json"],protected["issuer.pub"],expected_issuer=context["issuer_id"],expected_public_key_sha256=context["public_key_sha256"])
    outgoing=[]
    for index,item in enumerate(context["outgoing_credentials"]):
        name="outgoing-cert-%02d.pem"%index;raw=read(name,item["certificate_path"],maximum=16384)
        if c.outgoing_public_pin(item)!=item["certificate_sha256"]:raise ValueError("actual outgoing mapping differs")
        protected[name]=raw;outgoing.append({"peer_certificate_sha256":item["peer_certificate_sha256"],"certificate_sha256":item["certificate_sha256"],"artifact":name})
    fixture=read("fixture",c.FIXTURE,maximum=c.MAX_FIXTURE)
    if c.sha(fixture)!=transport["fixture_sha256"] or custody["fixture"]["mode"]&0o222:raise ValueError("fixed immutable fixture differs")
    def unit():
        result=subprocess.run(["/usr/bin/systemctl","show",c.UNIT,"--no-pager","--property=MainPID,InvocationID,User,ActiveState,SubState"],check=True,capture_output=True,timeout=5)
        if len(result.stdout)>8192:raise ValueError("bounded unit identity required")
        return dict(line.split("=",1) for line in result.stdout.decode().splitlines() if "=" in line)
    state=unit();pid=int(state.get("MainPID","0"));proc=Path("/proc")/str(pid)
    if state.get("ActiveState")!="active" or state.get("SubState")!="running" or state.get("User")!="lab02data" or pid<=0:
        raise ValueError("actual running V3 listener required")
    argv=(proc/"cmdline").read_bytes();expected=["/usr/bin/python3","-B",str(c.CODE/"native_service_v3.py"),"serve"]
    if [x.decode() for x in argv.split(b"\0") if x]!=expected:raise ValueError("new V3 listener argv required")
    identity=c.process_identity(pid=pid)
    if (proc.stat().st_uid!=transport["uid"] or str((proc/"exe").resolve())!=transport["python_executable"]
            or str((proc/"cwd").resolve())!=str(c.CODE) or (proc/"root").resolve()!=Path("/")
            or (proc/"ns/net").stat().st_ino!=Path("/proc/1/ns/net").stat().st_ino
            or "/system.slice/"+c.UNIT not in (proc/"cgroup").read_text()):raise ValueError("actual V3 listener process/namespace differs")
    binding={**identity,"uid":transport["uid"],"python_executable":transport["python_executable"],"argv":expected,"invocation_id":state["InvocationID"]}
    executable=read("python_executable",transport["python_executable"],maximum=64*1024*1024)
    if c.sha(executable)!=query["python_executable_sha256"]:raise ValueError("independently enrolled actual executable differs")
    def audit_status():
        result=subprocess.run(["/usr/sbin/auditctl","-s"],check=True,capture_output=True,timeout=5)
        value=dict(line.split(None,1) for line in result.stdout.decode().splitlines() if len(line.split(None,1))==2)
        if value.get("enabled")!="1" or value.get("lost")!="0" or value.get("backlog")!="0" or int(value.get("pid","0"))<=0:
            raise ValueError("native V3 audit must be active and lossless")
        return value
    before_status=audit_status();audit_path=Path("/var/log/audit/audit.log")
    def audit_custody(info):
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or info.st_mode&0o022):
            raise ValueError("actual audit source custody differs")
        return {"path":str(audit_path),"uid":info.st_uid,"gid":info.st_gid,"mode":stat.S_IMODE(info.st_mode),
            "device":info.st_dev,"inode":info.st_ino,"nlink":info.st_nlink,"size":info.st_size,"file_type":"regular"}
    if audit_path.is_symlink() or audit_path.resolve(strict=True)!=audit_path:raise ValueError("canonical audit source path required")
    for parent in audit_path.parents:
        info=parent.lstat()
        if parent.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError("protected actual audit source ancestors required")
    before_path=audit_path.lstat();audit_custody(before_path)
    descriptor=os.open(audit_path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(descriptor);offset=query["audit_start_offset"]
        audit_before_custody=audit_custody(before)
        if (before.st_dev,before.st_ino)!=(before_path.st_dev,before_path.st_ino):raise ValueError("audit path/FD changed on open")
        if (before.st_dev,before.st_ino)!=(query["audit_device"],query["audit_inode"]) or type(offset)is not int or not 0<=offset<=before.st_size or before.st_size-offset>MAX_FILE:
            raise ValueError("audit source rotated/truncated or capacity exceeded")
        if offset and os.pread(descriptor,1,offset-1)!=b"\n":
            raise ValueError("independently enrolled audit baseline must begin at an actual line boundary")
        started,started_mono=time.time(),time.monotonic_ns()
        if not 0<=started-query["source_start_epoch"]<=120:raise ValueError("bounded new native capture epoch required")
        audit=os.pread(descriptor,before.st_size-offset,offset)
        if len(audit)!=before.st_size-offset:raise ValueError("audit prefix read incomplete")
        # A partial line is retained but unavailable until newline-terminated;
        # no whole audit-event closure is inferred from this disk prefix.
        journal=subprocess.run(["/usr/bin/journalctl","--unit",c.UNIT,"--identifier",c.IDENTIFIER,"--output=json","--all","--no-pager",f"--since=@{query['source_start_epoch']:.6f}"],check=True,capture_output=True,timeout=5).stdout
        if len(journal)>MAX_FILE:raise ValueError("native Journal prefix capacity")
        ended,ended_mono=time.time(),time.monotonic_ns();after=os.fstat(descriptor)
        audit_after_custody=audit_custody(after);final_path=audit_path.lstat();audit_custody(final_path)
        if ((after.st_dev,after.st_ino,after.st_uid,after.st_gid,stat.S_IMODE(after.st_mode),after.st_nlink)!=(before.st_dev,before.st_ino,before.st_uid,before.st_gid,stat.S_IMODE(before.st_mode),before.st_nlink)
                or (final_path.st_dev,final_path.st_ino)!=(after.st_dev,after.st_ino) or after.st_size<before.st_size):raise ValueError("audit changed epoch/custody/path during read")
    finally:os.close(descriptor)
    after_status=audit_status()
    if (before_status["lost"]!=after_status["lost"] or abs((ended-started)-(ended_mono-started_mono)/1e9)>.05
            or unit()!=state or c.process_identity(pid=pid)!=identity or (proc/"cmdline").read_bytes()!=argv):
        raise ValueError("native source/audit or source clock changed")
    before_custody=dict(custody)
    for name,item in tuple(before_custody.items()):
        if name.startswith("outgoing-cert-"):continue
        if name=="fixture":read(name,item["path"],maximum=c.MAX_FIXTURE)
        else:read(name,item["path"],maximum=64*1024*1024 if name=="python_executable" else 131072)
    if custody!=before_custody:raise ValueError("protected source/context changed during capture")
    return {"schema_version":3,"kind":KIND,"kernel_proof_contract":KERNEL_PROOF_CONTRACT,"asset_id":query["asset_id"],"boot_id":boot,"producer_id":query["producer_id"],
        "source_start_epoch":query["source_start_epoch"],"read_started_epoch":started,"read_completed_epoch":ended,
        "read_started_monotonic_ns":started_mono,"read_completed_monotonic_ns":ended_mono,"clock_ticks":os.sysconf("SC_CLK_TCK"),
        "audit_device":before.st_dev,"audit_inode":before.st_ino,"audit_start_offset":offset,"audit_end_offset":before.st_size,
        "audit_file_custody_before":audit_before_custody,"audit_file_custody_after":audit_after_custody,
        "audit_status_before":before_status,"audit_status_after":after_status,"listener_binding":binding,"custody":custody,
        "registry_reference":p.registry_reference(registry),"outgoing_certificates":outgoing,
        "files_base64":{name:base64.b64encode(raw).decode("ascii") for name,raw in {**protected,"journal.jsonl":journal,"audit.log":audit}.items()}}


def collect_root_poll(query, connection, *, expected_host_key_fingerprint, reference_clock_id, output_directory):
    """Explicit root SSH read; receipt precedes stderr/outcome completion."""
    import hashlib,shlex
    transport=connection.get_transport()
    if transport is None or not transport.is_authenticated() or not transport.is_active():raise ValueError("authenticated root SSH transport required")
    pin="SHA256:"+base64.b64encode(hashlib.sha256(transport.get_remote_server_key().asbytes()).digest()).decode().rstrip("=")
    if pin!=expected_host_key_fingerprint:raise ValueError("native root SSH host key differs")
    folder=Path(output_directory).resolve(strict=True)
    if not folder.is_dir() or any(folder.iterdir()):raise ValueError("new protected acquisition directory required")
    script="import sys,json;sys.path.insert(0,'/opt/lab02/native-state-sensor-v3');import capture_v3;print(json.dumps(capture_v3.root_snapshot(json.load(sys.stdin)),sort_keys=True,separators=(',',':')))"
    before,mono=time.time(),time.perf_counter_ns()
    stdin,stdout,stderr=connection.exec_command("/usr/bin/python3 -B -c "+shlex.quote(script),timeout=30)
    # Paramiko's exec_command stdout is opened in text mode: readline() would
    # decode UTF-8 before custody of the original source bytes. Reopen the same
    # actual channel in binary mode before reading even the first source byte.
    channel=getattr(stdout,"channel",None);makefile=getattr(channel,"makefile",None)
    if not callable(makefile):raise ValueError("native root acquisition requires a binary SSH channel reader")
    stdout=makefile("rb")
    if (getattr(stdout,"channel",None) is not channel or not callable(getattr(stdout,"readline",None))
            or not callable(getattr(stdout,"read",None))):
        raise ValueError("native root acquisition requires the same-channel binary reader")
    stdin.write(c.canonical(query).decode());stdin.flush();stdin.channel.shutdown_write()
    raw=stdout.readline(MAX_REPLY+1)
    received,received_mono=time.time(),time.perf_counter_ns()
    if not isinstance(raw,bytes):raise ValueError("native root acquisition must preserve original bytes")
    _write_new(folder/"capture.json",raw)
    receipt={"schema_version":3,"kind":RECEIPT_KIND,"asset_id":query["asset_id"],"boot_id":query["boot_id"],
        "reference_clock_id":reference_clock_id,"sha256":c.sha(raw),"bytes":len(raw),"reference_before_epoch":before,
        "reference_received_epoch":received,"qpc_duration_ns":received_mono-mono}
    receipt_raw=c.canonical(receipt)+b"\n";_write_new(folder/"receipt.json",receipt_raw);_sync(folder)
    remainder=stdout.read(MAX_REPLY+1);errors=stderr.read(65537);status=channel.recv_exit_status()
    outcome={"schema_version":3,"kind":"native_v3_acquisition_outcome","status":status,"remainder_bytes":len(remainder),
        "stderr_bytes":len(errors),"stderr_sha256":c.sha(errors),"outcome_received_epoch":time.time()}
    _write_new(folder/"outcome.json",c.canonical(outcome)+b"\n");_sync(folder)
    if status or errors or remainder or not raw.endswith(b"\n") or not 0<len(raw)<=MAX_REPLY:
        raise ValueError("native acquisition failed; original capture/receipt retained")
    return raw,receipt_raw


class DurableNativeAcquisitionSeriesV3:
    """Protected collector epoch; append original bytes before any parsing."""
    def __init__(self,directory,profile):
        self.directory=Path(directory).resolve();self.directory.mkdir(mode=0o700,exist_ok=False)
        self.profile=c.strict_json(c.canonical(profile));self.entries=[];self.bytes=0;self.closed=False;self.fault=False
        _write_new(self.directory/"profile.json",c.canonical(profile)+b"\n");_sync(self.directory);_sync(self.directory.parent)
    def append(self,asset,capture_raw,receipt_raw):
        if self.closed or self.fault or asset not in c.ASSETS or len(self.entries)>=4096:raise ValueError("bounded open native collector epoch required")
        if (not isinstance(capture_raw,bytes) or not isinstance(receipt_raw,bytes) or not 0<len(capture_raw)<=MAX_REPLY
                or not 0<len(receipt_raw)<=65536 or self.bytes+len(capture_raw)+len(receipt_raw)>128*1024*1024):raise ValueError("native acquisition series capacity")
        sequence=len(self.entries)+1
        entry={"sequence":sequence,"asset_id":asset,"previous_sha256":c.sha(c.canonical(self.entries[-1])) if self.entries else None,
            "capture":"capture-%05d.json"%sequence,"receipt":"receipt-%05d.json"%sequence,
            "capture_sha256":c.sha(capture_raw),"receipt_sha256":c.sha(receipt_raw)}
        try:
            _write_new(self.directory/entry["capture"],capture_raw);_write_new(self.directory/entry["receipt"],receipt_raw)
            _write_new(self.directory/("entry-%05d.json"%sequence),c.canonical(entry)+b"\n");_sync(self.directory)
            self.entries.append(entry);self.bytes+=len(capture_raw)+len(receipt_raw)
        except Exception:self.fault=True;raise
        return dict(entry)
    def finalize(self):
        if self.closed or self.fault or not self.entries:raise ValueError("complete nonempty native collector epoch required")
        self.closed=True
        manifest={"schema_version":3,"kind":SERIES_KIND,"profile_sha256":c.sha(c.canonical(self.profile)),"entries":self.entries}
        _write_new(self.directory/"acquisition-series.json",c.canonical(manifest)+b"\n");_sync(self.directory)
        return manifest


if __name__=="__main__":
    import json,sys
    print(c.canonical(root_snapshot(json.load(sys.stdin))).decode("ascii"))
