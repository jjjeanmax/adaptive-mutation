"""Bounded real API append-prefix capture, with pinned root/SSH custody.

The existing API, LDAP sessions and journal are unchanged. Source bytes are
read once in complete-line inode/offset chunks; the operator durably records
the actual first complete reply BEFORE parsing. No signature/attestation of a
root-compromised host, complete behaviour coverage or live inference is claimed.
"""
from __future__ import annotations

import base64
import hashlib
import inspect
import json
import math
import os
from pathlib import Path
import time

from continuous_native_evidence import closed, finite, require, v2

RAW_KIND="root_ssh_incremental_api_prefix_capture_r08b"
KIND="measured_incremental_http_authorization_r08b"
INDEX_KIND="independently_pinned_incremental_http_inputs_r08b"
MAX_CHUNK=256*1024
MAX_FRAME=512*1024
MAX_ROW=32768
MAX_FRAMES=10000
MAX_CAPTURE=512*1024*1024
API_UNIT_SHA="83661cd71b9c461049e53b016bfaccf19cb43fec99562192c312ca1d0deab3ef"
PROTOCOL_SHA256="b2b1fb2dde0dfbeb60240bdb139ee471afd9ef2788293ca7e91d2a27550ce29c"
API_SOURCES={"base":"f197c2dd5fed016d59e913ff447e1076738be0d23abeb331b759dbbdb7f71cca",
 "wrapper":"844737a1d38255915dfc436a8ae8a4bb48d5f4cfeddfd120e0c55f7a46e7d14e",
 "contract":"f488585fff83aafe53d2a38476d6dbd44a8a201b8a8f001b5324a1e1bd4428f8",
 "authz":"d75641a11c68638d515e22b8cf021c61b4fb6dae7ad1507eed8fb9284c9f989a"}


def _remote_read_chunk(p):
    """Fixed root reader body, shipped in memory; never writes or sends traffic."""
    import base64,hashlib,json,os,pwd,stat,subprocess,sys,time,uuid
    from pathlib import Path
    fields={"case_id","producer_id","offset","binding","producer_sources","api_unit_sha256"}
    if set(p)!=fields or os.geteuid()!=0 or Path('/etc/hostname').read_text().strip()!='INTERNAL':raise ValueError('fixed readonly API source required')
    for key in('case_id','producer_id'):
        if str(uuid.UUID(p[key]))!=p[key]:raise ValueError('actual source UUID required')
    if type(p['offset'])is not int or not 0<=p['offset']<=268435456:raise ValueError('bounded source offset required')
    if p['producer_sources']!={'base':'f197c2dd5fed016d59e913ff447e1076738be0d23abeb331b759dbbdb7f71cca','wrapper':'844737a1d38255915dfc436a8ae8a4bb48d5f4cfeddfd120e0c55f7a46e7d14e','contract':'f488585fff83aafe53d2a38476d6dbd44a8a201b8a8f001b5324a1e1bd4428f8','authz':'d75641a11c68638d515e22b8cf021c61b4fb6dae7ad1507eed8fb9284c9f989a'}or p['api_unit_sha256']!='83661cd71b9c461049e53b016bfaccf19cb43fec99562192c312ca1d0deab3ef':raise ValueError('reviewed existing API source pins required')
    sha=lambda raw:hashlib.sha256(raw).hexdigest()
    owner=pwd.getpwnam('lab02api').pw_uid;group=pwd.getpwnam('lab02api').pw_gid
    if owner!=999 or group!=987 or owner==62020:raise ValueError('reviewed API TCB identity changed')
    def secure(path,uid,mode,maximum):
        path=Path(path)
        if path.resolve(strict=True)!=path or path.is_symlink():raise ValueError('canonical protected file required')
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode)or info.st_nlink!=1 or info.st_uid!=uid or stat.S_IMODE(info.st_mode)!=mode or info.st_size>maximum:raise ValueError('source custody refused')
        for parent in path.parents:
            st=parent.lstat()
            if parent.is_symlink()or not stat.S_ISDIR(st.st_mode)or st.st_uid not in{0,uid}or st.st_mode&0o022:raise ValueError('source ancestor custody refused')
        return info
    def read(path,uid,mode,maximum):
        before=secure(path,uid,mode,maximum);fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            opened=os.fstat(fd)
            if(opened.st_dev,opened.st_ino)!=(before.st_dev,before.st_ino):raise ValueError('source inode changed during open')
            raw=os.read(fd,maximum+1)
            if len(raw)>maximum:raise ValueError('source byte bound exceeded')
            return raw
        finally:os.close(fd)
    release=Path('/opt/lab02-services-v2/release-v2')
    names={'base':'corporate_api_base.py','wrapper':'corporate_api_v2.py','contract':'api_contract.py','authz':'authz_context.py'}
    for kind,name in names.items():
        if sha(read(release/name,0,0o644,131072))!=p['producer_sources'][kind]:raise ValueError('source code drift')
    if sha(read('/etc/systemd/system/lab02-api-v2.service',0,0o644,16384))!=p['api_unit_sha256']:raise ValueError('unit drift')
    sys.path.insert(0,str(release));import api_contract
    folder=Path('/var/lib/lab02-api-v2')/p['case_id']/p['producer_id']
    raw_metadata=read(folder/'producer.json',owner,0o600,16384);metadata=json.loads(raw_metadata)
    api_contract.validate_metadata(metadata,p['producer_sources'])
    if metadata['case_id']!=p['case_id']or metadata['producer_id']!=p['producer_id']:raise ValueError('wrong actual producer')
    def unit():
        result=subprocess.run(['/usr/bin/systemctl','show','lab02-api-v2.service','--no-pager','--property=MainPID,InvocationID,ActiveState,SubState,User'],capture_output=True,timeout=5)
        if result.returncode or len(result.stdout)>8192:raise ValueError('source unit unavailable')
        return dict(line.split('=',1)for line in result.stdout.decode().splitlines()if'='in line)
    before_unit=unit();proc=Path('/proc')/str(metadata['pid'])
    if before_unit['MainPID']!=str(metadata['pid'])or before_unit['ActiveState']!='active'or before_unit['SubState']!='running'or before_unit['User']!='lab02api':raise ValueError('wrong active producer')
    argv=[part for part in(proc/'cmdline').read_bytes().split(b'\0')if part]
    if len(argv)<4 or argv[:2]!=[b'/usr/bin/python3',str(release/'corporate_api_v2.py').encode()]or b'--case-id'not in argv or argv[argv.index(b'--case-id')+1].decode()!=p['case_id']:raise ValueError('actual producer argv mismatch')
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip();ticks=int((proc/'stat').read_text().rsplit(')',1)[1].split()[19])
    if metadata['boot_id']!=boot or proc.stat().st_uid!=owner or(proc/'exe').resolve()!=Path('/usr/bin/python3').resolve()or(proc/'root').resolve()!=Path('/')or(proc/'ns/net').stat().st_ino!=Path('/proc/1/ns/net').stat().st_ino:raise ValueError('wrong source process/boot/namespace')
    cgroup=(proc/'cgroup').read_text()
    if '/system.slice/lab02-api-v2.service'not in cgroup:raise ValueError('source process unit mismatch')
    registry=read('/etc/lab02-api-v2/registry.json',0,0o640,65536);public=read('/etc/lab02-api-v2/issuer.pub',0,0o640,16384)
    if sha(public)!=metadata['public_key_sha256']:raise ValueError('source public issuer differs')
    path=folder/'requests.jsonl';initial=secure(path,owner,0o600,268435456)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        opened=os.fstat(fd)
        if(opened.st_dev,opened.st_ino)!=(initial.st_dev,initial.st_ino)or p['offset']>opened.st_size:raise ValueError('source inode/truncation mismatch')
        identity={'pid':metadata['pid'],'startticks':ticks,'boot_id':boot,'uid':owner,'invocation_id':before_unit['InvocationID'],
            'journal_device':opened.st_dev,'journal_inode':opened.st_ino,'journal_uid':opened.st_uid,'journal_gid':opened.st_gid,'journal_mode':stat.S_IMODE(opened.st_mode)}
        if p['binding']is not None and p['binding']!=identity:raise ValueError('source process/inode changed')
        if p['offset']and os.pread(fd,1,p['offset']-1)!=b'\n':raise ValueError('source offset is not a complete-line boundary')
        started=time.time_ns();raw=os.pread(fd,262144,p['offset']);ended=time.time_ns()
        length=raw.rfind(b'\n')+1;complete=raw[:length]
        if any(len(line)+1>32768 for line in complete.splitlines())or(not length and len(raw)==262144):raise ValueError('actual source row exceeds reviewed byte bound')
        after=os.fstat(fd)
        if after.st_size<opened.st_size or(after.st_dev,after.st_ino,after.st_uid,stat.S_IMODE(after.st_mode))!=(opened.st_dev,opened.st_ino,owner,0o600):raise ValueError('source changed/truncated during readonly acquisition')
    finally:os.close(fd)
    if unit()!=before_unit or int((proc/'stat').read_text().rsplit(')',1)[1].split()[19])!=ticks or raw_metadata!=read(folder/'producer.json',owner,0o600,16384):raise ValueError('producer changed during acquisition')
    if registry!=read('/etc/lab02-api-v2/registry.json',0,0o640,65536)or public!=read('/etc/lab02-api-v2/issuer.pub',0,0o640,16384):raise ValueError('source context changed during acquisition')
    return {'schema_version':1,'kind':'root_readonly_api_complete_line_chunk_r08b','metadata':metadata,'binding':identity,
        'registry_file_sha256':sha(registry),'public_key_sha256':sha(public),'source_read_before_epoch_ns':started,'source_read_after_epoch_ns':ended,
        'offset_before':p['offset'],'offset_after':p['offset']+len(complete),'size_before':opened.st_size,'size_after':after.st_size,
        'retained_incomplete_tail_bytes':len(raw)-length,'more_bytes_at_observed_size':p['offset']+len(raw)<opened.st_size,
        'raw_complete_lines_base64':base64.b64encode(complete).decode('ascii')}


def reader_source():
    return (inspect.getsource(_remote_read_chunk)+"\nimport json,sys\nprint(json.dumps(_remote_read_chunk(json.load(sys.stdin)),sort_keys=True,separators=(',',':')))\n").encode()


def _api():
    # Capture runs in the existing Paramiko bootstrap interpreter, which has
    # no NumPy/sklearn. The unchanged pure source contract needs neither.
    global _API
    if "_API"not in globals():
        import importlib.util
        path=Path(__file__).resolve().parents[2]/"deployment/corporate-services-v2/api_contract.py"
        require(v2.sha(path.read_bytes())==API_SOURCES["contract"],"reviewed pure API parser source changed")
        spec=importlib.util.spec_from_file_location("incremental_http_frozen_api_contract_r08b",path)
        _API=importlib.util.module_from_spec(spec);spec.loader.exec_module(_API)
    return _API


def enrollment(reference_clock_id,transport):
    closed(transport,{"route","host_key_fingerprints","agent_forwarding"})
    require(transport["route"]==["192.168.125.20","10.10.40.5"]and transport["agent_forwarding"]is False
        and set(transport["host_key_fingerprints"])==set(transport["route"]),"pinned existing SOC/INTERNAL SSH custody required")
    import re
    require(all(isinstance(value,str)and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",value)for value in transport["host_key_fingerprints"].values()),"actual pinned SSH public fingerprints required")
    require(isinstance(reference_clock_id,str)and 0<len(reference_clock_id)<=256,"explicit operator reference clock required")
    return {"schema_version":1,"kind":"independently_enrolled_incremental_api_reader_r08b","protocol_sha256":PROTOCOL_SHA256,
        "reference_clock_id":reference_clock_id,"producer_sources":API_SOURCES,"api_unit_sha256":API_UNIT_SHA,
        "reader_source_sha256":v2.sha(reader_source()),"transport":transport,"source_custody":"existing_root_operator_ssh_and_nonattacked_api_tcb_not_remote_attestation"}


def validate_enrollment(value):
    closed(value,{"schema_version","kind","protocol_sha256","reference_clock_id","producer_sources","api_unit_sha256",
                  "reader_source_sha256","transport","source_custody"})
    require(value==enrollment(value["reference_clock_id"],value["transport"]),"independently enrolled incremental reader/code pin mismatch")
    return value


def request(case_id,producer_id,offset=0,binding=None):
    import uuid
    require(all(str(uuid.UUID(value))==value for value in(case_id,producer_id)),"actual case/producer UUIDs required")
    require(type(offset)is int and 0<=offset<=256*1024*1024,"bounded actual source byte offset required")
    return {"case_id":case_id,"producer_id":producer_id,"offset":offset,"binding":binding,
            "producer_sources":API_SOURCES,"api_unit_sha256":API_UNIT_SHA}


def _receipt(value,reference,previous=None):
    closed(value,{"reference_clock_id","reference_before_epoch","reference_received_epoch","collector_before_monotonic_ns","collector_received_monotonic_ns"})
    before,received=finite(value["reference_before_epoch"]),finite(value["reference_received_epoch"])
    a,b=value["collector_before_monotonic_ns"],value["collector_received_monotonic_ns"]
    require(value["reference_clock_id"]==reference and type(a)is int and type(b)is int and 0<=a<=b
        and before<=received and abs((received-before)-(b-a)/1e9)<=.05,"actual first-complete operator clock receipt required")
    if previous is not None:
        require(a>=previous["collector_received_monotonic_ns"]and before>=previous["reference_received_epoch"]
            and abs((before-previous["reference_received_epoch"])-(a-previous["collector_received_monotonic_ns"])/1e9)<=.05,
            "operator inter-receipt clock discontinuity")
    return received


def _reply(raw,query,previous=None):
    require(isinstance(raw,bytes)and 0<len(raw)<=MAX_FRAME,"bounded actual API chunk reply required")
    value=v2.strict_json(raw)
    closed(value,{"schema_version","kind","metadata","binding","registry_file_sha256","public_key_sha256",
        "source_read_before_epoch_ns","source_read_after_epoch_ns","offset_before","offset_after","size_before","size_after",
        "retained_incomplete_tail_bytes","more_bytes_at_observed_size","raw_complete_lines_base64"})
    require(value["schema_version"]==1 and value["kind"]=="root_readonly_api_complete_line_chunk_r08b","actual root readonly chunk kind required")
    contract=_api();contract.validate_metadata(value["metadata"],API_SOURCES)
    require(value["metadata"]["case_id"]==query["case_id"]and value["metadata"]["producer_id"]==query["producer_id"],"actual source identity differs from requested producer")
    identity=value["binding"];closed(identity,{"pid","startticks","boot_id","uid","invocation_id","journal_device","journal_inode","journal_uid","journal_gid","journal_mode"})
    require(identity["pid"]==value["metadata"]["pid"]and identity["boot_id"]==value["metadata"]["boot_id"]and identity["uid"]==identity["journal_uid"]==999
        and identity["journal_gid"]==987 and identity["journal_mode"]==0o600 and all(type(identity[k])is int and identity[k]>0 for k in("pid","startticks","journal_inode"))
        and isinstance(identity["invocation_id"],str)and len(identity["invocation_id"])==32,"actual API process/inode/custody binding required")
    require(query["binding"]in(None,identity)and(query["binding"]is not None or query["offset"]==0),"source restart/inode reset requires a separate stream")
    if previous is not None:
        require(value["metadata"]==previous["metadata"]and identity==previous["binding"]and value["size_before"]>=previous["size_after"],"source metadata/truncation changed across polls")
    data=base64.b64decode(value["raw_complete_lines_base64"],validate=True)
    require(len(data)<=MAX_CHUNK and(not data or data.endswith(b"\n"))and all(0<len(line)+1<=MAX_ROW for line in data.splitlines()),"bounded complete actual API lines required")
    sizes=[value[k]for k in("offset_before","offset_after","size_before","size_after","retained_incomplete_tail_bytes")]
    require(all(type(n)is int and n>=0 for n in sizes)and value["offset_before"]==query["offset"]
        and value["offset_after"]==query["offset"]+len(data)<=value["size_before"]<=value["size_after"]<=256*1024*1024
        and value["retained_incomplete_tail_bytes"]<MAX_ROW and type(value["more_bytes_at_observed_size"])is bool,
        "actual contiguous complete source offset/size required")
    a,b=value["source_read_before_epoch_ns"],value["source_read_after_epoch_ns"]
    require(type(a)is int and type(b)is int and 0<a<=b,"actual source read time order invalid")
    require(all(isinstance(value[k],str)and len(value[k])==64 for k in("registry_file_sha256","public_key_sha256")),"source public context hashes required")
    return value,data


def _write(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_BINARY",0),0o600)
    with os.fdopen(fd,"wb")as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())


def _encoded(value):return v2.canonical(value)+b"\n"


def _canonical(path,directory=False):
    import stat
    path=Path(path)
    require(path.is_absolute()and path.resolve(strict=True)==path and not path.is_symlink(),"canonical real capture path required")
    info=path.lstat()
    require(stat.S_ISDIR(info.st_mode)if directory else stat.S_ISREG(info.st_mode)and info.st_nlink==1,"single real capture object required")
    return path


def _read(path,pin,maximum):
    path=_canonical(path);require(path.stat().st_size<=maximum,"bounded pinned raw capture required")
    with path.open('rb')as stream:raw=stream.read(maximum+1)
    require(len(raw)<=maximum and v2.sha(raw)==pin,"pinned actual raw capture bytes differ")
    return raw


class Recorder:
    """Called by the fixed pinned-SSH runner; creation/import never connects."""
    def __init__(self,output,enrolled,case_id,producer_id):
        self.enrolled=validate_enrollment(enrolled);path=Path(output)
        require(path.is_absolute()and not path.exists()and not path.is_symlink()and _canonical(path.parent,True)==path.parent
            and not any((parent/'.git').exists()for parent in(path.parent,*path.parent.parents)),"new private capture outside Git required")
        path.mkdir(mode=0o700);self.root=path;self.query=request(case_id,producer_id)
        self.previous=None;self.previous_receipt=None;self.sequence=0;self.previous_hash=None;self.failure=None;self.closed=False
        _write(self.root/"source-enrollment.json",_encoded(enrolled));_write(self.root/"receipts.jsonl",b"")

    def record(self,raw,receipt):
        require(not self.closed and self.failure is None and self.sequence<MAX_FRAMES,"closed or bounded API recorder required")
        require(isinstance(raw,bytes)and len(raw)<=MAX_FRAME,"bounded raw reply required")
        name=f"chunk-{self.sequence:05d}.json";_write(self.root/name,raw)
        # Durability precedes parsing/verifying/acknowledging this source chunk.
        event={"event_seq":self.sequence,"previous_sha256":self.previous_hash,"frame":name,"frame_sha256":v2.sha(raw),
               "request":self.query,"receipt":receipt}
        encoded=_encoded({"event":event,"sha256":v2.sha(v2.canonical(event))})
        with(self.root/"receipts.jsonl").open("ab")as stream:stream.write(encoded);stream.flush();os.fsync(stream.fileno())
        self.sequence+=1;self.previous_hash=v2.sha(v2.canonical(event))
        try:
            _receipt(receipt,self.enrolled["reference_clock_id"],self.previous_receipt)
            reply,data=_reply(raw,self.query,self.previous)
            self.previous=reply;self.previous_receipt=receipt
            self.query=request(self.query["case_id"],self.query["producer_id"],reply["offset_after"],reply["binding"])
            return {"complete_source_offset":reply["offset_after"],"new_complete_rows":len(data.splitlines()),
                    "more_bytes_at_observed_size":reply["more_bytes_at_observed_size"],"retained_incomplete_tail_bytes":reply["retained_incomplete_tail_bytes"]}
        except Exception as exc:
            self.failure="source_or_receipt_refused_"+type(exc).__name__;raise

    def close(self,*,transport_failure=None):
        require(not self.closed,"incremental stream already sealed")
        self.closed=True;failure=self.failure or transport_failure
        files={path.name:v2.sha(path.read_bytes())for path in self.root.iterdir()}
        manifest={"schema_version":1,"kind":RAW_KIND,"protocol_sha256":PROTOCOL_SHA256,"files_sha256":files,
            "recorded_replies":self.sequence,"failure":failure,"status":"complete_observed_prefix"if failure is None else"refused_suffix_preserved",
            "continuous_behaviour_coverage_claimed":False,"source_attestation_claimed":False,"first_receipts_durable_before_parse":True}
        raw=_encoded(manifest);_write(self.root/"manifest.json",raw)
        return {"path":str(self.root/"manifest.json"),"sha256":v2.sha(raw),"payload_artifacts":files,"failure":failure}


def admit_stream(root,pin,expected_inventory=None):
    root=_canonical(root,directory=True);raw=_read(root/"manifest.json",pin,8*1024*1024);header=v2.strict_json(raw)
    closed(header,{"schema_version","kind","protocol_sha256","files_sha256","recorded_replies","failure","status",
                   "continuous_behaviour_coverage_claimed","source_attestation_claimed","first_receipts_durable_before_parse"})
    require(header["schema_version"]==1 and header["kind"]==RAW_KIND and header["protocol_sha256"]==PROTOCOL_SHA256
        and header["continuous_behaviour_coverage_claimed"]is False and header["source_attestation_claimed"]is False
        and header["first_receipts_durable_before_parse"]is True,"incremental root/SSH source trust scope mismatch")
    inventory=header["files_sha256"]
    if expected_inventory is not None:require(inventory==expected_inventory,"reserved raw API chunk inventory differs")
    require(type(header["recorded_replies"])is int and 0<header["recorded_replies"]<=MAX_FRAMES,"bounded nonempty API chunk source required")
    require(set(inventory)=={"source-enrollment.json","receipts.jsonl",*(f"chunk-{n:05d}.json"for n in range(header["recorded_replies"]))}
        and{path.name for path in root.iterdir()}==set(inventory)|{"manifest.json"},"exact durable API chunk inventory required")
    payloads={name:_read(root/name,digest,MAX_CAPTURE if name=="receipts.jsonl"else MAX_FRAME)for name,digest in inventory.items()}
    require(sum(map(len,payloads.values()))<=MAX_CAPTURE,"actual incremental API capture capacity exceeded")
    enrolled=validate_enrollment(v2.strict_json(payloads["source-enrollment.json"]))
    previous=previous_receipt=previous_hash=None;rows=[];frames=[];metadata=None
    events=[v2.strict_json(line)for line in payloads["receipts.jsonl"].splitlines()]
    require(len(events)==header["recorded_replies"]and payloads["receipts.jsonl"].endswith(b"\n"),"durable complete receipt inventory mismatch")
    for sequence,item in enumerate(events):
        closed(item,{"event","sha256"});event=item["event"]
        closed(event,{"event_seq","previous_sha256","frame","frame_sha256","request","receipt"})
        require(event["event_seq"]==sequence and event["previous_sha256"]==previous_hash and item["sha256"]==v2.sha(v2.canonical(event))
            and event["frame"]==f"chunk-{sequence:05d}.json"and event["frame_sha256"]==v2.sha(payloads[event["frame"]]),"durable API source/receipt chain differs")
        query=event["request"]
        require(query==request(query["case_id"],query["producer_id"],previous["offset_after"]if previous else 0,previous["binding"]if previous else None),"source offset/identity receipt sequence differs")
        received=_receipt(event["receipt"],enrolled["reference_clock_id"],previous_receipt)
        reply,data=_reply(payloads[event["frame"]],query,previous);metadata=reply["metadata"]
        for line in data.splitlines():rows.append((v2.strict_json(line),received,event["frame_sha256"]))
        frames.append(reply);previous=reply;previous_receipt=event["receipt"];previous_hash=item["sha256"]
    require(header["failure"]is None and header["status"]=="complete_observed_prefix","refused incremental source suffix retained, not feature-admitted")
    require(bool(rows),"no measured HTTP observations; empty prefix cannot establish q0")
    payloads["manifest.json"]=raw
    return rows,metadata,enrolled,frames,payloads


def _clock_series(payloads,descriptors,reference,boot):
    from continuous_native_evidence import read_clocks
    require(isinstance(descriptors,list)and 1<=len(descriptors)<=4096,"bounded actual clock capsule series required")
    pairs=[]
    for item in descriptors:
        closed(item,{"clock","receipt"});pairs.append((payloads[item["clock"]],payloads[item["receipt"]]))
    clocks=[]
    for offset in range(0,len(pairs),150):
        clocks.extend(read_clocks(pairs[offset:offset+150],clock_id=reference,asset="INTERNAL",boot=boot))
    require(len({row["clock_sha256"]for row in clocks})==len(clocks),"repeated clock capsule in actual series")
    return sorted(clocks,key=lambda row:(row["available_epoch"],row["clock_sha256"]))


def reconstruct(payloads,manifest):
    import continuous_native_r08b as shared
    from authorization_evidence import verified_context_admission
    from continuous_http_r08b import PUBLIC_NAMES,_public
    from enterprise_context import build_windows
    from public_entity_r08b import binding
    import tempfile
    profile=v2.strict_json(payloads["profile.json"]);shared.protected._no_truth(profile);reference=shared.clock_id(profile)
    origin,width=finite(manifest["run_start_epoch"]),finite(manifest["window_seconds"])
    require(width>0,"positive declared observed window duration required")
    with tempfile.TemporaryDirectory(prefix="incremental-http-source-replay-")as directory:
        root=Path(directory)
        source_files={name:raw for name,raw in payloads.items()if name.startswith("source/")}
        for name,raw in source_files.items():(root/name.split("/",1)[1]).write_bytes(raw)
        observed,metadata,enrolled,frames,_=admit_stream(root.resolve(),manifest["source_manifest_sha256"],manifest["source_inventory"])
    require(enrolled["reference_clock_id"]==reference,"actual source and admitted operator clocks differ")
    public={name:payloads["public-"+name]for name in PUBLIC_NAMES|{"publication.json"}}
    registry,context_available=_public(public,payloads["publication-receipt.json"],profile,reference,metadata["boot_id"])
    require(metadata["registry_sha256"]==registry.registry_sha256 and all(frame["registry_file_sha256"]==v2.sha(public["registry.json"])
        and frame["public_key_sha256"]==v2.sha(public["issuer.pub"])for frame in frames),"actual stream publication differs from independent protected context")
    contract=_api();admitted=contract.admit_rows([row for row,_,_ in observed],metadata,registry,expected_sources=API_SOURCES)
    clocks=_clock_series(payloads,manifest["clocks"],reference,metadata["boot_id"])
    events,bindings,assessments,provenance,entities=[],[],{},{},{}
    authentication_available={}
    for (raw_row,raw_received,frame_sha),(row,computed)in zip(observed,admitted):
        require(row==raw_row,"actual protected source row association changed")
        access,session=row["access"],row["session_after"];raw_epoch=finite(access["time"])
        selected=next((clock for clock in clocks if clock["measured"]["valid_raw_start_epoch"]<=raw_epoch
            <=raw_epoch+access["request_time"]<=clock["measured"]["valid_raw_end_epoch"]),None)
        require(selected is not None,"actual HTTP event lacks independent source-clock scope")
        measured=selected["measured"];occurred=raw_epoch+measured["offset_s"]
        base_available=max(raw_received,context_available,selected["available_epoch"])
        reference_id=contract.evidence_ref(metadata["producer_id"],access["request_id"])
        own_auth=row["authentication"]
        if own_auth is not None and own_auth["result"]=="success":authentication_available[reference_id]=base_available
        auth_ref=session["authentication_ref"]if session else None
        if auth_ref is not None:
            require(auth_ref in authentication_available,"actual authenticated session lacks already-received login proof")
        available=max(base_available,authentication_available.get(auth_ref,base_available))
        require(origin<=occurred and occurred+measured["uncertainty_s"]<=available,"actual event/clock/proof receipt order impossible")
        for kind,assessment in computed.items():
            identifier="api-v2-"+contract.digest((kind+"|"+reference_id).encode())[:32]
            event={"event_id":identifier,"source":"http"if kind=="http"else"auth","sensor_id":access["sensor_id"],
                "request_id":access["request_id"],"session_id":session["session_id"]if session else access["request_id"],
                "occurred_epoch":occurred,"occurred_s":occurred-origin,"received_s":available-origin,"run_start_epoch":origin,
                "operation":"http_request"if kind=="http"else"auth_attempt","target":contract.ASSET,"asset_id":contract.ASSET,
                "subject_id":access["remote_addr"],"peer_ip":access["remote_addr"],"source_context":{}}
            if kind=="http":
                event.update(route=access["uri"],method=access["request_method"],status=access["status"],
                    result="success"if access["status"]<400 else"denied",bytes=access["body_bytes_sent"],latency_ms=access["request_time"]*1000)
                if"http_x_forwarded_for"in access:event["forwarded_for"]=access["http_x_forwarded_for"]
            else:event.update(route="/api/login",method="POST",result=own_auth["result"],object_id=own_auth["attempted_account"])
            events.append(event);assessments[identifier]=assessment
            principal=session["principal"]if session else None
            entities[identifier]=binding(namespace="http_ldap_session_r08b",principal=principal,certificate=None,
                issuer=access["sensor_id"]if session else None,session=session["session_id"]if session else None,
                scope=contract.ASSET,resolved=session is not None,evidence_refs=[reference_id,auth_ref])
            if session is not None:
                item={"verified":True,"authority":"application","namespace":contract.NAMESPACE,"issuer_sensor_id":access["sensor_id"],
                    "server_session_id":session["session_id"],"selector":{"event_id":identifier,"sensor_id":access["sensor_id"]},
                    "valid_from_epoch":occurred,"valid_until_epoch":math.nextafter(occurred+access["request_time"],math.inf)}
                if principal is not None and assessment.available:
                    item.update(entity_kind="authenticated_session",principal_id=assessment.to_dict()["principal_id"],
                        source_context=assessment.source_context,authentication_proof={"method":"ldap_session","sensor_id":access["sensor_id"],"evidence_ref":auth_ref})
                else:item.update(entity_kind="server_session",source_context={"identity_verified":False,"principal_type":"unknown"})
                bindings.append(item)
            provenance[identifier]={"raw_first_receipt_epoch":raw_received,"proof_complete_first_receipt_epoch":available,
                "reference_clock_id":reference,"clock_uncertainty_s":measured["uncertainty_s"],"source_clock_sha256":selected["clock_sha256"],
                "clock_receipt_sha256":selected["clock_receipt_sha256"],"clock_first_complete_epoch":selected["available_epoch"],
                "public_context_first_complete_epoch":context_available,"original_raw_source_epoch":raw_epoch,
                "original_mapped_occurred_epoch":occurred,"raw_source_row_sha256":v2.sha(v2.canonical(row)),"source_raw_manifest_sha256":manifest["source_manifest_sha256"],
                "raw_chunk_sha256":frame_sha,"actual_authentication_ref":auth_ref,"authentication_proof_available_epoch":authentication_available.get(auth_ref),
                "actual_source_pid":metadata["pid"],"actual_source_boot_id":metadata["boot_id"],"assessment":assessment.to_dict(),
                "first_raw_receipt_retimed":False,"future_context_backfill_used":False}
    windows=build_windows(events,window_seconds=width,identity_enrichment={"bindings":bindings},trusted_proxies=(contract.PROXY+"/32",))
    for row in windows:row["run_start_epoch"]=origin
    proof={"schema_version":1,"kind":KIND,"events":provenance,"public_entity_bindings":entities,"reference_clock_id":reference,
        "raw_first_receipts_preserved":True,"live_computation_at_receipt_claimed":False,
        "source_trust":"pinned_root_operator_ssh_and_existing_nonattacked_api_tcb_not_kernel_or_remote_attestation"}
    authorization=verified_context_admission(windows,profile,assessments,proof)
    derived={"windows.jsonl":b"".join(shared.encoded(row)for row in windows),"http-provenance.json":shared.encoded(proof)}
    return windows,profile,None,authorization,derived


def prepare(index_path,pin,output):
    import continuous_native_r08b as shared
    from continuous_http_r08b import PUBLIC_NAMES
    shared.protected._check_output(output);index=v2.strict_json(shared.read_file(index_path,pin,8*1024*1024))
    closed(index,{"schema_version","kind","protocol_sha256","run_start_epoch","window_seconds","profile","stream","publication","publication_receipt","clocks"})
    require(index["schema_version"]==1 and index["kind"]==INDEX_KIND and index["protocol_sha256"]==shared.PROTOCOL_SHA256,
            "independently pinned incremental HTTP r08b inputs required")
    payloads={};profile=shared.descriptor(index["profile"]);payloads["profile.json"]=shared.read_file(profile["path"],profile["sha256"],1024*1024)
    stream=index["stream"];closed(stream,{"manifest","payload_artifacts"});source=shared.descriptor(stream["manifest"])
    source_raw=shared.read_file(source["path"],source["sha256"],8*1024*1024);header=v2.strict_json(source_raw)
    require(header.get("kind")==RAW_KIND and header["files_sha256"]==stream["payload_artifacts"],"reserved incremental HTTP source inventory differs")
    payloads["source/manifest.json"]=source_raw
    for name,digest in header["files_sha256"].items():
        shared.filename(name);payloads["source/"+name]=shared.read_file(Path(source["path"]).parent/name,digest,MAX_CAPTURE if name=="receipts.jsonl"else MAX_FRAME)
    public=shared.descriptor(index["publication"]);raw=shared.read_file(public["path"],public["sha256"],65536);publication=v2.strict_json(raw)
    require(set(publication["files_sha256"])==PUBLIC_NAMES,"exact protected API publication required")
    payloads["public-publication.json"]=raw
    for name,digest in publication["files_sha256"].items():payloads["public-"+name]=shared.read_file(Path(public["path"]).parent/name,digest,131072)
    receipt=shared.descriptor(index["publication_receipt"]);payloads["publication-receipt.json"]=shared.read_file(receipt["path"],receipt["sha256"],131072)
    require(isinstance(index["clocks"],list)and 1<=len(index["clocks"])<=4096,"bounded measured clock series required")
    clocks=[]
    for ordinal,pair in enumerate(index["clocks"]):
        closed(pair,{"clock","receipt"});item={}
        for key in pair:
            descriptor=shared.descriptor(pair[key]);name=f"clock-{ordinal:04d}-{key}.json"
            payloads[name]=shared.read_file(descriptor["path"],descriptor["sha256"],1024*1024);item[key]=name
        clocks.append(item)
    require(sum(map(len,payloads.values()))<=MAX_CAPTURE,"incremental HTTP complete source capacity exceeded")
    captures=[{"manifest_sha256":source["sha256"]}]
    manifest={"schema_version":2,"kind":KIND,"protocol_sha256":shared.PROTOCOL_SHA256,"input_index_sha256":pin,
        "run_start_epoch":index["run_start_epoch"],"window_seconds":index["window_seconds"],"source_manifest_sha256":source["sha256"],
        "source_inventory":stream["payload_artifacts"],"clocks":clocks,"captures":captures,
        "first_receipt_preserved":True,"proof_complete_availability_preserved":True,"future_identity_enrichment_used":False,
        "ground_truth_used":False,"model_fitted":False,"live_inference_claimed":False,
        "coverage_quality":{"positive_observed_prefix":True,"whole_behavior":"unobserved","healthy_idle_proved":False,
                            "state_path_admitted":False,"stream_discontinuity":False}}
    rows,_,_,_,derived=reconstruct(payloads,manifest);payloads.update(derived)
    manifest.update(event_count=sum(len(row["events"])for row in rows),window_count=len(rows),files_sha256={name:v2.sha(raw)for name,raw in payloads.items()})
    import tempfile
    raw_manifest=shared.encoded(manifest)
    with tempfile.TemporaryDirectory(prefix="incremental-http-prepared-verification-")as directory:
        root=Path(directory)
        for name,raw in{**payloads,"manifest.json":raw_manifest}.items():
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
        load_prepared(root.resolve(),v2.sha(raw_manifest),expected_inventory=manifest["files_sha256"])
    destination=shared.protected._new_output(output)
    for name,raw in{**payloads,"manifest.json":raw_manifest}.items():
        path=destination/name;path.parent.mkdir(parents=True,exist_ok=True);_write(path,raw)
    return{"status":KIND,"manifest_sha256":v2.sha(raw_manifest),"windows_sha256":manifest["files_sha256"]["windows.jsonl"],
        "payload_artifacts":manifest["files_sha256"],"events":manifest["event_count"],"windows":len(rows)}


def load_prepared(root,pin,*,expected_inventory=None,expected_windows_sha256=None):
    import continuous_native_r08b as shared
    from continuous_http_r08b import PUBLIC_NAMES
    root=shared.protected._canonical(root,directory=True);manifest=v2.strict_json(shared.read_file(root/"manifest.json",pin,8*1024*1024))
    closed(manifest,{"schema_version","kind","protocol_sha256","input_index_sha256","run_start_epoch","window_seconds",
        "source_manifest_sha256","source_inventory","clocks","captures","first_receipt_preserved","proof_complete_availability_preserved",
        "future_identity_enrichment_used","ground_truth_used","model_fitted","live_inference_claimed","coverage_quality",
        "event_count","window_count","files_sha256"})
    require(manifest["schema_version"]==2 and manifest["kind"]==KIND and manifest["protocol_sha256"]==shared.PROTOCOL_SHA256
        and shared.protected._digest(manifest["input_index_sha256"]),"new incremental HTTP protocol/kind mismatch")
    require(manifest["first_receipt_preserved"]is True and manifest["proof_complete_availability_preserved"]is True
        and all(manifest[key]is False for key in("future_identity_enrichment_used","ground_truth_used","model_fitted","live_inference_claimed")),
        "incremental HTTP receipt/scope claims invalid")
    inventory=manifest["files_sha256"];require(isinstance(inventory,dict)and len(inventory)<=20000,"bounded incremental HTTP complete inventory required")
    if expected_inventory is not None:require(inventory==expected_inventory,"reserved incremental HTTP inventory differs")
    if expected_windows_sha256 is not None:require(inventory.get("windows.jsonl")==expected_windows_sha256,"reserved incremental HTTP windows differ")
    actual=set()
    for path in root.rglob("*"):
        shared.protected._canonical(path,directory=path.is_dir())
        if path.is_file():actual.add(path.relative_to(root).as_posix())
    require(actual==set(inventory)|{"manifest.json"},"exact incremental HTTP prepared inventory required")
    payloads={}
    for name,digest in inventory.items():
        require(isinstance(name,str)and not Path(name).is_absolute()and'\\'not in name
            and all(part not in{'','.','..'}for part in name.split('/')),"unsafe incremental HTTP payload path")
        payloads[name]=shared.read_file(root/name,digest,MAX_CAPTURE)
    require(sum(map(len,payloads.values()))<=MAX_CAPTURE,"incremental HTTP prepared capacity exceeded")
    rows,profile,native,authorization,derived=reconstruct(payloads,manifest)
    names={"profile.json","source/manifest.json","publication-receipt.json",*("source/"+name for name in manifest["source_inventory"]),
           *("public-"+name for name in PUBLIC_NAMES|{"publication.json"})}
    for pair in manifest["clocks"]:names.update(pair.values())
    require(set(inventory)==names|set(derived)and all(payloads[name]==raw for name,raw in derived.items())
        and manifest["event_count"]==sum(len(row['events'])for row in rows)and manifest["window_count"]==len(rows),
        "incremental HTTP windows/context/availability differ from independent source replay")
    captures=[{"manifest_sha256":manifest["source_manifest_sha256"]}]
    require(manifest["captures"]==captures and manifest["coverage_quality"]=={
        "positive_observed_prefix":True,"whole_behavior":"unobserved","healthy_idle_proved":False,"state_path_admitted":False,"stream_discontinuity":False},
        "incremental HTTP lineage/coverage claim differs")
    return rows,profile,native,manifest,authorization
