"""One reviewed corporate-cohort case: policy, closed client, original captures.

Import is inert. run() requires the existing pinned operator credential in the
process environment. No fitting, preparation, state label or prediction occurs.
"""
from __future__ import annotations
import base64
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import math
from pathlib import Path, PurePosixPath
import re
import sys
import time
from types import SimpleNamespace
import uuid

HERE=Path(__file__).resolve().parent;LAB=HERE.parents[1]
BUNDLE="/root/lab02-cohort-private-20261104T191843Z"
RAW_BASE=Path(r"F:\Recherche\EVE-NG\captures")
CONTROL_BASE=Path(r"F:\Recherche\EVE-NG\operator-journal")
API_PINS=Path(r"F:\Recherche\EVE-NG\bootstrap\api-v2-collector-posix-20261104T203027Z\source-pins.json")
NATIVE_STAGE=HERE.parent/"native-state-sensor-v2/validation/native-v2-public-source-stage-20261104T192528Z.json"
HTTP_STAGE=HERE/"validation/users-client-stage-20261104T192700Z.json"
CLIENT_STAGE=HERE/"validation/users-native-client-stage-20261104T193245Z.json"
QEMU_FIELDS=("node","pid","start_ticks","expected_mac","serial")
CASE_ORDER=[f"{split}-{number:02d}"for split in("tr","va","te")for number in range(1,14)]
CASES=(('normal','http','emp','normal'),('normal_retry','http','emp','normal_retry'),
 ('authorized_routes','http','qa','route_probe'),('authorized_credentials','http','qa','credential_probe'),
 ('authorized_inventory','native','qa','inventory'),('authorized_remote','native','qa','remote_inventory'),
 ('authorized_read','native','qa','read_fixture'),('offscope_routes','http','qa','route_probe'),
 ('offscope_credentials','http','qa','credential_probe'),('offscope_inventory','native','qa','inventory'),
 ('offscope_remote','native','qa','remote_inventory'),('offscope_read','native','qa','read_fixture'),
 ('within_scope_compromised_inventory','native','qa','inventory'))


def _module(name,path):
    directory=str(path.parent);sys.path.insert(0,directory)
    try:
        spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec)
        sys.modules[name]=module;spec.loader.exec_module(module);return module
    finally:sys.path.remove(directory)


def _dependencies():
    client=_module("cohort_capture_http_client",HERE/"operator_client.py")
    native=_module("cohort_capture_native_client",HERE/"operator_native_client.py")
    policy=_module("cohort_capture_policy",HERE/"operator_case_policy.py")
    capture=_module("cohort_capture_api_source",HERE.parent/"corporate-services-v2/capture_observations_v2.py")
    native_capture=_module("cohort_capture_native_source",HERE.parent/"native-state-sensor-v2/operator_capture.py")
    return SimpleNamespace(client=client,native=native,policy=policy,api_capture=capture,native_capture=native_capture,
                           ssh=policy._helpers())


def publication_path(value,case_id):
    if not isinstance(case_id,str) or not re.fullmatch(r"(?:tr|va|te)-(?:0[1-9]|1[0-3])",case_id):raise ValueError("one of the39 fixed cases required")
    value=PurePosixPath(str(value));root=value
    if value.name==case_id+".json" and value.parent.name=="operator-cases":root=value.parent.parent
    if not re.fullmatch(r"/root/lab02-cohort-(?:schedule|campaign)-\d{8}T\d{6}Z",str(root)) or value not in {root,root/"operator-cases"/(case_id+".json")}:
        raise ValueError("fixed EVE future publication or its exact case plan required")
    return str(root)


READ_CASE=r'''
import base64,hashlib,json,os,re,stat,sys
from pathlib import Path
p=json.load(sys.stdin);root=Path(p['root']);case=p['case_id'];split=case[:2];original=Path('/root/lab02-cohort-private-20261104T191843Z')
if os.geteuid()!=0 or not Path('/opt/unetlab').is_dir() or not re.fullmatch(r'/root/lab02-cohort-(schedule|campaign)-\d{8}T\d{6}Z',str(root)) or not re.fullmatch(r'(tr|va|te)-(0[1-9]|1[0-3])',case):raise ValueError('closed EVE publication read required')
def read(path,limit):
 if path.resolve()!=path:raise ValueError('case source canonical path changed')
 for item in(path,*path.parents):
  s=item.lstat();private=item==root or root in item.parents or item==original or original in item.parents
  if item.is_symlink() or s.st_uid!=0 or s.st_mode&(0o077 if private else 0o022):raise ValueError('case source root custody changed')
 s=path.stat()
 if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or not 0<s.st_size<=limit:raise ValueError('case source file bound changed')
 return path.read_bytes()
manifestraw=read(root/'publication-manifest.json',131072);manifest=json.loads(manifestraw)
if set(manifest)!={'schema_version','files_sha256'} or manifest['schema_version']!=1:raise ValueError('publication inventory differs')
def pinned(name,limit):
 raw=read(root/name,limit)
 if hashlib.sha256(raw).hexdigest()!=manifest['files_sha256'].get(name):raise ValueError('publication file pin differs')
 return raw
plan=pinned('operator-cases/'+case+'.json',16384);registry=pinned('registries/'+case+'.json',65536);public=pinned('public-receipt.json',16384)
files={'registry':registry,'issuer_public':read(original/'issuer/issuer.pub',4096),'qa_certificate':read(original/('native/qa_'+split+'/client.crt'),16384),'service_certificate':read(original/('native/dmz_svc_'+split+'/client.crt'),16384),'service_private_key':read(original/('native/dmz_svc_'+split+'/client.key'),16384)}
print(json.dumps({'case_plan':json.loads(plan),'publication':json.loads(public),'publication_manifest_sha256':hashlib.sha256(manifestraw).hexdigest(),'case_plan_sha256':hashlib.sha256(plan).hexdigest(),'files_base64':{name:base64.b64encode(raw).decode()for name,raw in files.items()}}))
'''


def _load_case(deps,args,root,case_id):
    ssh=deps.client.connect(args)
    try:return deps.ssh.execute(ssh,["/usr/bin/python3","-I","-B","-c",READ_CASE],source=json.dumps({"root":root,"case_id":case_id}),timeout=20)
    finally:ssh.close()


def validate_case(value,case_id):
    plan,publication=value["case_plan"],value["publication"];split=case_id[:2];number=int(case_id[3:]);mode,channel,role,action=CASES[number-1]
    if (plan.get("schema_version")!=1 or plan.get("kind")!="operator_case_plan_not_estimator_input_or_observed_truth"
        or plan.get("case_id")!=case_id or plan.get("fixed_control_mode")!=mode or plan.get("channel")!=channel
        or plan.get("actual_principal_to_authenticate")!=role+"_"+split or plan.get("registry")!="registries/"+case_id+".json"
        or plan.get("materials_root")!=BUNDLE or plan.get("actual_label_requires_separate_protected_audit") is not True
        or plan.get("native_actions")!=([action] if channel=="native" else [])):
        raise ValueError("case plan does not describe its one reviewed fixed operation")
    routes=["/robots.txt","/sitemap.xml","/api/status","/api/users","/api/admin","/api/v1","/api/config","/api/version"]
    if (plan.get("http_probe_routes")!=(routes if action=="route_probe" else [])
            or plan.get("credential_probe_unique_failures")!=(8 if action=="credential_probe" else 1 if action=="normal_retry" else 0)):
        raise ValueError("case probe count/routes differ from the fixed client")
    if (publication.get("schema_version")!=1 or publication.get("original_materials")!=BUNDLE
        or publication.get("registry_count")!=39 or publication.get("new_identities_or_keys")!=0
        or publication.get("original_materials_modified") is not False or publication.get("historical_capture_inputs_or_changes") is not False):
        raise ValueError("new future publication custody contract differs")
    start,end=publication_interval(publication,case_id)
    if plan.get("scheduled_start_epoch")!=start or plan.get("scheduled_end_epoch")!=end:raise ValueError("case timing differs from publication")
    creation=json.loads((HERE/"validation/eve-materials-preparation-20261104T191843Z.json").read_bytes())["public_materials"]
    if publication.get("issuer_id")!=creation["issuer_id"] or publication.get("authorization_issuer_public_key_sha256")!=creation["authorization_issuer_public_key_sha256"]:
        raise ValueError("original separately enrolled issuer differs")
    material={name:base64.b64decode(raw,validate=True) for name,raw in value["files_base64"].items()}
    if set(material)!={"registry","issuer_public","qa_certificate","service_certificate","service_private_key"} or any(not 0<len(raw)<=65536 for raw in material.values()):raise ValueError("closed selected-role material required")
    if hashlib.sha256(material["issuer_public"]).hexdigest()!=creation["authorization_issuer_public_key_sha256"]:raise ValueError("actual issuer public pin differs")
    return plan,publication,material,action


def publication_interval(publication,case_id):
    """Interpret a new campaign or historical slot schedule without retiming."""
    if case_id not in CASE_ORDER:raise ValueError("fixed ordered campaign case required")
    origin=publication.get("start_epoch")
    if type(origin)not in(int,float)or not math.isfinite(origin)or origin<0:raise ValueError("finite bounded schedule required")
    if publication.get("status")=="new_future_registry_campaign_published_not_activated":
        end=publication.get("end_epoch")
        if (publication.get("schedule_mode")!="ordered_cases_shared_authorization_window" or publication.get("case_order")!=CASE_ORDER
                or type(end)not in(int,float)or not math.isfinite(end)or end!=origin+3600):
            raise ValueError("exact ordered39case campaign with one-hour shared authorization window required")
        return origin,end
    if publication.get("status")=="new_future_registry_schedule_published_not_activated":
        width=publication.get("case_seconds")
        if type(width)is not int or not 30<=width<=300:raise ValueError("finite bounded schedule required")
        start=origin+CASE_ORDER.index(case_id)*width
        return start,start+width
    raise ValueError("new campaign or fixed schedule publication status required")


def fresh_process(deps,args):
    http=json.loads(HTTP_STAGE.read_bytes());native=json.loads(CLIENT_STAGE.read_bytes())
    ssh=deps.client.connect(args)
    try:selected=deps.client.select_process(deps.client.inventory(ssh),6)
    finally:ssh.close()
    for receipt in(http,native):
        pin=receipt["qemu_process_pin"]
        if set(pin)!=set(QEMU_FIELDS) or {key:selected[key]for key in QEMU_FIELDS}!=pin:raise ValueError("fresh full QEMU identity differs from staged USERS process")
    # Full validated identity includes runtime/netns/hostname; clients compare
    # it to their own fresh inventory. Never pass the five-field public subset.
    return selected,http["staging"],native["staging"]


DISCOVER=r'''
import json,os,pwd,stat,sys,uuid
from pathlib import Path
p=json.load(sys.stdin);case=str(uuid.UUID(p['case_id']));root=Path('/var/lib/lab02-api-v2')/case;owner=pwd.getpwnam('lab02api').pw_uid
if case!=p['case_id'] or os.geteuid()!=0 or root.resolve()!=root:raise ValueError('fixed protected case inventory required')
for parent in(root,*root.parents):
 s=parent.lstat()
 if parent.is_symlink() or not stat.S_ISDIR(s.st_mode) or s.st_uid not in{0,owner} or s.st_mode&0o022:raise ValueError('producer inventory custody changed')
candidates=[]
for child in root.iterdir():
 if str(uuid.UUID(child.name))!=child.name or child.is_symlink()or child.resolve()!=child or not child.is_dir():raise ValueError('unreserved producer directory')
 path=child/'producer.json';s=path.lstat()
 if path.is_symlink()or not stat.S_ISREG(s.st_mode)or s.st_uid!=owner or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)!=0o600 or not 0<s.st_size<=16384:raise ValueError('producer metadata custody changed')
 metadata=json.loads(path.read_bytes())
 if metadata.get('case_id')!=case or metadata.get('producer_id')!=child.name:raise ValueError('producer metadata identity differs')
 candidates.append({'producer_id':child.name,'pid':metadata['pid']})
if len(candidates)!=1:raise ValueError('one fresh case producer required')
print(json.dumps(candidates[0]))
'''


def discover_producer(deps,case_uuid):
    import paramiko
    key=paramiko.Ed25519Key.from_private_key_file(str(deps.ssh.KEY));soc=deps.ssh.ssh_client(deps.ssh.GUEST_PINS);guest=None;channel=None
    try:
        soc.connect("192.168.125.20",username="lab02",pkey=key,look_for_keys=False,allow_agent=False,timeout=10)
        channel=soc.get_transport().open_channel("direct-tcpip",("10.10.40.5",22),("192.168.125.1",0),timeout=10)
        guest=deps.ssh.ssh_client(deps.ssh.GUEST_PINS);guest.connect("10.10.40.5",username="lab02",pkey=key,sock=channel,look_for_keys=False,allow_agent=False,timeout=10)
        return deps.ssh.execute(guest,["sudo","-n","/usr/bin/python3","-I","-B","-c",DISCOVER],source=json.dumps({"case_id":case_uuid}),timeout=15)
    finally:
        if guest is not None:guest.close()
        if channel is not None:channel.close()
        soc.close()


def _write(path,value):
    with Path(path).open("x",encoding="utf-8")as stream:json.dump(value,stream,sort_keys=True,indent=2,allow_nan=False);stream.write("\n")


def safe_refusal_code(error):
    """Keep a bounded operator error identifier; never serialize exception text."""
    if type(error).__name__!="Refused" or len(error.args)!=1:return None
    value=error.args[0]
    return value if isinstance(value,str)and re.fullmatch(r"[a-z][a-z0-9_]{1,95}",value)else None


def _new_control(base,name):
    base=Path(base)
    if not base.is_absolute()or not base.is_dir()or base.resolve()!=base or any((p/".git").exists()for p in(base,*base.parents)):raise ValueError("canonical existing private output parent outside Git required")
    output=base/name;output.mkdir(mode=0o700);return output


def run(publication_root_or_case_plan_path,case_id,*,initial_api_v1_stop=False):
    """Run ONE scheduled case and return private control/original capture pins.

    Caller supplies the existing operator credential ephemerally, invokes within
    this case's real slot, and separately annotates/prepares the original data.
    """
    root=publication_path(publication_root_or_case_plan_path,case_id)
    if type(initial_api_v1_stop)is not bool:raise ValueError("initial API V1 stop requires explicit boolean")
    deps=_dependencies();args=SimpleNamespace(node=6,host="192.168.125.10",known_hosts=deps.ssh.EVE_PINS,ssh_key=None,password_env="LAB02_EVE_OPERATOR_PASSWORD")
    case_uuid=str(uuid.uuid4());stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    control=_new_control(CONTROL_BASE,"cohort-"+stamp+"-"+case_uuid);receipt=control/"receipt.json"
    report={"schema_version":1,"kind":"operator_case_control_not_observed_truth","case_id":case_id,"case_uuid":case_uuid,"publication_root":root,"control_root":str(control),"captures":[],"phase":"load_case","status":"in_progress","ground_truth_created":False,"model_fitted":False}
    def save():receipt.write_text(json.dumps(report,sort_keys=True,indent=2,allow_nan=False)+"\n",encoding="utf-8")
    def within_slot(plan):
        now=deps.api_capture._wall_ns()/1e9
        if not plan["scheduled_start_epoch"]<=now<plan["scheduled_end_epoch"]:raise ValueError("actual stimulus time lies outside its published slot")
    try:
        value=_load_case(deps,args,root,case_id);plan,publication,material,action=validate_case(value,case_id)
        if ("/lab02-cohort-campaign-"in root)!=(publication.get("status")=="new_future_registry_campaign_published_not_activated"):
            raise ValueError("publication root kind and protected campaign metadata differ")
        _write(control/"operator-case-plan-not-observed-truth.json",plan)
        sources={"driver":Path(__file__),"policy":HERE/"operator_case_policy.py","http_client":HERE/"operator_client.py",
            "native_client":HERE/"operator_native_client.py","api_capture":HERE.parent/"corporate-services-v2/capture_observations_v2.py",
            "native_capture":HERE.parent/"native-state-sensor-v2/operator_capture.py"}
        _write(control/"frozen-source-plan.json",{"source_sha256":{name:hashlib.sha256(path.read_bytes()).hexdigest()for name,path in sources.items()},
            "native_staging_receipt_sha256":hashlib.sha256(NATIVE_STAGE.read_bytes()).hexdigest(),
            "initial_api_v1_stop_explicit":initial_api_v1_stop,"control_is_native_evidence":False,"model_fitted":False})
        report.update(publication_manifest_sha256=value["publication_manifest_sha256"],case_plan_sha256=value["case_plan_sha256"],run_start_reference_epoch=publication["start_epoch"])
        report["phase"]="fresh_full_users_process";save();selected,http_stage,native_stage=fresh_process(deps,args)
        _write(control/"full-reviewed-users-process.json",selected)
        report["phase"]="switch_signed_case_policy";save()
        switched=deps.policy.switch_case(material["registry"],case_uuid,case_id[:2],publication["issuer_id"],material["issuer_public"],publication["authorization_issuer_public_key_sha256"],material["qa_certificate"],material["service_certificate"],dmz_service_private_key=material["service_private_key"],initial_api_v1_stop=initial_api_v1_stop)
        _write(control/"policy-switch.json",switched)
        if switched.get("success")is not True:raise ValueError("case policy transaction did not verify success")
        del material
        within_slot(plan)
        if plan["channel"]=="native":
            report["phase"]="independent_native_capture_one_action";save()
            def stimulus():
                within_slot(plan);before=deps.api_capture._wall_ns()/1e9
                result=deps.native.run_case(args,case_id[:2],action,native_stage,expected_process=selected)
                _write(control/"client-control-not-native-evidence.json",result)
                _write(control/"stimulus-interval-not-observed-truth.json",{"reference_before_epoch":before,"reference_received_epoch":deps.api_capture._wall_ns()/1e9})
                return result
            capture_receipt=Path(deps.native_capture.run(stimulus,episode_id=case_uuid,staging_receipt=NATIVE_STAGE,staging_receipt_sha256=hashlib.sha256(NATIVE_STAGE.read_bytes()).hexdigest(),run_start_epoch=publication["start_epoch"]))
            native_report=json.loads(capture_receipt.read_bytes())
            report["captures"].append({"channel":"native","receipt_path":str(capture_receipt),"receipt_sha256":hashlib.sha256(capture_receipt.read_bytes()).hexdigest(),"raw_root":native_report["raw_root"],"targets":native_report["targets"]})
            if native_report.get("status")!="actual_raw_capture_complete"or native_report.get("callback_completed")is not True:raise ValueError("native capture/callback refused; original evidence preserved")
        else:
            report["phase"]="fresh_protected_api_producer";save();producer=discover_producer(deps,case_uuid)
            _write(control/"protected-api-producer-inventory.json",producer)
            def acquire(phase):
                report["phase"]="protected_api_capture_"+phase;save()
                output=RAW_BASE/("api-v2-"+stamp+"-"+case_uuid+"-"+phase)
                collect_args=SimpleNamespace(case_id=case_uuid,producer_id=producer["producer_id"],pins=API_PINS,output=output,known_hosts=deps.ssh.GUEST_PINS,key=deps.ssh.KEY)
                digest=deps.api_capture.collect(collect_args);raw=(output/"manifest.json").read_bytes();manifest=json.loads(raw)
                if digest!=hashlib.sha256(raw).hexdigest()or not isinstance(manifest.get("reference_received_epoch"),(int,float)):raise ValueError("actual API capture manifest/receipt differs")
                captured={"channel":"http","phase":phase,"capture_path":str(output),"manifest_path":str(output/"manifest.json"),"manifest_sha256":digest,"reference_received_epoch":manifest["reference_received_epoch"]}
                report["captures"].append(captured);save();return captured
            def on_ready(ready):
                _write(control/"warmup-control-not-observation.json",ready)
                captured=acquire("warmup");start=time.perf_counter_ns();time.sleep(1.1)
                if time.perf_counter_ns()-start<1_100_000_000:raise ValueError("real warmup receipt separation not reached")
                _write(control/"warmup-actual-receipt-separation.json",{"reference_received_epoch":captured["reference_received_epoch"],"after_wait_reference_epoch":deps.api_capture._wall_ns()/1e9,"elapsed_after_capture_return_ns":time.perf_counter_ns()-start})
                within_slot(plan)
                report["phase"]="same_session_http_probe_after_actual_capture";save()
                return {key:captured[key]for key in("manifest_sha256","reference_received_epoch")}
            within_slot(plan);before=deps.api_capture._wall_ns()/1e9
            report["phase"]="closed_http_client_sequence";save()
            result=deps.client.run_case(args,plan["actual_principal_to_authenticate"],action,http_stage["source_sha256"],on_ready=on_ready if action in{"route_probe","credential_probe"}else None,expected_process=selected)
            _write(control/"client-control-not-observation.json",result)
            _write(control/"stimulus-interval-not-observed-truth.json",{"reference_before_epoch":before,"reference_received_epoch":deps.api_capture._wall_ns()/1e9})
            acquire("final")
        report.update(phase="complete_original_captures_no_training",status="original_case_captures_complete");save()
    except Exception as error:
        report.update(status="failed_or_refused_preserved",error_class=type(error).__name__,failed_phase=report["phase"]);save()
        code=safe_refusal_code(error)
        if code is not None:report["operator_refusal_code"]=code;save()
        raise ValueError("case capture refused; private control and original artifacts retained: "+str(receipt)) from None
    return {"control_path":str(receipt),"control_sha256":hashlib.sha256(receipt.read_bytes()).hexdigest(),"case_uuid":case_uuid,"captures":report["captures"],"status":report["status"]}
