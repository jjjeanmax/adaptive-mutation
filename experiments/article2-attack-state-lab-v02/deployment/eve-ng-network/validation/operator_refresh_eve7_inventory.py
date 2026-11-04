"""Observe post-USERS restart ports and validate the already-owned guard.

Only a new inventory/diagnostic file is written; no nft/route/address/UI action.
"""
from datetime import datetime, timezone
import json
import os
from pathlib import Path

import paramiko

REMOTE = r'''import json,sys,copy,hashlib,os
from pathlib import Path
from datetime import datetime,timezone
root=Path('/root/lab02-host-guard-review-20261104T152910Z');sys.path.insert(0,str(root))
import eve7_preflight as checker
old=checker.load_inventory(root/'inventory.json');fp=checker.load_fingerprint(root/'eve7-reviewed-boot-20261104.json')
snapshot=checker.collect(fp,old)
new=copy.deepcopy(old);new['observed_at_utc']=datetime.now(timezone.utc).isoformat()
for role,item in new['networks'].items():
    actual=next(link for link in snapshot['links'] if link['ifname']==item['ifname'])
    item['ifindex']=actual['ifindex'];item['ports']=sorted(link['ifname'] for link in snapshot['links'] if link.get('master')==item['ifname'])
result=checker.validate(new,snapshot,fp,set(range(1,7)),'present')
assert checker.render(old)==checker.render(new)
path=root/('inventory-after-users6-restart-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'.json')
with path.open('x',encoding='utf-8') as stream:json.dump(new,stream,indent=2);stream.write('\n')
path.chmod(0o600)
byname={link['ifname']:link for link in snapshot['links']};byindex={link['ifindex']:link for link in snapshot['links']}
node=next(node for node in snapshot['nodes'] if node['node_id']==6);tap=byname[node['nics'][0]['tap']];pun=byindex[snapshot['pairs'][tap['ifindex']]];bun=byname[pun['link']]
processes=[]
for proc in Path('/proc').iterdir():
    if not proc.name.isdigit():continue
    try:
        if not (proc/'comm').read_text().startswith('qemu-system'):continue
        if os.readlink(proc/'cwd')!='/opt/unetlab/tmp/0/'+new['lab_uuid']+'/6':continue
        fields=(proc/'stat').read_text().rpartition(')')[2].split()
        processes.append({'pid':int(proc.name),'start_ticks':int(fields[19])})
    except (FileNotFoundError,ProcessLookupError,PermissionError):raise RuntimeError('USERS lifecycle changed during postflight')
assert len(processes)==1
print(json.dumps({'status':result,'inventory_path':str(path),'inventory_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
    'users_actual_nics':node,'users_process':processes[0],
    'users_path':{'tap':tap['ifname'],'tap_ifindex':tap['ifindex'],'pun':pun['ifname'],'pun_ifindex':pun['ifindex'],'bun':bun['ifname'],'bun_ifindex':bun['ifindex'],'bridge':bun['master']},
    'users_network_actual':new['networks']['USERS'],'guard_batch_unchanged':True}))
'''


def main():
    connection = paramiko.SSHClient()
    connection.load_host_keys(r"F:\Recherche\EVE-NG\bootstrap\known_hosts")
    connection.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        connection.connect("192.168.125.10", username="root", password=os.environ["LAB02_EVE_ROOT_PASSWORD"],
                           look_for_keys=False, allow_agent=False, timeout=10, auth_timeout=10, banner_timeout=10)
        incoming, output, error = connection.exec_command("python3 -", timeout=45)
        incoming.write(REMOTE);incoming.channel.shutdown_write()
        raw = output.read().decode();code = output.channel.recv_exit_status()
        if code:raise RuntimeError(error.read().decode())
        report = json.loads(raw)
        report["recorded_at_utc"] = datetime.now(timezone.utc).isoformat()
        report["kind"] = "operator_host_boundary_lifecycle_diagnostics_not_model_input"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = Path(__file__).with_name("host-guard-users6-restart-present-" + stamp + ".json")
        with path.open("x", encoding="utf-8") as stream:json.dump(report, stream, indent=2);stream.write("\n")
        with connection.open_sftp() as sftp:
            with sftp.open(report["inventory_path"], "rb") as stream:data = stream.read()
        with path.with_name("users6-restart-actual-inventory-" + stamp + ".json").open("xb") as stream:stream.write(data)
        print(json.dumps({"report": str(path), **report}))
    finally:connection.close()


if __name__ == "__main__":main()
