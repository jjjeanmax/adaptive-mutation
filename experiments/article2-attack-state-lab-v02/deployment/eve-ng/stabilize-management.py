"""Scoped, guarded one-time migration of this EVE host's management address.

Operator orchestrates begin -> fresh pinned SSH/TLS proof -> migrate -> a new
independent proof -> commit. Never run on a measured guest or a running lab.
"""
from pathlib import Path
import argparse, base64, hashlib, ipaddress, json, os, signal, stat, subprocess, time
from datetime import datetime, timedelta, timezone

OLD, NEW, GATEWAY = "192.168.125.131", "192.168.125.10", "192.168.125.2"
SPKI = "X3YBFZxK/brsvo9sU7P6Y1w9PexE5CJ36iE9wg3L/Z8="
INTERFACES = Path("/etc/network/interfaces")
CERT = Path("/etc/ssl/certs/apache-selfsigned.crt")
KEY = Path("/etc/ssl/private/apache-selfsigned.key")
PROMOTE = Path("/proc/sys/net/ipv4/conf/pnet0/promote_secondaries")

def run(args, timeout=20, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=timeout)

def sha(data): return hashlib.sha256(data).hexdigest()
def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n"); path.chmod(0o600)
def atomic(path, data, mode=0o644):
    temp = path.with_name(path.name + ".lab02-static-new")
    with temp.open("xb") as out: out.write(data); out.flush(); os.fsync(out.fileno())
    temp.chmod(mode); os.replace(temp, path)
def addresses(): return json.loads(run(["ip", "-j", "address", "show", "pnet0"]).stdout)[0]
def ipv4(): return [a["local"] for a in addresses()["addr_info"] if a["family"] == "inet"]
def quiescent():
    if run(["hostname"]).stdout.strip() != "eve-ng-lab02": raise ValueError("Wrong host")
    if addresses()["address"] != "00:0c:29:88:f6:09": raise ValueError("Wrong pnet0 MAC")
    for p in Path("/proc").iterdir():
        if not p.name.isdigit(): continue
        try:
            if b"qemu-system" in (p/"cmdline").read_bytes().split(b"\0")[0]: raise ValueError("QEMU still running")
        except (FileNotFoundError, ProcessLookupError, PermissionError): pass
def dhcp_info():
    pid = int(Path("/run/dhclient.pnet0.pid").read_text())
    p = Path("/proc")/str(pid)
    args = [x.decode() for x in (p/"cmdline").read_bytes().split(b"\0") if x]
    if args[-1] != "pnet0" or "-pf" not in args or args[args.index("-pf")+1] != "/run/dhclient.pnet0.pid": raise ValueError("Wrong DHCP process")
    exe = str((p/"exe").resolve())
    if exe not in {"/usr/sbin/dhclient", "/sbin/dhclient"}: raise ValueError("Wrong DHCP executable")
    return {"pid": pid, "argv": args, "exe": exe, "start_ticks": (p/"stat").read_text().rsplit(")",1)[1].split()[19]}
def save(d, s): dump(d/"state.json",s)
def network_proof():
    a=addresses(); routes=json.loads(run(["ip","-j","route","show","default"]).stdout)
    if ipv4() != [NEW] or any("secondary" in x.get("flags",[]) for x in a["addr_info"] if x.get("local")==NEW): raise ValueError("Static address is not sole primary")
    if len(routes)!=1 or routes[0].get("gateway")!=GATEWAY or routes[0].get("dev")!="pnet0" or routes[0].get("prefsrc")!=NEW: raise ValueError("Wrong default route")
    dns=run(["resolvectl","status","pnet0"]).stdout
    if "DNS Servers: "+GATEWAY not in dns: raise ValueError("Wrong DNS endpoint")
    if not run(["getent","ahostsv4","archive.ubuntu.com"],timeout=15).stdout.strip(): raise ValueError("DNS resolution failed")
    return {"pnet0":a,"default_route":routes,"dns_endpoint":GATEWAY,"dns_resolution_verified":True}

def begin(d):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    quiescent()
    if ipv4()!=[OLD] or sha(INTERFACES.read_bytes())!="bc9e081a12c61d85143a34b0720ce3ad7c22b304a4f61e7379116ad6e175b8c1": raise ValueError("Source configuration changed")
    if run(["busybox","arping","-D","-I","pnet0","-c","2","-w","3","-s","0.0.0.0",NEW],timeout=8,check=False).returncode: raise ValueError("Candidate address replied")
    if d.exists() or d.parent!=Path("/root") or d.parent.resolve()!=d.parent: raise ValueError("Expected new private /root directory")
    d.mkdir(mode=0o700)
    old_file, old_leaf=INTERFACES.read_bytes(),CERT.read_bytes()
    if sha(x509.load_pem_x509_certificate(old_leaf).public_bytes(serialization.Encoding.DER))!="c4d204de7e3f2df67d63dfa529d4833faf33c21c7304a5e1c439d00138bf1f44": raise ValueError("Unexpected original certificate")
    key=serialization.load_pem_private_key(KEY.read_bytes(),password=None); old=x509.load_pem_x509_certificate(old_leaf)
    spki=base64.b64encode(hashlib.sha256(key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
    if spki!=SPKI: raise ValueError("Original certificate key changed")
    builder=(x509.CertificateBuilder().subject_name(old.subject).issuer_name(old.issuer).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(datetime.now(timezone.utc)-timedelta(minutes=5)).not_valid_after(old.not_valid_after))
    for extension in old.extensions:
        value=extension.value
        if isinstance(value,x509.SubjectAlternativeName): value=x509.SubjectAlternativeName([x509.DNSName("eve-ng-lab02.lab.test"),*[x509.IPAddress(ipaddress.ip_address(a)) for a in (NEW,"192.168.125.129",OLD)]])
        builder=builder.add_extension(value,extension.critical)
    new=builder.sign(key,hashes.SHA256()); pem=new.public_bytes(serialization.Encoding.PEM)
    replacement=("iface pnet0 inet static\n    address "+NEW+"\n    netmask 255.255.255.0\n    gateway "+GATEWAY+"\n    dns-nameservers "+GATEWAY+"\n    dns-search localdomain\n").encode()
    if old_file.count(b"iface pnet0 inet dhcp\n")!=1: raise ValueError("Unexpected pnet0 stanza")
    candidate=old_file.replace(b"iface pnet0 inet dhcp\n",replacement)
    for name,data in (("interfaces.before",old_file),("leaf.before.crt",old_leaf),("interfaces.new",candidate),("leaf.new.crt",pem)):
        (d/name).write_bytes(data); (d/name).chmod(0o600)
    run(["ifquery","-i",str(d/"interfaces.new"),"pnet0"])
    run(["ifup","--no-act","--force","-i",str(d/"interfaces.new"),"pnet0"])
    run(["openssl","verify","-CAfile",str(d/"leaf.new.crt"),"-verify_ip",NEW,str(d/"leaf.new.crt")])
    s={"phase":"prepared","directory":str(d),"dhcp":dhcp_info(),"promote_before":PROMOTE.read_text().strip(),"interfaces_before_sha256":sha(old_file),"interfaces_new_sha256":sha(candidate),"old_leaf_der_sha256":sha(old.public_bytes(serialization.Encoding.DER)),"new_leaf_der_sha256":sha(new.public_bytes(serialization.Encoding.DER)),"spki":spki,"rollback_unit":"lab02-eve-mgmt-rollback-"+d.name.rsplit("-",1)[-1]}
    save(d,s)
    run(["systemd-run","--quiet","--unit="+s["rollback_unit"],"--on-active=180s","--timer-property=AccuracySec=1s","/usr/bin/python3",str(Path(__file__).resolve()),"rollback","--directory",str(d)])
    run(["systemctl","is-active","--quiet",s["rollback_unit"]+".timer"])
    s["armed_epoch"]=time.time();s["phase"]="rollback_armed";save(d,s)
    PROMOTE.write_text("1\n")
    run(["ip","address","add",NEW+"/24","dev","pnet0","label","pnet0:static"])
    atomic(INTERFACES,candidate);atomic(CERT,pem)
    run(["apache2ctl","configtest"]);run(["systemctl","reload","apache2"])
    s["phase"]="alias_ready_for_external_proof";save(d,s)
    print(json.dumps({"phase":s["phase"],"directory":str(d),"new_leaf_der_sha256":s["new_leaf_der_sha256"],"spki":spki}))

def migrate(d,s,leaf):
    quiescent()
    if os.environ.get("SSH_CONNECTION","").split()[2:3]!=[NEW] or leaf!=s["new_leaf_der_sha256"]: raise ValueError("Fresh new-address SSH/TLS proof required")
    if s["phase"]!="alias_ready_for_external_proof" or dhcp_info()!=s["dhcp"]: raise ValueError("DHCP identity or phase changed")
    if time.time()-s["armed_epoch"]>100: raise ValueError("Insufficient rollback margin")
    os.kill(s["dhcp"]["pid"],signal.SIGTERM)
    for _ in range(50):
        p=Path("/proc")/str(s["dhcp"]["pid"])
        try:
            if not p.exists() or p.joinpath("stat").read_text().rsplit(")",1)[1].split()[0]=="Z": break
        except (FileNotFoundError,ProcessLookupError): break
        time.sleep(.1)
    else: raise ValueError("Verified DHCP process did not stop")
    if NEW not in ipv4(): raise ValueError("Static alias disappeared; leave rollback armed")
    if OLD in ipv4():run(["ip","address","del",OLD+"/24","dev","pnet0"])
    run(["ip","route","replace","default","via",GATEWAY,"dev","pnet0","src",NEW])
    run(["resolvectl","dns","pnet0",GATEWAY]);run(["resolvectl","domain","pnet0","localdomain"])
    proof=network_proof();PROMOTE.write_text(s["promote_before"]+"\n")
    s.update(phase="migrated_waiting_external_proof",network=proof);save(d,s)
    print(json.dumps({"phase":s["phase"],"network":proof}))

def rollback(d,s):
    PROMOTE.write_text("1\n")
    atomic(INTERFACES,(d/"interfaces.before").read_bytes());atomic(CERT,(d/"leaf.before.crt").read_bytes())
    if OLD not in ipv4():run(["ip","address","add",OLD+"/24","dev","pnet0"])
    run(["ip","route","replace","default","via",GATEWAY,"dev","pnet0","src",OLD])
    run(["resolvectl","dns","pnet0",GATEWAY]);run(["resolvectl","domain","pnet0","localdomain"])
    try:current=dhcp_info()
    except (FileNotFoundError,ProcessLookupError):current=None
    if current is None:run([s["dhcp"]["exe"],*s["dhcp"]["argv"][1:]],timeout=25)
    if OLD not in ipv4():run(["ip","address","add",OLD+"/24","dev","pnet0"])
    if NEW in ipv4():run(["ip","address","del",NEW+"/24","dev","pnet0"])
    PROMOTE.write_text(s["promote_before"]+"\n")
    run(["apache2ctl","configtest"]);run(["systemctl","reload","apache2"])
    s.update(phase="rolled_back",rolled_back_epoch=time.time());save(d,s);print(json.dumps({"phase":s["phase"]}))

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("phase",choices=("begin","migrate","commit","rollback"));parser.add_argument("--directory",required=True);parser.add_argument("--verified-leaf-sha");args=parser.parse_args()
    if os.geteuid()!=0:raise ValueError("Root required")
    os.umask(0o077);d=Path(args.directory)
    if d.parent!=Path("/root") or not d.name.startswith("lab02-eve-static-"):raise ValueError("Unexpected evidence directory")
    if args.phase=="begin":begin(d);return
    s=json.loads((d/"state.json").read_text())
    if args.phase=="migrate":migrate(d,s,args.verified_leaf_sha)
    elif args.phase=="rollback":rollback(d,s)
    else:
        quiescent()
        if s["phase"]!="migrated_waiting_external_proof" or args.verified_leaf_sha!=s["new_leaf_der_sha256"] or os.environ.get("SSH_CONNECTION","").split()[2:3]!=[NEW]:raise ValueError("Independent new-address proof required")
        if time.time()-s["armed_epoch"]>140:raise ValueError("Commit deadline expired; leave rollback armed")
        proof=network_proof();run(["systemctl","is-active","--quiet",s["rollback_unit"]+".timer"])
        run(["systemctl","stop",s["rollback_unit"]+".timer"])
        s.update(phase="confirmed_static_management",committed_epoch=time.time(),network=proof);save(d,s);print(json.dumps({"phase":s["phase"],"network":proof,"spki":s["spki"],"new_leaf_der_sha256":s["new_leaf_der_sha256"]}))

if __name__=="__main__":main()
