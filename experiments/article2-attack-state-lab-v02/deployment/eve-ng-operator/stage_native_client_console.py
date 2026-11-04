"""Install only client-2 into the running USERS guest through its owned console.

No private credential enters process argv, terminal echo, shell history, a local
file, a public receipt or the estimator. Payload is a bounded stdin heredoc
after an independently confirmed echo-off/history-off shell preparation.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import shlex
import ssl

from operator_console import Console, IDENTITY_PROGRAM, connect, inventory
from operator_contract import Refused, select_process, validate_guest_identity

LAB = Path(__file__).resolve().parents[2]
SOURCE = LAB / 'deployment/native-state-sensor'
CA_SHA = '290ca416f74e3d79907c98eb5515f25b385c457f5fcca8346dd821862d523aca'
PUBLIC = {'client.py', 'contract.py', 'service.py'}
FILES = PUBLIC | {'ca.crt', 'client.crt', 'client.key'}
MAX_PAYLOAD = 65536


def validate_payload(payload, certificate_sha):
    if not isinstance(payload, dict) or set(payload) != FILES or not re.fullmatch('[a-f0-9]{64}', certificate_sha):
        raise Refused('native_client_payload_inventory')
    decoded = {}
    for name, value in payload.items():
        if not isinstance(value, str) or len(value) > 32768:
            raise Refused('native_client_payload_size')
        try:raw = base64.b64decode(value, validate=True)
        except ValueError:raise Refused('native_client_payload_encoding') from None
        if not raw or len(raw) > 24576:raise Refused('native_client_payload_size')
        decoded[name] = raw
    if sum(map(len, decoded.values())) > MAX_PAYLOAD:
        raise Refused('native_client_payload_size')
    for name in PUBLIC:
        if decoded[name] != (SOURCE/name).read_bytes().replace(b'\r\n', b'\n'):
            raise Refused('native_client_unreviewed_source')
    if hashlib.sha256(decoded['ca.crt']).hexdigest() != CA_SHA:
        raise Refused('native_client_ca_pin')
    try:der = ssl.PEM_cert_to_DER_cert(decoded['client.crt'].decode('ascii'))
    except (ValueError, UnicodeError):raise Refused('native_client_certificate_encoding') from None
    if hashlib.sha256(der).hexdigest() != certificate_sha:
        raise Refused('native_client_certificate_pin')
    if not decoded['client.key'].startswith(b'-----BEGIN PRIVATE KEY-----\n'):
        raise Refused('native_client_private_key_format')
    return decoded


INSTALL_PROGRAM = r'''import base64,hashlib,json,os,pathlib,pwd,ssl,stat,tempfile
if os.geteuid()!=1000 or pwd.getpwuid(1000).pw_dir!='/home/lab02':raise SystemExit(1)
public={'client.py','contract.py','service.py'}
if set(payload)!=public|{'ca.crt','client.crt','client.key'}:raise SystemExit(2)
files={name:base64.b64decode(value,validate=True) for name,value in payload.items()}
if hashlib.sha256(files['ca.crt']).hexdigest()!=ca_sha:raise SystemExit(3)
if hashlib.sha256(ssl.PEM_cert_to_DER_cert(files['client.crt'].decode())).hexdigest()!=certificate_sha:raise SystemExit(4)
home=pathlib.Path('/home/lab02')
destination=home/'.local/lib/lab02-native-client'
credentials=home/'.config/lab02-native-client'
targets={name:(destination/name if name in public else credentials/name) for name in files}
for path in targets.values():
 if path.exists() or path.is_symlink():raise SystemExit(5)
 for parent in path.parents:
  if parent.exists() or parent.is_symlink():
   s=parent.lstat()
   if parent.is_symlink() or not stat.S_ISDIR(s.st_mode) or s.st_uid not in {0,1000} or s.st_mode&0o022:raise SystemExit(6)
for path in (home/'.local',home/'.local/lib',destination,home/'.config',credentials):
 if not path.exists():path.mkdir(mode=0o700)
 if path.is_symlink() or path.stat().st_uid!=1000 or path.stat().st_mode&0o022:raise SystemExit(7)
 if path in (destination,credentials) and path.stat().st_mode&0o077:raise SystemExit(8)
for name,path in targets.items():
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as stream:stream.write(files[name]);stream.flush();os.fsync(stream.fileno())
context=ssl.create_default_context(cafile=str(credentials/'ca.crt'))
context.load_cert_chain(str(credentials/'client.crt'),str(credentials/'client.key'))
print(json.dumps({'status':'native_client_staged_not_executed','node':6,'uid':1000,'certificate_sha256':certificate_sha,'source_sha256':{name:hashlib.sha256(files[name]).hexdigest() for name in public},'private_key_exported_in_receipt':False}))
'''


class NativeClientConsole(Console):
    def _fixed_frame(self, body, *, restore_echo=False):
        nonce = secrets.token_hex(16)
        start, end = '__LAB02_STAGE_'+nonce+'_BEGIN__', '__LAB02_STAGE_'+nonce+'_END__'
        frame = "{ printf '\\n%s\\n' "+shlex.quote(start)+'; '+body+"\n_lab02_rc=$?; "
        if restore_echo:frame += 'stty echo; '
        frame += "printf '\\n%s:%s\\n' "+shlex.quote(end)+' "$_lab02_rc"; }\n'
        if any(len(line.encode()) > 3500 for line in frame.splitlines()):
            raise Refused('native_client_tty_line_limit')
        self.channel.sendall(frame.encode('ascii'))
        pattern = re.compile(r'(?:^|\n)'+re.escape(start)+r'\n(.*?)\n'+re.escape(end)+r':([0-9]{1,3})(?:\n|$)', re.S)
        def completed(text):
            match=pattern.search(text)
            return (match[1],int(match[2])) if match else None
        result, code = self.read_until(completed, 30)
        if code:raise Refused('native_client_fixed_stage_failed')
        try:return json.loads(result.strip())
        except ValueError:raise Refused('native_client_stage_result_invalid') from None

    def stage(self, payload, certificate_sha):
        validate_payload(payload, certificate_sha)
        preparation="stty -echo; set +o history; unset HISTFILE; /usr/bin/python3 -c "+shlex.quote(
            "import json,termios; print(json.dumps({'terminal_echo':bool(termios.tcgetattr(0)[3]&termios.ECHO)}))")
        if self._fixed_frame(preparation) != {'terminal_echo':False}:
            raise Refused('native_client_echo_must_be_disabled_before_payload')
        encoded=base64.b64encode(json.dumps(payload,separators=(',',':')).encode()).decode()
        chunks='\n'.join(repr(encoded[i:i+512]) for i in range(0,len(encoded),512))
        program="import base64,json\npayload=json.loads(base64.b64decode((\n"+chunks+"\n)))\nca_sha="+repr(CA_SHA)+"\ncertificate_sha="+repr(certificate_sha)+'\n'+INSTALL_PROGRAM
        delimiter='LAB02_PRIVATE_STDIN_'+secrets.token_hex(16)
        # The secret is interpreter stdin, not python -c/argv. Terminal echo and
        # shell history were disabled in the separately acknowledged frame.
        return self._fixed_frame("/usr/bin/python3 - <<'"+delimiter+"'\n"+program+'\n'+delimiter,restore_echo=True)


def stage(args, payload, certificate_sha):
    validate_payload(payload, certificate_sha)  # refuse before any connection
    if args.node != 6:raise Refused('native_client_users_only')
    ssh=connect(args)
    try:
        selected=select_process(inventory(ssh),6)
        if select_process(inventory(ssh),6)!=selected:raise Refused('qemu_changed_before_console')
        channel=ssh.get_transport().open_channel('direct-tcpip',('127.0.0.1',selected['serial']['port']),('127.0.0.1',0),timeout=10)
        try:
            console=NativeClientConsole(channel);console.idle_prompt('USERS-QA')
            identity=console._fixed_frame('/usr/bin/python3 -c '+shlex.quote(IDENTITY_PROGRAM))
            validate_guest_identity(identity,6)
            return console.stage(payload,certificate_sha)
        finally:channel.close()
    finally:ssh.close()


def run_native_actions(args, actions):
    """One of three fixed development stimuli, never native evidence or GT."""
    choices=(('inventory',),('inventory','remote_inventory'),('inventory','remote_inventory','read_fixture'))
    if args.node!=6 or tuple(actions) not in choices:raise Refused('native_client_fixed_actions_only')
    # The reviewed client copy has its own frozen release. A server-only fix
    # must not silently replace it or require retransmitting private leaf keys.
    receipt_path=Path(__file__).parent/'validation/native-client-stage-20261104.json'
    if receipt_path.is_symlink() or not receipt_path.is_file() or receipt_path.stat().st_size>16384:
        raise Refused('native_client_reviewed_stage_receipt_required')
    receipt=json.loads(receipt_path.read_text(encoding='utf-8'))
    expected=receipt.get('source_sha256')
    if (receipt.get('status')!='native_client_staged_not_executed' or receipt.get('node')!=6 or
            receipt.get('uid')!=1000 or receipt.get('private_key_exported_in_receipt') is not False or
            not isinstance(expected,dict) or set(expected)!=PUBLIC or
            any(not isinstance(h,str) or not re.fullmatch('[a-f0-9]{64}',h) for h in expected.values())):
        raise Refused('native_client_invalid_stage_receipt')
    program=("import hashlib,json,pathlib,runpy,sys; root=pathlib.Path('/home/lab02/.local/lib/lab02-native-client'); "
        "expected="+repr(expected)+"; assert all(hashlib.sha256((root/n).read_bytes()).hexdigest()==h for n,h in expected.items()); "
        "sys.path.insert(0,str(root)); sys.argv=['client.py','--source-ip','10.10.20.10','--credentials','/home/lab02/.config/lab02-native-client',"+
        ','.join(repr(a) for a in actions)+"]; runpy.run_path(str(root/'client.py'),run_name='__main__')")
    body='/usr/bin/timeout --signal=TERM --kill-after=2 25s /usr/bin/python3 -c '+shlex.quote(program)
    ssh=connect(args)
    try:
        selected=select_process(inventory(ssh),6)
        if select_process(inventory(ssh),6)!=selected:raise Refused('qemu_changed_before_console')
        channel=ssh.get_transport().open_channel('direct-tcpip',('127.0.0.1',selected['serial']['port']),('127.0.0.1',0),timeout=10)
        try:
            console=NativeClientConsole(channel);console.idle_prompt('USERS-QA')
            identity=console._fixed_frame('/usr/bin/python3 -c '+shlex.quote(IDENTITY_PROGRAM));validate_guest_identity(identity,6)
            result=console._fixed_frame(body)
            if not isinstance(result,list) or len(result)!=len(actions)+1 or any(r.get('native_evidence') is not False or r.get('response',{}).get('result')!='success' for r in result):
                raise Refused('native_client_stimulus_not_completed')
            return {'kind':'operator_control_not_observation','actions':list(actions),'responses':result,'native_evidence':False}
        finally:channel.close()
    finally:ssh.close()
