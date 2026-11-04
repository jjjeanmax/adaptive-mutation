"""Bounded USERS normal traffic over an already-running loopback QEMU console.

No local listening socket, arbitrary command, extra guest NIC or guest SSH is
created. Raw terminal bytes are never printed or saved as observations.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import time
import zlib

from operator_contract import (Refused, TARGETS, select_process, validate_guest_identity, validate_normal_result,
                               EXERCISE_CLIENT_SHA256, EXERCISE_MODES, digest, validate_exercise_result)

# This fixed read-only program is sent to pinned EVE SSH. No user strings are
# interpolated, and raw argv remain internal to validation rather than output.
REMOTE_INVENTORY = r'''import ipaddress,json,os,pathlib
records=[]
host_netns=os.readlink('/proc/1/ns/net')
if os.readlink('/proc/self/ns/net')!=host_netns:raise SystemExit('Inventory is not in the host network namespace')
for entry in pathlib.Path('/proc').iterdir():
 if not entry.name.isdigit():continue
 try:
  raw=(entry/'cmdline').read_bytes()
  if len(raw)>65536:continue
  argv=[item.decode('utf-8','strict') for item in raw.split(b'\0') if item]
  if not argv or not argv[0].endswith('/qemu-system-x86_64'):continue
  stat=(entry/'stat').read_text().rsplit(')',1)[1].split()
  sockets=set()
  for fd in (entry/'fd').iterdir():
   try:
    value=os.readlink(fd)
    if value.startswith('socket:['):sockets.add(value[8:-1])
   except FileNotFoundError:pass
  listeners=[]
  for name in ('tcp','tcp6'):
   for line in (entry/'net'/name).read_text().splitlines()[1:]:
    fields=line.split()
    if fields[3]!='0A' or fields[9] not in sockets:continue
    address,port=fields[1].split(':')
    octets=bytes.fromhex(address)
    octets=octets[::-1] if name=='tcp' else b''.join(octets[i:i+4][::-1] for i in range(0,16,4))
    listeners.append({'host':str(ipaddress.ip_address(octets)),'port':int(port,16)})
  records.append({'pid':int(entry.name),'start_ticks':int(stat[19]),'argv':argv,
    'exe':os.readlink(entry/'exe'),'root':os.readlink(entry/'root'),'cwd':os.readlink(entry/'cwd'),
    'netns':os.readlink(entry/'ns/net'),'host_netns':host_netns,
    'listeners':listeners})
 except FileNotFoundError:continue
 if len(records)>24:raise SystemExit('Too many QEMU processes')
print(json.dumps(records))
'''

IDENTITY_PROGRAM = "import json,os,pathlib,pwd,subprocess; print(json.dumps({'hostname':pathlib.Path('/etc/hostname').read_text().strip(),'user':pwd.getpwuid(os.geteuid()).pw_name,'uid':os.geteuid(),'interfaces':json.loads(subprocess.check_output(['ip','-j','address']))}))"
NORMAL_COMMAND = "/usr/bin/timeout --signal=TERM --kill-after=2 30s /usr/bin/python3 /opt/lab02-operator/normal_client.py --credentials /home/lab02/.config/lab02-normal/users.json --ca /opt/lab02-operator/client-trust-ca.crt --username "
POWEROFF_PROGRAM = "import json,subprocess; subprocess.run(['sudo','-n','systemd-run','--quiet','--unit=lab02-operator-poweroff','--on-active=3s','/sbin/poweroff'],check=True); print(json.dumps({'shutdown_scheduled':True,'delay_s':3}))"
POWEROFF_COMMAND = "/usr/bin/python3 -c " + shlex.quote(POWEROFF_PROGRAM)
READINESS_PROGRAM = """import hashlib,importlib.util,json,os,pathlib,socket,sys
result={'python':sys.version.split()[0],'requests_available':importlib.util.find_spec('requests') is not None,'files':{},'dns':{}}
for name in ['/opt/lab02-operator/normal_client.py','/opt/lab02-operator/client-trust-ca.crt','/home/lab02/.config/lab02-normal/users.json']:
 p=pathlib.Path(name)
 try:
  s=p.stat();v={'mode':oct(s.st_mode & 0o777),'uid':s.st_uid,'readable':os.access(p,os.R_OK),'symlink':p.is_symlink()}
  if name.startswith('/opt/') and v['readable']:v['sha256']=hashlib.sha256(p.read_bytes()).hexdigest()
 except OSError as e:v={'error':type(e).__name__}
 result['files'][name]=v
try:result['dns']={'addresses':sorted({r[4][0] for r in socket.getaddrinfo('api.lab.test',443,type=socket.SOCK_STREAM)})}
except OSError as e:result['dns']={'error':type(e).__name__}
try:
 import requests
 session=requests.Session();session.trust_env=False
 response=session.get('https://api.lab.test/api/session',verify='/opt/lab02-operator/client-trust-ca.crt',timeout=4)
 result['https_probe']={'method':'GET','route':'/api/session','status':response.status_code}
except Exception as e:result['https_probe']={'error':type(e).__name__}
print(json.dumps(result))"""
READINESS_COMMAND = "/usr/bin/timeout --signal=TERM --kill-after=2 8s /usr/bin/python3 -c " + shlex.quote(READINESS_PROGRAM)
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")


def exercise_commands():
    source = Path(__file__).resolve().parents[1] / "corporate-services/exercise_client.py"
    if source.is_symlink() or not source.is_file() or source.stat().st_nlink != 1:
        raise Refused("reviewed_exercise_source_required")
    raw = source.read_bytes().replace(b"\r\n", b"\n")
    if digest(raw) != EXERCISE_CLIENT_SHA256:raise Refused("reviewed_exercise_source_changed")
    payload = base64.b64encode(zlib.compress(raw, 9)).decode("ascii")
    program = ("import base64,zlib;exec(compile(zlib.decompress(base64.b64decode(" + repr(payload)
               + ",validate=True)),'<lab02-fixed-https-exercise>','exec'),{'__name__':'__main__'})")
    commands = {mode: "/usr/bin/timeout --signal=TERM --kill-after=2 30s /usr/bin/python3 -c "
                + shlex.quote(program) + " --mode " + mode for mode in EXERCISE_MODES}
    # Leave room for the nonce frame below the Linux canonical TTY line limit.
    if any(len(command.encode("ascii")) > 3400 for command in commands.values()):
        raise Refused("exercise_console_line_limit")
    return commands


class TelnetDecoder:
    def __init__(self):
        self.state = "data"
        self.command = None

    def feed(self, data):
        plain, replies = bytearray(), bytearray()
        for byte in data:
            if self.state == "data":
                if byte == 255:self.state = "iac"
                else:plain.append(byte)
            elif self.state == "iac":
                if byte == 255:plain.append(byte);self.state = "data"
                elif byte in (251, 252, 253, 254):self.command = byte;self.state = "option"
                elif byte == 250:self.state = "subnegotiation"
                else:self.state = "data"
            elif self.state == "option":
                if self.command == 251:replies.extend((255, 254, byte))
                elif self.command == 253:replies.extend((255, 252, byte))
                self.state = "data"
            elif self.state == "subnegotiation":
                if byte == 255:self.state = "subnegotiation_iac"
            elif self.state == "subnegotiation_iac":
                self.state = "data" if byte == 240 else "subnegotiation"
        return bytes(plain), bytes(replies)


def inventory(ssh):
    stdin, stdout, stderr = ssh.exec_command("python3 -", timeout=10)
    stdin.write(REMOTE_INVENTORY)
    stdin.channel.shutdown_write()
    data = stdout.read(262145)
    if len(data) > 262144 or stdout.channel.recv_exit_status() != 0:
        raise Refused("qemu_inventory_failed")
    try:
        value = json.loads(data)
    except (ValueError, UnicodeError):
        raise Refused("qemu_inventory_invalid") from None
    if not isinstance(value, list) or len(value) > 24:
        raise Refused("qemu_inventory_invalid")
    return value


class Console:
    def __init__(self, channel):
        self.channel = channel
        self.decoder = TelnetDecoder()
        self.commands = 0

    def read_until(self, predicate, timeout):
        deadline = time.monotonic() + timeout
        data = bytearray()
        while time.monotonic() < deadline:
            if self.channel.recv_ready():
                raw = self.channel.recv(4096)
                if not raw:raise Refused("console_closed")
                plain, replies = self.decoder.feed(raw)
                if replies:self.channel.sendall(replies)
                data.extend(plain)
                if len(data) > 65536:raise Refused("console_output_limit")
                text = ANSI.sub("", data.decode("utf-8", "replace")).replace("\r\n", "\n").replace("\r", "\n")
                result = predicate(text)
                if result is not None:return result
            elif self.channel.closed:
                raise Refused("console_closed")
            else:time.sleep(0.03)
        raise Refused("console_deadline")

    def idle_prompt(self, hostname):
        # Wake an exclusively controlled idle shell; never send Ctrl-C, a login
        # name or a password, and never interrupt a foreground task.
        self.channel.sendall(b"\r")
        pattern = re.compile(r"(?:^|\n)lab02@" + re.escape(hostname) + r":[^\n$#]*\$ ?$")
        self.read_until(lambda text: True if pattern.search(text) else None, 10)

    def execute(self, command, timeout):
        allowed = {"/usr/bin/python3 -c " + shlex.quote(IDENTITY_PROGRAM),
                   NORMAL_COMMAND + "alice", NORMAL_COMMAND + "bob", POWEROFF_COMMAND, READINESS_COMMAND}
        if command not in allowed and command not in exercise_commands().values():
            raise Refused("operator_command_not_allowlisted")
        if not 0 < timeout <= 35:raise Refused("operator_deadline_limit")
        if self.commands >= 2:raise Refused("operator_command_limit")
        self.commands += 1
        nonce = secrets.token_hex(16)
        start, end = "__LAB02_OP_" + nonce + "_BEGIN__", "__LAB02_OP_" + nonce + "_END__"
        frame = ("printf '%s\\n' " + shlex.quote(start) + "; " + command
                 + "; _lab02_rc=$?; printf '\\n%s:%s\\n' " + shlex.quote(end) + ' "$_lab02_rc"')
        self.channel.sendall(frame.encode("ascii") + b"\r")
        pattern = re.compile(r"(?:^|\n)" + re.escape(start) + r"\n(.*?)\n" + re.escape(end) + r":([0-9]{1,3})(?:\n|$)", re.S)
        def completed(text):
            match = pattern.search(text)
            return (match[1], int(match[2])) if match else None
        payload, code = self.read_until(completed, timeout)
        if code != 0:raise Refused("bounded_guest_command_failed")
        try:return json.loads(payload.strip())
        except ValueError:raise Refused("unexpected_guest_result") from None


def connect(args):
    if args.host not in ("192.168.125.10", "192.168.125.129"):
        raise Refused("unsupported_eve_host")
    import paramiko
    path = Path(args.known_hosts)
    if not path.is_file() or path.is_symlink():raise Refused("pinned_host_file_required")
    options = {"hostname": args.host, "username": "root", "allow_agent": False,
               "look_for_keys": False, "timeout": 10, "banner_timeout": 10, "auth_timeout": 10}
    if args.ssh_key:options["key_filename"] = args.ssh_key
    elif args.password_env:
        if args.password_env != "LAB02_EVE_OPERATOR_PASSWORD":raise Refused("unsupported_secret_environment_name")
        options["password"] = os.environ.get(args.password_env)
        if not options["password"]:raise Refused("operator_password_missing")
    else:options["password"] = getpass.getpass("EVE SSH password (not recorded): ")
    client = paramiko.SSHClient()
    client.load_host_keys(str(path))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(**options)
    return client


def run(args):
    if args.action not in ("inventory", "health", "normal", "poweroff", "readiness", "exercise") or args.node not in TARGETS:
        raise Refused("unsupported_operator_action")
    if args.username not in ("alice", "bob"):raise Refused("unsupported_normal_user")
    if args.action == "normal" and args.node != 6:raise Refused("normal_traffic_only_from_users")
    if args.action == "readiness" and args.node != 6:raise Refused("client_readiness_only_from_users")
    if args.action == "exercise":
        if args.node != 6 or args.username != "alice":raise Refused("exercise_only_from_users_own_alice_context")
        if getattr(args, "mode", "normal") not in EXERCISE_MODES:raise Refused("unsupported_exercise_mode")
    ssh = connect(args)
    try:
        selected = select_process(inventory(ssh), args.node)
        result = {"kind": "operator_control_not_observation", "started_utc": datetime.now(timezone.utc).isoformat(),
                  "process": selected, "action": args.action}
        if args.action == "inventory":return result
        # Recheck start ticks and endpoint before opening the discovered port.
        if select_process(inventory(ssh), args.node) != selected:raise Refused("qemu_changed_before_console")
        channel = ssh.get_transport().open_channel("direct-tcpip", ("127.0.0.1", selected["serial"]["port"]), ("127.0.0.1", 0), timeout=10)
        try:
            console = Console(channel)
            console.idle_prompt(TARGETS[args.node]["hostname"])
            value = console.execute("/usr/bin/python3 -c " + shlex.quote(IDENTITY_PROGRAM), 10)
            result["guest"] = validate_guest_identity(value, args.node)
            if args.action == "normal":
                result["transactions"] = validate_normal_result(console.execute(NORMAL_COMMAND + args.username, 35))
            if args.action == "readiness":
                result["client_readiness"] = console.execute(READINESS_COMMAND, 12)
            if args.action == "exercise":
                mode = getattr(args, "mode", "normal")
                result["exercise_mode"] = mode
                result["exercise_source_sha256"] = EXERCISE_CLIENT_SHA256
                result["transactions"] = validate_exercise_result(console.execute(exercise_commands()[mode], 35), mode)
            if args.action == "poweroff":
                requested = console.execute(POWEROFF_COMMAND, 10)
                if requested != {"shutdown_scheduled": True, "delay_s": 3}:raise Refused("unexpected_poweroff_request")
                result["shutdown_request"] = requested
                result["stopped_process_verified"] = False
            result["completed_utc"] = datetime.now(timezone.utc).isoformat()
            return result
        finally:channel.close()
    finally:ssh.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inventory", "health", "normal", "poweroff", "readiness", "exercise"))
    parser.add_argument("--node", required=True, type=int, choices=(6, 7))
    parser.add_argument("--host", choices=("192.168.125.10", "192.168.125.129"), default="192.168.125.10")
    parser.add_argument("--known-hosts", required=True)
    auth = parser.add_mutually_exclusive_group()
    auth.add_argument("--ssh-key")
    auth.add_argument("--password-env", choices=("LAB02_EVE_OPERATOR_PASSWORD",))
    parser.add_argument("--username", choices=("alice", "bob"), default="alice")
    parser.add_argument("--mode", choices=EXERCISE_MODES, default="normal", help="Closed development stimulus; used only by exercise, never sent as an observation label")
    args = parser.parse_args()
    try:print(json.dumps(run(args), indent=2))
    except Exception as exc:
        # Transport/console exceptions can contain raw terminal context. Never
        # print exception strings except our fixed public refusal codes.
        reason = str(exc) if isinstance(exc, Refused) else type(exc).__name__
        print(json.dumps({"kind": "operator_control_not_observation", "status": "refused", "reason": reason}))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
