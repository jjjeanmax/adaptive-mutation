"""Additive persistent-root acquisition TCB; no cache or source modification.

One bounded root worker executes the unchanged frozen root_snapshot for EVERY
query, including both complete interpreter reads and all custody/hash checks.
Its framed outcome is not a standalone SSH process exit. Original native JSON
and the genuine V3a first-acquisition receipt still feed the unchanged series
and receiver. Importing this module starts nothing.
"""
from __future__ import annotations
import base64
import hashlib
import json
import math
from pathlib import Path
import re
import shlex
import threading
import time
import uuid

from native_clock_channel_v4 import canonical, durable_write, require, sha
from native_development_collection_v4 import native_providers

SOURCE_PINS = {
    "capture_v3.py":"cb50871d867df26afe638bed5ab73c491d670ecedfddbe9cc76b02e0cdf1e06c",
    "contract_v3.py":"b7d6a0d11dafca33454d0fae85b56a0c288d4c7b64199bdbd8bdf2e82650194a",
    "evidence_v3.py":"68aa3176787eac78cd5cdc9c19da00e6c8a8aefee96a9dc4456ce59f34488286",
    "native_service_v3.py":"b825ee8d49900175cdc6415285e03120c151a41bc03643784164f9f5edb42ce1",
    "producer_v3.py":"778d3bc5c22e27bde2f804ca34e7f5e17e76f8fe88bae8a0f9e4f0af939b2eb7",
    "lab02-data-agent-v3.service":"2c8cc1ee122d8873ca6b13099c77a4e674579d6a03710479861195bca915ab35",
    "lab02-native-capture-v3.service":"1eb26a629a6ca6dc34894a2fec2d33c7f522e2aa90551fb0b9dff511295d05d0",
}
MAX_REPLY = 24*1024*1024
MAX_FRAME = 8192
MAX_QUERIES = 32
WORKER_TIMEOUT_SECONDS = 90

_WORKER_BODY = r'''
import hashlib,json,os,pathlib,stat,sys,time,uuid
def need(ok,reason):
 if not ok:raise ValueError(reason)
def canon(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')
def digest(raw):return hashlib.sha256(raw).hexdigest()
def emit(value):sys.stdout.buffer.write(canon(value)+b'\n');sys.stdout.buffer.flush()
nonce,asset,boot=sys.argv[1:];need(str(uuid.UUID(nonce))==nonce and asset in('DMZ','INTERNAL'),'fixed_worker_invocation_required')
need(os.name=='posix'and os.geteuid()==0,'actual_root_worker_required')
need(pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()==boot,'actual_worker_boot_changed')
code=pathlib.Path('/opt/lab02/native-state-sensor-v3')
for name,pin in FROZEN_SOURCE_PINS.items():
 path=code/name;need(path.resolve(strict=True)==path,'canonical_frozen_worker_source_required')
 for parent in path.parents:
  s=parent.lstat();need(stat.S_ISDIR(s.st_mode)and s.st_uid==0 and not s.st_mode&0o022,'protected_worker_import_ancestor_required')
 s=path.lstat();need(stat.S_ISREG(s.st_mode)and s.st_uid==0 and s.st_gid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o644,'frozen_worker_import_custody_required')
 need(digest(path.read_bytes())==pin,'frozen_worker_import_pin_changed')
sys.dont_write_bytecode=True;sys.path.insert(0,str(code))
import capture_v3 as capture,contract_v3 as contract
need(pathlib.Path(capture.__file__).resolve()==code/'capture_v3.py'and capture.source_pins()==FROZEN_SOURCE_PINS,'frozen_root_reader_import_changed')
os.chdir(code);identity=contract.process_identity();argv=pathlib.Path('/proc/self/cmdline').read_bytes().split(b'\0')
need(argv[:4]==[b'/usr/bin/python3',b'-u',b'-B',b'-c']and len(argv)==9 and argv[-1]==b''
 and argv[5:8]==[v.encode('ascii')for v in(nonce,asset,boot)],'actual_worker_argv_differs')
worker={'worker_nonce':nonce,'asset_id':asset,'boot_id':boot,'pid':os.getpid(),'start_ticks':identity['start_ticks'],
 'uid':os.geteuid(),'worker_source_sha256':digest(argv[4]),'worker_argv_sha256':digest(pathlib.Path('/proc/self/cmdline').read_bytes())}
emit({'schema_version':4,'kind':'native_persistent_root_worker_ready_v4c','worker':worker,
 'source_sha256':FROZEN_SOURCE_PINS,'max_queries':32,'external_timeout_seconds':90,
 'snapshot_validation_cache':False,'per_query_success_is_SSH_exit':False})
previous=0
def frozen_snapshot_body(query):
 started=time.time();mono=time.monotonic_ns()
 # Deliberately call the unchanged reader for every query; do not memoize.
 value=capture.root_snapshot(query)
 ended=time.time();duration=time.monotonic_ns()-mono
 body=json.dumps(value,sort_keys=True,separators=(',',':')).encode('ascii')+b'\n'
 need(0<len(body)<=24*1024*1024,'bounded_unchanged_native_reply_required')
 return body,started,ended,duration
try:
 while True:
  raw=sys.stdin.buffer.readline(32769)
  if not raw:break
  need(raw.endswith(b'\n')and len(raw)<=32768,'bounded_complete_worker_request_required')
  packet=contract.strict_json(raw)
  if packet=={'kind':'native_root_worker_stop_v4c','worker_nonce':nonce,'last_query_id':previous}:break
  need(isinstance(packet,dict)and set(packet)=={'kind','worker_nonce','query_id','query'}and packet['kind']=='native_root_worker_query_v4c'
   and packet['worker_nonce']==nonce and type(packet['query_id'])is int and packet['query_id']==previous+1<=32,'worker_query_sequence_or_nonce_differs')
  query=packet['query'];need(isinstance(query,dict)and query.get('asset_id')==asset and query.get('boot_id')==boot and query.get('source_sha256')==FROZEN_SOURCE_PINS,'worker_source_role_or_pins_differ')
  previous=packet['query_id'];query_sha=digest(canon(query))
  # No patched helper, cached file, reused snapshot, or skipped full ELF read.
  body,started,ended,duration=frozen_snapshot_body(query)
  emit({'schema_version':4,'kind':'native_root_worker_payload_header_v4c','worker':worker,'query_id':previous,
   'query_sha256':query_sha,'capture_bytes':len(body),'capture_sha256':digest(body),
   'snapshot_started_epoch':started,'snapshot_finished_epoch':ended,'snapshot_duration_ns':duration})
  sys.stdout.buffer.write(body);sys.stdout.buffer.flush()
  emit({'schema_version':4,'kind':'native_root_worker_query_outcome_v4c','worker':worker,'query_id':previous,
   'query_sha256':query_sha,'capture_sha256':digest(body),'reader_returned_normally':True,
   'per_query_success_is_SSH_exit':False,'payload_written_epoch':time.time()})
  del body
 emit({'schema_version':4,'kind':'native_root_worker_closed_v4c','worker':worker,'completed_queries':previous})
except BaseException as error:
 emit({'schema_version':4,'kind':'native_root_worker_failed_v4c','worker':worker,'last_query_id':previous,
  'error_type':type(error).__name__,'no_automatic_retry':True})
 raise SystemExit(21)
'''
WORKER_SOURCE = "FROZEN_SOURCE_PINS="+repr(SOURCE_PINS)+"\n"+_WORKER_BODY
WORKER_SHA256 = sha(WORKER_SOURCE.encode("utf-8"))

# This optional postflight reads only the one already attested worker PID. It
# does not signal a process, reconnect, or retry a source query after HOLD.
WORKER_EXIT_PROBE = r'''
import hashlib,json,os,pathlib,sys
expected=json.load(sys.stdin)['worker'];boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
if os.geteuid()!=0 or boot!=expected['boot_id']:raise SystemExit(3)
pid=expected['pid'];path=pathlib.Path('/proc')/str(pid);state='owned_worker_still_running';actual_ticks=None
try:
 fields=(path/'stat').read_text().rsplit(')',1)[1].split();actual_ticks=int(fields[19])
 if actual_ticks!=expected['start_ticks']:state='original_worker_exited_PID_reused'
 else:
  argv=(path/'cmdline').read_bytes()
  if hashlib.sha256(argv).hexdigest()!=expected['worker_argv_sha256']:state='same_worker_PID_identity_changed_HOLD'
except FileNotFoundError:state='original_worker_exited_PID_absent'
print(json.dumps({'kind':'native_persistent_root_worker_exit_probe_v4c','boot_id':boot,'worker':expected,
 'observed_start_ticks':actual_ticks,'state':state,'actual_original_worker_exit_verified':state in
 ('original_worker_exited_PID_reused','original_worker_exited_PID_absent'),'no_signal_or_source_actions':True},sort_keys=True,separators=(',',':')),flush=True)
'''


class PartialFrameRead(ValueError):
    def __init__(self, partial, original):
        super().__init__("persistent_root_partial_read_"+type(original).__name__)
        self.partial = partial


class _FramedReader:
    """Raw channel framing; one shared buffer preserves coalesced packets."""
    def __init__(self, channel, wall_ns=time.time_ns, perf_ns=time.perf_counter_ns):
        self.channel, self.buffer = channel, bytearray()
        self.wall_ns, self.perf_ns = wall_ns, perf_ns
        self.last_received_epoch = self.last_received_perf_ns = None

    def _receive(self, maximum):
        chunk = self.channel.recv(maximum)
        # Timestamp the actual raw channel read, including a coalesced capture
        # body. Header parsing/fsync must not move its first-receipt time later.
        self.last_received_epoch = self.wall_ns()/1e9
        self.last_received_perf_ns = self.perf_ns()
        return chunk

    def line(self, maximum=MAX_FRAME):
        while b"\n" not in self.buffer and len(self.buffer) <= maximum:
            try:
                chunk = self._receive(min(4096, maximum+1-len(self.buffer)))
            except BaseException as error:
                partial = bytes(self.buffer); self.buffer.clear()
                raise PartialFrameRead(partial, error) from error
            if not chunk:
                break
            require(isinstance(chunk, bytes), "binary_persistent_worker_channel_required")
            self.buffer.extend(chunk)
        end = self.buffer.find(b"\n")
        take = end+1 if end >= 0 else len(self.buffer)
        raw = bytes(self.buffer[:take]); del self.buffer[:take]
        return raw

    def body(self, expected):
        raw = bytearray(self.buffer[:expected]); del self.buffer[:len(raw)]
        while len(raw) < expected:
            try:
                chunk = self._receive(min(1024*1024, expected-len(raw)))
            except BaseException as error:
                raise PartialFrameRead(bytes(raw), error) from error
            if not chunk:
                break
            require(isinstance(chunk, bytes), "binary_persistent_worker_body_required")
            raw.extend(chunk)
        return bytes(raw)


class PersistentNativeRootV4c:
    """One authenticated root worker. No source/VM/service activity is generated.

    Caller owns its pinned SSH connection and must require verified worker exit
    before rotating source epochs. Protocol uncertainty always leaves HOLD;
    no reconnect/retry or fallback to a synthetic standalone exit is provided.
    """
    def __init__(self, connection, asset, boot, directory, reference_clock_id, *,
            expected_host_key_fingerprint, wall_ns=time.time_ns,
            perf_ns=time.perf_counter_ns, worker_nonce=None):
        capture, _ = native_providers()
        require(capture.source_pins() == SOURCE_PINS, "frozen_persistent_native_source_changed")
        require(asset in ("DMZ", "INTERNAL") and str(uuid.UUID(boot)) == boot,
                "actual_native_worker_role_and_boot_required")
        transport = connection.get_transport()
        require(transport is not None and transport.is_active() and transport.is_authenticated(),
                "authenticated_persistent_root_connection_required")
        actual = "SHA256:"+base64.b64encode(hashlib.sha256(transport.get_remote_server_key().asbytes()).digest()).decode().rstrip("=")
        require(actual == expected_host_key_fingerprint, "persistent_root_host_key_differs")
        self.connection, self.asset, self.boot = connection, asset, boot
        self.expected_host_key_fingerprint = expected_host_key_fingerprint
        self.reference_clock_id, self.wall_ns, self.perf_ns = reference_clock_id, wall_ns, perf_ns
        self.nonce = worker_nonce or str(uuid.uuid4())
        require(str(uuid.UUID(self.nonce)) == self.nonce, "canonical_worker_nonce_required")
        self.directory = Path(directory).resolve()
        require(not self.directory.exists() and self.directory.parent.is_dir(), "new_worker_metadata_directory_required")
        self.directory.mkdir(mode=0o700)
        self.sequence, self.failed, self.closed = 0, False, False
        self._lock, self.worker = threading.Lock(), None
        command = "sudo -n -- /usr/bin/timeout --signal=TERM --kill-after=2 90s /usr/bin/python3 -u -B -c "+shlex.quote(WORKER_SOURCE)
        command += " "+" ".join(shlex.quote(v) for v in (self.nonce, asset, boot))
        expected_argv = ["/usr/bin/python3", "-u", "-B", "-c", WORKER_SOURCE, self.nonce, asset, boot]
        expected_argv_sha256 = sha(b"\0".join(v.encode("utf-8")for v in expected_argv)+b"\0")
        self._save("worker-intent.json", {"kind":"explicit_persistent_native_root_TCB_invocation_v4c",
            "worker_nonce":self.nonce, "asset_id":asset, "boot_id":boot,
            "source_sha256":SOURCE_PINS, "worker_source_sha256":WORKER_SHA256,
            "expected_worker_argv_sha256":expected_argv_sha256, "command_sha256":sha(command.encode()),
            "external_timeout_seconds":WORKER_TIMEOUT_SECONDS, "reference_clock_id":reference_clock_id,
            "no_snapshot_validation_cache":True, "not_standalone_reader_process":True})
        before, mono = self.wall_ns()/1e9, self.perf_ns()
        self.stdin, stdout, self.stderr = connection.exec_command(command, timeout=8)
        self.channel = stdout.channel; self.reader = _FramedReader(self.channel, self.wall_ns, self.perf_ns)
        try:
            try:
                raw = self.reader.line()
            except PartialFrameRead as error:
                durable_write(self.directory/"worker-ready-partial.raw", error.partial)
                raise
            received, duration = self.reader.last_received_epoch, self.reader.last_received_perf_ns-mono
            durable_write(self.directory/"worker-ready.raw", raw)
            self._save("worker-ready-first-receipt.json", {"reference_before_epoch":before,
                "reference_received_epoch":received, "qpc_duration_ns":duration,
                "raw_sha256":sha(raw), "expected_worker_source_sha256":WORKER_SHA256})
            value = self._parse_line(raw)
            require(set(value) == {"schema_version", "kind", "worker", "source_sha256", "max_queries", "external_timeout_seconds", "snapshot_validation_cache", "per_query_success_is_SSH_exit"}
                    and type(value["schema_version"]) is int and value["schema_version"] == 4
                    and value["kind"] == "native_persistent_root_worker_ready_v4c"
                    and value["source_sha256"] == SOURCE_PINS and value["max_queries"] == MAX_QUERIES
                    and value["external_timeout_seconds"] == WORKER_TIMEOUT_SECONDS
                    and all(type(value[k]) is int for k in ("max_queries", "external_timeout_seconds"))
                    and value["snapshot_validation_cache"] is value["per_query_success_is_SSH_exit"] is False,
                    "pinned_persistent_root_ready_required")
            w = value["worker"]
            require(set(w) == {"worker_nonce", "asset_id", "boot_id", "pid", "start_ticks", "uid", "worker_source_sha256", "worker_argv_sha256"}
                    and w["worker_nonce"] == self.nonce and w["asset_id"] == asset and w["boot_id"] == boot
                    and type(w["uid"]) is int and w["uid"] == 0 and
                    all(type(w[k]) is int and w[k] > 0 for k in ("pid", "start_ticks"))
                    and w["worker_source_sha256"] == WORKER_SHA256 and w["worker_argv_sha256"] == expected_argv_sha256,
                    "actual_root_worker_process_identity_required")
            require(not self.reader.buffer, "unsolicited_persistent_root_data_after_ready")
            self.worker = w
        except BaseException:
            self.failed = True
            self._save("worker-ready-HOLD.json", {"kind":"persistent_worker_start_identity_unresolved_v4c",
                "worker_nonce":self.nonce, "no_source_rotation_until_actual_exit_verified":True,
                "external_timeout_seconds":WORKER_TIMEOUT_SECONDS})
            self.channel.close()
            raise

    def _save(self, name, value):
        durable_write(self.directory/name, canonical(value)+b"\n")

    @staticmethod
    def _parse_line(raw):
        capture, _ = native_providers()
        require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_FRAME and raw.endswith(b"\n")
                and not raw.endswith(b"\r\n"), "bounded_exact_worker_frame_required")
        return capture.c.strict_json(raw)

    def _identity(self, frame, query_id=None):
        require(frame.get("worker") == self.worker, "persistent_worker_identity_changed")
        if query_id is not None:
            require(type(frame.get("query_id")) is int and frame["query_id"] == query_id,
                    "persistent_worker_query_replay_or_reorder")

    def collect(self, query, *, output_directory):
        capture, _ = native_providers()
        require(not self.closed and not self.failed and self.sequence < MAX_QUERIES,
                "open_unfailed_bounded_worker_required")
        if not self._lock.acquire(blocking=False):
            self.failed = True
            raise ValueError("one_outstanding_native_query_per_worker_required")
        folder = None
        raw = None
        try:
            folder = Path(output_directory).resolve(strict=True)
            require(folder.is_dir() and not any(folder.iterdir()), "new_empty_native_poll_directory_required")
            require(query.get("asset_id") == self.asset and query.get("boot_id") == self.boot and
                    query.get("source_sha256") == SOURCE_PINS, "persistent_native_enrolled_query_required")
            self.sequence += 1; query_id = self.sequence; query_sha = sha(canonical(query))
            packet = canonical({"kind":"native_root_worker_query_v4c", "worker_nonce":self.nonce,
                "query_id":query_id, "query":query})+b"\n"
            require(len(packet) <= 32768, "bounded_persistent_root_query_required")
            durable_write(folder/"worker-query.json", packet)
            before, mono = self.wall_ns()/1e9, self.perf_ns()
            self.stdin.write(packet.decode("ascii")); self.stdin.flush()
            try:
                header_raw = self.reader.line()
            except PartialFrameRead as error:
                durable_write(folder/"worker-header-partial.raw", error.partial)
                raise
            durable_write(folder/"worker-header.raw", header_raw)
            header = self._parse_line(header_raw)
            if header.get("kind") == "native_root_worker_failed_v4c":
                self._identity(header)
                require(header.get("last_query_id") == query_id, "failed_worker_query_ID_differs")
                raise ValueError("unchanged_native_root_snapshot_failed")
            self._identity(header, query_id)
            require(set(header) == {"schema_version", "kind", "worker", "query_id", "query_sha256", "capture_bytes", "capture_sha256", "snapshot_started_epoch", "snapshot_finished_epoch", "snapshot_duration_ns"}
                    and type(header["schema_version"]) is int and header["schema_version"] == 4 and header["kind"] == "native_root_worker_payload_header_v4c"
                    and header["query_sha256"] == query_sha and type(header["capture_bytes"]) is int
                    and 0 < header["capture_bytes"] <= MAX_REPLY
                    and re.fullmatch(r"[0-9a-f]{64}", header["capture_sha256"]), "native_worker_header_required")
            require(all(type(header[k]) in (int, float) and math.isfinite(header[k]) for k in
                    ("snapshot_started_epoch", "snapshot_finished_epoch")) and
                    type(header["snapshot_duration_ns"]) is int and header["snapshot_duration_ns"] >= 0 and
                    0 <= header["snapshot_finished_epoch"]-header["snapshot_started_epoch"] and
                    abs(header["snapshot_finished_epoch"]-header["snapshot_started_epoch"]-
                        header["snapshot_duration_ns"]/1e9) <= .05, "worker_snapshot_clock_step_or_number_invalid")
            body_error = None
            try:
                raw = self.reader.body(header["capture_bytes"])
            except PartialFrameRead as error:
                raw, body_error = error.partial, error
            received, elapsed = self.reader.last_received_epoch, self.reader.last_received_perf_ns-mono
            durable_write(folder/"capture.json", raw)
            receipt = {"schema_version":3, "kind":capture.RECEIPT_KIND, "asset_id":self.asset,
                "boot_id":self.boot, "reference_clock_id":self.reference_clock_id,
                "sha256":sha(raw), "bytes":len(raw), "reference_before_epoch":before,
                "reference_received_epoch":received, "qpc_duration_ns":elapsed}
            receipt_raw = canonical(receipt)+b"\n"
            durable_write(folder/"receipt.json", receipt_raw)
            # Payload and first receipt are durable before the transport footer
            # or capture body is semantically interpreted.
            require(body_error is None and len(raw) == header["capture_bytes"],
                    "native_worker_partial_payload_original_retained")
            try:
                footer_raw = self.reader.line()
            except PartialFrameRead as error:
                durable_write(folder/"worker-footer-partial.raw", error.partial)
                raise
            durable_write(folder/"worker-footer.raw", footer_raw)
            footer = self._parse_line(footer_raw); self._identity(footer, query_id)
            require(set(footer) == {"schema_version", "kind", "worker", "query_id", "query_sha256", "capture_sha256", "reader_returned_normally", "per_query_success_is_SSH_exit", "payload_written_epoch"}
                    and type(footer["schema_version"]) is int and footer["schema_version"] == 4 and footer["kind"] == "native_root_worker_query_outcome_v4c"
                    and footer["query_sha256"] == query_sha and footer["capture_sha256"] == header["capture_sha256"]
                    and footer["reader_returned_normally"] is True and footer["per_query_success_is_SSH_exit"] is False
                    and type(footer["payload_written_epoch"]) in (int, float) and math.isfinite(footer["payload_written_epoch"])
                    and footer["payload_written_epoch"] >= header["snapshot_finished_epoch"]
                    and raw.endswith(b"\n") and sha(raw) == header["capture_sha256"]
                    and not self.reader.buffer, "native_worker_outcome_or_payload_differs")
            require(not self.failed, "concurrent_native_query_attempt_poisoned_worker")
            durable_write(folder/"worker-query-outcome.json", canonical({"kind":"actual_persistent_native_query_outcome_v4c",
                "worker":self.worker, "query_id":query_id, "query_sha256":query_sha,
                "capture_sha256":sha(raw), "first_receipt_sha256":sha(receipt_raw),
                "body_bytes_complete":True, "actual_SSH_worker_exit_known":False,
                "per_query_outcome_is_not_SSH_exit":True})+b"\n")
            return raw, receipt_raw
        except BaseException as error:
            self.failed = True
            hold = (folder/"worker-query-HOLD.json") if folder is not None else self.directory/("query-%03d-HOLD.json" % self.sequence)
            durable_write(hold, canonical({"kind":"persistent_native_transport_HOLD_v4c",
                "query_id":self.sequence, "error_type":type(error).__name__,
                "reason":str(error) if isinstance(error, ValueError) else "native_worker_transport_failed",
                "original_payload_retained":raw is not None, "no_retry_or_reconnect":True})+b"\n")
            raise
        finally:
            self._lock.release()

    def close(self):
        """Verify the actual SSH worker exit; a per-query0 never substitutes."""
        if self.closed:
            return
        require(self._lock.acquire(blocking=False), "cannot_close_worker_during_active_query")
        self.closed = True
        try:
            if self.failed:
                self.stdin.channel.shutdown_write()
                self._save("worker-close-HOLD.json", {"kind":"persistent_root_worker_exit_unresolved_v4c",
                    "worker":self.worker, "no_source_rotation_until_actual_exit_verified":True,
                    "external_timeout_seconds":WORKER_TIMEOUT_SECONDS})
                self.channel.close()
                raise ValueError("failed_worker_actual_exit_requires_separate_pinned_postflight")
            self.stdin.write((canonical({"kind":"native_root_worker_stop_v4c", "worker_nonce":self.nonce,
                "last_query_id":self.sequence})+b"\n").decode("ascii")); self.stdin.flush()
            self.stdin.channel.shutdown_write()
            raw = self.reader.line(); durable_write(self.directory/"worker-closed.raw", raw)
            frame = self._parse_line(raw); self._identity(frame)
            require(set(frame) == {"schema_version", "kind", "worker", "completed_queries"} and
                    type(frame["schema_version"]) is int and frame["schema_version"] == 4 and frame["kind"] == "native_root_worker_closed_v4c" and
                    type(frame["completed_queries"]) is int and frame["completed_queries"] == self.sequence and not self.reader.buffer,
                    "actual_native_worker_close_frame_required")
            suffix = self.reader.body(MAX_FRAME+1)
            errors = self.stderr.read(65537); code = self.channel.recv_exit_status()
            durable_write(self.directory/"worker-close-suffix.raw", suffix)
            durable_write(self.directory/"worker-close-stderr.raw", errors)
            self._save("worker-exit.json", {"kind":"actual_persistent_root_SSH_worker_exit_v4c",
                "worker":self.worker, "actual_SSH_exit_code":code, "stdout_suffix_bytes":len(suffix),
                "stderr_bytes":len(errors), "queries":self.sequence})
            require(code == 0 and not suffix and not errors, "actual_native_worker_exit_not_clean")
        except BaseException as error:
            self.failed = True
            self._save("worker-close-error.json", {"kind":"persistent_root_worker_close_HOLD_v4c",
                "worker":self.worker, "error_type":type(error).__name__,
                "no_source_rotation_until_actual_exit_verified":True})
            raise
        finally:
            self.channel.close(); self._lock.release()

    def verify_failed_worker_exit(self):
        """One read-only postflight after HOLD; a live/unknown worker stays HOLD.

        External timeout remains bounded at90s. Calling this early does not wait
        or kill anything. No source rotation is permitted unless this separate
        original-process observation actually proves exit. Constructor failures
        without a valid ready identity cannot use this method and stay unresolved.
        """
        require(self.failed and self.closed and self.worker is not None,
                "closed_failed_worker_with_valid_ready_identity_required")
        folder = self.directory/"worker-exit-postflight"
        require(not folder.exists(), "single_exit_postflight_no_automatic_retry")
        folder.mkdir(mode=0o700)
        active = self.connection.get_transport()
        require(active is not None and active.is_active() and active.is_authenticated(),
                "original_authenticated_connection_required_for_exit_postflight")
        actual = "SHA256:"+base64.b64encode(hashlib.sha256(active.get_remote_server_key().asbytes()).digest()).decode().rstrip("=")
        require(actual == self.expected_host_key_fingerprint, "worker_exit_postflight_host_key_changed")
        command = "sudo -n -- /usr/bin/python3 -u -B -c "+shlex.quote(WORKER_EXIT_PROBE)
        before, mono = self.wall_ns()/1e9, self.perf_ns()
        incoming, out, errors = self.connection.exec_command(command, timeout=5)
        try:
            incoming.write((canonical({"worker":self.worker})+b"\n").decode("ascii")); incoming.flush()
            incoming.channel.shutdown_write()
            reader = _FramedReader(out.channel, self.wall_ns, self.perf_ns)
            try:
                raw = reader.line()
            except PartialFrameRead as error:
                durable_write(folder/"reply-partial.raw", error.partial)
                raise
            received, duration = reader.last_received_epoch, reader.last_received_perf_ns-mono
            durable_write(folder/"reply.raw", raw)
            durable_write(folder/"first-receipt.json", canonical({"kind":"actual_native_worker_exit_first_receipt_v4c",
                "reference_before_epoch":before, "reference_received_epoch":received,
                "qpc_duration_ns":duration, "reply_sha256":sha(raw),
                "probe_source_sha256":sha(WORKER_EXIT_PROBE.encode())})+b"\n")
            suffix = reader.body(MAX_FRAME+1); stderr = errors.read(65537)
            code = out.channel.recv_exit_status()
            durable_write(folder/"suffix.raw", suffix); durable_write(folder/"stderr.raw", stderr)
            self._save("worker-exit-postflight-transport.json", {"actual_probe_SSH_exit_code":code,
                "stdout_suffix_bytes":len(suffix), "stderr_bytes":len(stderr)})
            value = self._parse_line(raw)
            require(code == 0 and not suffix and not stderr and set(value) == {
                "kind", "boot_id", "worker", "observed_start_ticks", "state",
                "actual_original_worker_exit_verified", "no_signal_or_source_actions"}
                and value["kind"] == "native_persistent_root_worker_exit_probe_v4c"
                and value["boot_id"] == self.boot and value["worker"] == self.worker
                and value["no_signal_or_source_actions"] is True,
                "pinned_actual_worker_exit_probe_required")
            state = value["state"]; ticks = value["observed_start_ticks"]
            absent = state == "original_worker_exited_PID_absent" and (ticks is None or type(ticks) is int)
            reused = state == "original_worker_exited_PID_reused" and type(ticks) is int and ticks > 0 and ticks != self.worker["start_ticks"]
            require(value["actual_original_worker_exit_verified"] is True and (absent or reused),
                    "owned_persistent_worker_alive_or_exit_unresolved_no_rotation")
            self._save("worker-exit-postflight-verified.json", value)
            return value
        finally:
            out.channel.close()
