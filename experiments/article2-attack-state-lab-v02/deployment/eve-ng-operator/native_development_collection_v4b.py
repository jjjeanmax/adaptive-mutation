"""Portable native DEVELOPMENT collection; unchanged V3a reader and admission.

Root supplies authenticated pinned SSH connections and one owned client
controller. This module never creates actors, exports credentials, changes
sources, starts services or assigns attack truth. A permission is not intent.
All component types use the same 12 four-second polls on both native sources.
The original native 32-capsule, 60-second and 128 MiB limits remain unchanged.
"""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
import hashlib
import json
import math
from pathlib import Path
import re
import shlex
import sys
import time
from types import FunctionType, SimpleNamespace
import uuid

HERE = Path(__file__).resolve().parent
NATIVE = HERE.parent/"native-state-sensor-v3"
CAPTURE_SHA = "cb50871d867df26afe638bed5ab73c491d670ecedfddbe9cc76b02e0cdf1e06c"
EVIDENCE_SHA = "68aa3176787eac78cd5cdc9c19da00e6c8a8aefee96a9dc4456ce59f34488286"
ASSETS = ("DMZ", "INTERNAL")
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
from native_clock_channel_v4 import ActualClockChannel, canonical, durable_write, require, sha


def native_providers():
    require(sha((NATIVE/"capture_v3.py").read_bytes()) == CAPTURE_SHA and
            sha((NATIVE/"evidence_v3.py").read_bytes()) == EVIDENCE_SHA,
            "genuine_native_V3a_provider_changed")
    if str(NATIVE) not in sys.path:
        sys.path.insert(0, str(NATIVE))
    import capture_v3 as capture
    import evidence_v3 as evidence
    require(Path(capture.__file__).resolve() == NATIVE/"capture_v3.py" and
            Path(evidence.__file__).resolve() == NATIVE/"evidence_v3.py" and
            evidence._MODULE_SHA == EVIDENCE_SHA, "genuine_native_V3a_provider_shadowed")
    return capture, evidence


@dataclass(frozen=True)
class NativeCollectionPolicyV4b:
    schema_version: int = 4
    kind: str = "prospective_native_development_collection_v4b"
    poll_count: int = 12
    poll_period_seconds: float = 4.0
    maximum_start_jitter_seconds: float = .25
    pre_clock_samples: int = 2
    expected_clock_capsules_per_asset: int = 13
    source_epoch_max_seconds: int = 60
    client_wall_seconds: int = 25
    launch_budget_seconds: int = 5
    max_total_events: int = 10000
    max_series_bytes: int = 128*1024*1024
    max_artifact_bytes: int = 272*1024*1024

    def validate(self):
        expected = asdict(NativeCollectionPolicyV4b())
        require(asdict(self) == expected and all(type(v) is type(expected[k])
                for k, v in asdict(self).items()), "new_native_schedule_requires_new_policy_version")
        require(self.poll_count+1 <= 32 and self.poll_count+2 <= 63 and
                (self.poll_count-1)*self.poll_period_seconds < self.source_epoch_max_seconds and
                self.client_wall_seconds+self.launch_budget_seconds <
                (self.poll_count-1)*self.poll_period_seconds, "unchanged_native_capacity_or_client_horizon_exceeded")
        return self

    @classmethod
    def from_bytes(cls, raw, expected_sha256):
        require(isinstance(raw, bytes) and sha(raw) == expected_sha256,
                "prospective_native_policy_pin_changed")
        value = json.loads(raw)
        require(set(value) == set(asdict(cls())), "closed_native_collection_policy_required")
        return cls(**value).validate()


@dataclass(frozen=True)
class NativeCollectionConfigV4b:
    run_id: str
    component_id: str
    reference_clock_id: str
    expected_host_key_fingerprints: dict

    def validate(self):
        for value in (self.run_id, self.component_id, self.reference_clock_id):
            require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}", value),
                    "explicit_bounded_native_run_component_clock_required")
        require(set(self.expected_host_key_fingerprints) == set(ASSETS) and all(
            re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", pin) for pin in
            self.expected_host_key_fingerprints.values()), "both_independently_reserved_native_SSH_pins_required")
        return self


@dataclass(frozen=True)
class NativeCollectionOutcomeV4b:
    directory: Path
    status: str
    artifact_inventory_sha256: str
    admission_inventory_sha256: str | None
    profile_sha256: str | None
    source_receipt_sha256: str


def _json(path, value):
    durable_write(path, canonical(value)+b"\n")


def _read_pinned(path, digest):
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and
            not getattr(path.lstat(), "st_file_attributes", 0) & 0x400, "nonreparse_regular_native_input_required")
    raw = path.read_bytes()
    require(sha(raw) == digest, "native_independent_input_pin_changed")
    return raw


def load_actual_native_sources(path, digest):
    capture, _ = native_providers()
    receipt = json.loads(_read_pinned(path, digest))
    require(receipt.get("status") == "both_native_listeners_ACTUAL_verified" and
            receipt.get("reference_capture_unit_inactive") is True,
            "actual_both_native_listener_receipt_required")
    sources = receipt["actual_expected_sources"]
    require(set(sources) == set(ASSETS), "both_actual_native_sources_required")
    fields = {"asset_id", "boot_id", "producer_id", "context_enrollment_raw_sha256", "source_sha256",
              "listener_pid", "listener_start_ticks", "invocation_id"}
    for asset, source in sources.items():
        require(set(source) == fields and source["asset_id"] == asset and
                source["source_sha256"] == capture.source_pins(), "actual_native_source_pin_or_role_differs")
        for field in ("boot_id", "producer_id"):
            require(str(uuid.UUID(source[field])) == source[field], "actual_native_source_UUID_required")
        require(re.fullmatch(r"[0-9a-f]{64}", source["context_enrollment_raw_sha256"]) and
                re.fullmatch(r"[0-9a-f]{32}", source["invocation_id"]) and
                all(type(source[f]) is int and source[f] > 0 for f in ("listener_pid", "listener_start_ticks")),
                "actual_native_source_lifecycle_required")
    end = receipt["native_context_activity_not_after_epoch"]
    require(type(end) in (int, float) and math.isfinite(end), "finite_native_context_horizon_required")
    return sources, end


def _validate_connections(connections, config):
    require(set(connections) == set(ASSETS), "both_actual_native_connections_required")
    for asset, connection in connections.items():
        transport = connection.get_transport()
        require(transport is not None and transport.is_active() and transport.is_authenticated(),
                "authenticated_native_root_route_required")
        fingerprint = "SHA256:"+base64.b64encode(hashlib.sha256(
            transport.get_remote_server_key().asbytes()).digest()).decode().rstrip("=")
        require(fingerprint == config.expected_host_key_fingerprints[asset], "reserved_native_host_key_differs")


BASELINE_SCRIPT = r'''
import hashlib,json,os,pathlib,stat,subprocess,sys,time
sys.path.insert(0,'/opt/lab02/native-state-sensor-v3')
import capture_v3 as cap,contract_v3 as c,producer_v3 as p
expected=json.load(sys.stdin)
if os.geteuid()!=0:raise ValueError('root_required')
context_raw=c.trusted_file(p.CONFIG);ctx=p.validate_enrollment(c.strict_json(context_raw))
transport=c.validate_config(c.strict_json(c.trusted_file(c.CONFIG)))
boot=c.process_identity()['boot_id']
state=dict(line.split('=',1)for line in subprocess.check_output(['/usr/bin/systemctl','show',c.UNIT,'--property=MainPID,InvocationID,ActiveState,SubState']).decode().splitlines())
pid=int(state['MainPID']);identity=c.process_identity(pid=pid)
if boot!=expected['boot_id']or c.sha(context_raw)!=expected['context_enrollment_raw_sha256']or ctx['producer_id']!=expected['producer_id']or cap.source_pins()!=expected['source_sha256']:raise ValueError('actual_source_epoch_or_pins_differ')
if state['ActiveState']!='active'or state['SubState']!='running'or pid!=expected['listener_pid']or identity['start_ticks']!=expected['listener_start_ticks']or state['InvocationID']!=expected['invocation_id']:raise ValueError('actual_activated_listener_differs')
path=pathlib.Path('/var/log/audit/audit.log');info=path.lstat()
if not stat.S_ISREG(info.st_mode)or info.st_uid!=0 or info.st_nlink!=1 or info.st_mode&0o022 or path.is_symlink():raise ValueError('audit_baseline_custody')
fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
try:
 actual=os.fstat(fd)
 if(actual.st_dev,actual.st_ino)!=(info.st_dev,info.st_ino):raise ValueError('audit_baseline_path_FD_differs')
 offset=actual.st_size
 if offset and os.pread(fd,1,offset-1)!=b'\n':
  start=max(0,offset-65536);tail=os.pread(fd,offset-start,start);last=tail.rfind(b'\n')
  if last<0:raise ValueError('audit_baseline_no_complete_line_boundary')
  offset=start+last+1
 source_start=time.time()
finally:os.close(fd)
source={'asset_id':ctx['asset_id'],'boot_id':boot,'producer_id':ctx['producer_id'],'context_enrollment_raw_sha256':c.sha(context_raw),'source_sha256':cap.source_pins(),'audit_device':info.st_dev,'audit_inode':info.st_ino,'audit_start_offset':offset,'source_start_epoch':source_start,'python_executable_sha256':c.sha(c.trusted_file(transport['python_executable'],maximum=64*1024*1024)),'issuer_id':ctx['issuer_id'],'public_key_sha256':ctx['public_key_sha256']}
print(json.dumps({'kind':'actual_native_DEVELOPMENT_V4_source_baseline','source':source,'listener_binding':{**identity,'invocation_id':state['InvocationID']},'no_source_event_or_GT_invented':True},sort_keys=True,separators=(',',':')))
'''


def actual_baseline(connection, expected, folder, wall_ns, perf_ns):
    folder.mkdir(mode=0o700)
    _json(folder/"intent.json", {"expected":expected, "fixed_reader_sha256":sha(BASELINE_SCRIPT.encode())})
    before, mono = wall_ns()/1e9, perf_ns()
    incoming, stdout, stderr = connection.exec_command(
        "sudo -n -- /usr/bin/python3 -B -c "+shlex.quote(BASELINE_SCRIPT), timeout=8)
    channel = stdout.channel
    try:
        reader = channel.makefile("rb")
        require(reader.channel is channel, "same_channel_binary_baseline_reader_required")
        incoming.write(canonical(expected).decode()); incoming.flush(); incoming.channel.shutdown_write()
        raw = reader.readline(65537)
        received, elapsed = wall_ns()/1e9, perf_ns()-mono
        durable_write(folder/"reply.raw", raw)
        _json(folder/"first-receipt.json", {"reference_before_epoch":before,
            "reference_received_epoch":received, "qpc_duration_ns":elapsed, "raw_sha256":sha(raw)})
        rest, errors, code = reader.read(1), stderr.read(8193), channel.recv_exit_status()
        _json(folder/"outcome.json", {"exit_code":code, "remainder_bytes":len(rest),
            "stderr_bytes":len(errors), "stderr_sha256":sha(errors)})
        require(not code and not rest and not errors and raw.endswith(b"\n") and len(raw) <= 65536 and
                0 <= received-before and abs(received-before-elapsed/1e9) <= .05,
                "actual_native_baseline_failed")
        value = json.loads(raw)
        require(value["kind"] == "actual_native_DEVELOPMENT_V4_source_baseline" and
                all(value["source"][key] == expected[key] for key in
                    ("asset_id", "boot_id", "producer_id", "context_enrollment_raw_sha256", "source_sha256")),
                "native_baseline_role_context_changed")
        binding = value["listener_binding"]
        require(binding["pid"] == expected["listener_pid"] and binding["start_ticks"] ==
                expected["listener_start_ticks"] and binding["invocation_id"] == expected["invocation_id"],
                "native_baseline_listener_changed")
        return value
    finally:
        channel.close()


class _GenuineNativeRootConnection:
    def __init__(self, connection):
        self.connection = connection
        script = "import sys,json;sys.path.insert(0,'/opt/lab02/native-state-sensor-v3');import capture_v3;print(json.dumps(capture_v3.root_snapshot(json.load(sys.stdin)),sort_keys=True,separators=(',',':')))"
        self.command = "/usr/bin/python3 -B -c "+shlex.quote(script)

    def get_transport(self):
        return self.connection.get_transport()

    def exec_command(self, command, **kwargs):
        require(command == self.command and kwargs == {"timeout":30}, "only_genuine_native_root_reader_allowed")
        return self.connection.exec_command("sudo -n -- "+command, **kwargs)


def _collector(capture, wall_ns, perf_ns):
    """Same genuine code, stamping at original call points in the chosen TCB clock."""
    original = capture.collect_root_poll
    scope = dict(original.__globals__)
    scope["time"] = SimpleNamespace(time=lambda:wall_ns()/1e9, perf_counter_ns=perf_ns)
    result = FunctionType(original.__code__, scope, original.__name__, original.__defaults__, original.__closure__)
    result.__kwdefaults__ = dict(original.__kwdefaults__ or {})
    return result


def _inventory(directory):
    inventory = {}
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink() and not getattr(path.lstat(), "st_file_attributes", 0) & 0x400,
                "native_artifact_reparse_refused")
        if path.is_file():
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda:stream.read(1024*1024), b""):
                    digest.update(chunk)
            inventory[path.relative_to(directory).as_posix()] = {"bytes":path.stat().st_size, "sha256":digest.hexdigest()}
    return inventory


def collect_native_development_v4b(source_receipt_path, *, expected_source_sha256,
        connections, config, policy_raw, expected_policy_sha256, output_directory,
        client_controller, wall_ns=time.time_ns, perf_ns=time.perf_counter_ns,
        perf_counter=time.perf_counter, sleep=time.sleep):
    """Collect before READY, release exactly one owned client, then typed replay.

    Controller methods: clock_sample(query_id)->{accepted:bool,...},
    start()->JSON barrier receipt, release(ready)->JSON launch receipt,
    finish()->JSON bounded run receipt, abort_barrier()->owned cleanup only.
    Root supplies a reviewed actor-specific controller; no shell hooks or keys
    are accepted here. Never rotate source/context while its client is running.
    """
    config.validate(); policy = NativeCollectionPolicyV4b.from_bytes(policy_raw, expected_policy_sha256)
    capture, evidence = native_providers()
    sources, activity_end = load_actual_native_sources(source_receipt_path, expected_source_sha256)
    _validate_connections(connections, config)
    require(all(callable(getattr(client_controller, method, None)) for method in
            ("clock_sample", "start", "release", "finish", "abort_barrier")), "owned_native_client_controller_required")
    origin = wall_ns()/1e9
    require(origin+policy.source_epoch_max_seconds < activity_end, "native_context_horizon_insufficient")
    directory = Path(output_directory).resolve()
    require(not directory.exists() and directory.parent.is_dir(), "new_native_collection_directory_required")
    directory.mkdir(mode=0o700)
    durable_write(directory/"prospective-policy.json", policy_raw)
    _json(directory/"reservation.json", {"schema_version":4, "kind":"prospective_native_component_reservation_v4b",
        "config":asdict(config), "source_receipt_sha256":expected_source_sha256,
        "policy_sha256":expected_policy_sha256, "actual_expected_sources":sources,
        "component_and_actor_permissions_are_not_GT_or_model_features":True})
    clocks, attempts, series, future = {}, [], None, None
    release_future, release_ready, release_record_saved = None, None, False
    profile_sha = admission_sha = None
    status, failure, client_started, client_finished, client_released = "HOLD", None, False, False, False
    pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="native-V4-owned")
    try:
        # Server clocks are independently acquired before source enrollment.
        # Their actual pre-anchors may precede run origin; V3 validates their
        # brackets and requires BOTH source starts after the enrolled origin.
        for asset in ASSETS:
            clocks[asset] = ActualClockChannel(connections[asset], asset, sources[asset]["boot_id"],
                directory/("clock-"+asset), config.reference_clock_id, wall_ns=wall_ns, perf_ns=perf_ns)
            clocks[asset].sample(); clocks[asset].sample(); clocks[asset].capsule()
        origin = wall_ns()/1e9
        require(origin+policy.source_epoch_max_seconds < activity_end, "native_context_horizon_insufficient_after_server_preclock")
        _json(directory/"source-enrollment-origin.json", {"reference_epoch":origin,
            "stage":"after_server_preclock_immediately_before_first_source_baseline",
            "native_source_epoch_limit_seconds":policy.source_epoch_max_seconds})
        baselines = {}
        for asset in ASSETS:
            baselines[asset] = actual_baseline(connections[asset], sources[asset],
                directory/("baseline-"+asset), wall_ns, perf_ns)["source"]
        profile = {"native_delegated_admission_v3":{
            "schema_version":3, "kind":evidence.ENROLLMENT_KIND, "kernel_proof_contract":capture.KERNEL_PROOF_CONTRACT,
            "run_id":config.run_id, "reference_clock_id":config.reference_clock_id, "run_origin_epoch":origin,
            "observer_epoch_id":str(uuid.uuid4()), "provider_sha256":evidence._MODULE_SHA,
            "source_sha256":capture.source_pins(), "sources":baselines,
            "max_events":policy.max_total_events, "max_bytes":policy.max_series_bytes}}
        profile_sha = sha(canonical(profile))
        enrollment = evidence.verify_enrollment(profile, expected_profile_sha256=profile_sha)
        series = capture.DurableNativeAcquisitionSeriesV3(directory/"series", profile)
        collector = _collector(capture, wall_ns, perf_ns)
        # Keep the unchanged four-point private client60s clock support close
        # to its actual bounded run, after server clock/baseline preparation.
        pre = [client_controller.clock_sample("native-V4b-pre-1"), client_controller.clock_sample("native-V4b-pre-2")]
        _json(directory/"client-preclock.json", pre)
        require(all(item.get("accepted") is True for item in pre), "native_client_preclock_refused")
        client_started = True
        _json(directory/"client-barrier.json", client_controller.start())
        barrier_start, anchor, anchor_epoch = perf_counter(), perf_counter(), wall_ns()/1e9
        last_poll = anchor_epoch+(policy.poll_count-1)*policy.poll_period_seconds
        _json(directory/"schedule.json", {"period_seconds":policy.poll_period_seconds, "poll_count":policy.poll_count,
            "reference_anchor_epoch":anchor_epoch, "monotonic_anchor_seconds":anchor,
            "last_scheduled_capture_epoch":last_poll, "retry_or_catchup":False})

        def poll(asset, index):
            folder = directory/("poll-%03d-%s" % (index, asset)); folder.mkdir(mode=0o700)
            raw = receipt = None
            post_clock_started = False
            attempt = {"asset_id":asset, "poll":index, "status":"failed", "started_reference_epoch":wall_ns()/1e9}
            try:
                raw, receipt = collector(evidence.reader_query(enrollment, asset), _GenuineNativeRootConnection(connections[asset]),
                    expected_host_key_fingerprint=config.expected_host_key_fingerprints[asset],
                    reference_clock_id=config.reference_clock_id, output_directory=folder)
                value = json.loads(raw); binding = value["listener_binding"]
                require(binding["pid"] == sources[asset]["listener_pid"] and
                        binding["start_ticks"] == sources[asset]["listener_start_ticks"] and
                        binding["invocation_id"] == sources[asset]["invocation_id"], "live_native_listener_epoch_changed")
                post_clock_started = True
                clocks[asset].sample(); clocks[asset].capsule()
                attempt["status"] = "captured"
            except BaseException as error:
                if raw is None and (folder/"capture.json").exists() and (folder/"receipt.json").exists():
                    raw, receipt = (folder/"capture.json").read_bytes(), (folder/"receipt.json").read_bytes()
                if not post_clock_started:
                    try:
                        clocks[asset].sample(); clocks[asset].capsule()
                        attempt["post_failure_clock_retained"] = True
                    except BaseException as clock_error:
                        attempt["post_failure_clock_error_type"] = type(clock_error).__name__
                attempt.update(error_type=type(error).__name__, reason=str(error) if isinstance(error, ValueError) else "native_poll_failed")
            finally:
                attempt["finished_reference_epoch"] = wall_ns()/1e9
                if receipt:
                    attempt["receipt_epoch"] = json.loads(receipt)["reference_received_epoch"]
                _json(directory/("poll-%03d-%s-attempt.json" % (index, asset)), attempt)
            return attempt, raw, receipt

        def drain_release():
            nonlocal release_record_saved, client_released
            if release_future is None or not release_future.done() or release_record_saved:
                return
            released = release_future.result()
            _json(directory/"client-release.json", released)
            require(isinstance(released, dict) and type(released.get("reference_epoch")) in (int, float) and
                    math.isfinite(released["reference_epoch"]), "actual_native_client_release_receipt_required")
            release_record_saved = client_released = True
            require(0 <= released["reference_epoch"]-release_ready["ready_reference_epoch"] <= policy.launch_budget_seconds,
                    "actual_native_client_release_outside_reserved_launch_budget")

        for index in range(policy.poll_count):
            drain_release()
            if release_future is not None and not release_record_saved:
                require(wall_ns()/1e9-release_ready["ready_reference_epoch"] <= policy.launch_budget_seconds,
                        "native_async_release_deadline_elapsed_no_retry")
            due = anchor+index*policy.poll_period_seconds
            while perf_counter() < due:
                sleep(min(.05, max(0, due-perf_counter())))
            require(perf_counter()-due <= policy.maximum_start_jitter_seconds,
                    "fixed_native_cadence_overrun_no_catchup")
            require(wall_ns()/1e9-origin <= policy.source_epoch_max_seconds, "unchanged_native_60_second_epoch_exceeded")
            results = [job.result() for job in [pool.submit(poll, asset, index) for asset in ASSETS]]
            for attempt, raw, receipt in sorted(results, key=lambda item:item[0].get("receipt_epoch", float("inf"))):
                attempts.append(attempt)
                if raw:
                    series.append(attempt["asset_id"], raw, receipt)
            require(all(attempt["status"] == "captured" for attempt, _, _ in results),
                    "native_poll_failed_originals_retained")
            require(wall_ns()/1e9-origin <= policy.source_epoch_max_seconds, "unchanged_native_60_second_epoch_exceeded")
            if index == 0:
                # Genuine proof of the first two source polls, before stimulus.
                _verify_open_prefix(series, clocks, enrollment, evidence)
                ready = {"kind":"NATIVE_DEVELOPMENT_V4_READY", "run_id":config.run_id,
                    "component_id":config.component_id, "source_receipt_sha256":expected_source_sha256,
                    "profile_sha256":profile_sha, "policy_sha256":expected_policy_sha256,
                    "source_epochs":sources, "ready_reference_epoch":wall_ns()/1e9,
                    "collection_policy_kind":policy.kind, "operator_collection_version":"V4b",
                    "last_scheduled_capture_epoch":last_poll, "client_wall_seconds":policy.client_wall_seconds}
                require(perf_counter()-barrier_start < 10 and last_poll-ready["ready_reference_epoch"] >=
                        policy.client_wall_seconds+policy.launch_budget_seconds, "native_READY_barrier_or_horizon_expired")
                _json(directory/"READY.json", ready)
                release_ready = dict(ready)
                release_future = pool.submit(client_controller.release, dict(ready))
                # One trusted control call does real EVE/QEMU checks while
                # source polling continues. Keep its ACTUAL send timestamp.
        if release_future is not None:
            release_future.result(timeout=policy.launch_budget_seconds)
            drain_release()
        if client_released:
            future = pool.submit(client_controller.finish)
            outcome = future.result(timeout=5); client_finished = True
            _json(directory/"client-outcome.json", outcome)
        post = [client_controller.clock_sample("native-V4-post-1"), client_controller.clock_sample("native-V4-post-2")]
        _json(directory/"client-postclock.json", post)
        require(all(item.get("accepted") is True for item in post), "native_client_postclock_refused")
        require(isinstance(outcome, dict) and outcome.get("complete") is True,
                "native_client_failed_or_owned_exit_not_verified")
        capsule = getattr(client_controller, "clock_capsule", None)
        if callable(capsule):
            _json(directory/"client-clock-support.json", capsule(config.reference_clock_id))
        status = "complete_native_V4b_acquisition_pending_independent_verification"
    except BaseException as error:
        failure = {"error_type":type(error).__name__, "reason":str(error) if isinstance(error, ValueError) else "native_collection_failed"}
    finally:
        release_pending = False
        if release_future is not None and not release_record_saved:
            try:
                release_future.result(timeout=20)
                drain_release()
            except BaseException as release_error:
                release_pending = not release_future.done()
                _json(directory/"client-release-HOLD.json", {"error_type":type(release_error).__name__,
                    "control_still_pending":release_pending, "owned_client_timeout_seconds":policy.client_wall_seconds,
                    "no_parallel_abort_or_second_release":True})
        if client_started and not client_finished and not release_pending:
            if client_released and future is None:
                future = pool.submit(client_controller.finish)
            try:
                _json(directory/"client-owned-abort.json", client_controller.abort_barrier())
            except BaseException as error:
                _json(directory/"client-owned-abort-error.json", {"error_type":type(error).__name__})
            if future is not None:
                try:
                    _json(directory/"client-outcome-after-HOLD.json", future.result(timeout=30)); client_finished = True
                except BaseException as error:
                    _json(directory/"client-outcome-HOLD-error.json", {"error_type":type(error).__name__})
        pool.shutdown(wait=False, cancel_futures=True)
        for asset, clock in clocks.items():
            try:
                clock.close()
            except BaseException as error:
                status, failure = "HOLD", {"error_type":type(error).__name__, "reason":"native_clock_close_failed"}
        if series is not None and series.entries and not series.closed and not series.fault:
            try:
                series.finalize()
            except BaseException as error:
                status, failure = "HOLD", {"error_type":type(error).__name__, "reason":"native_series_finalize_failed"}
        done = {(item["asset_id"], item["poll"]) for item in attempts}
        for index in range(policy.poll_count):
            for asset in ASSETS:
                if (asset, index) not in done:
                    attempts.append({"asset_id":asset, "poll":index, "status":"not_attempted_after_HOLD"})
        _json(directory/"attempt-accounting.json", {"attempts":attempts,
            "clock_capsules":{asset:len(clock.capsules) for asset, clock in clocks.items()},
            "client_released_once":client_released, "client_finished":client_finished,
            "client_metadata_drain_during_source_polling":False,
            "single_async_release_submitted":release_future is not None, "release_control_pending":release_pending})
        if series is not None and (series.directory/"acquisition-series.json").exists():
            locations, inputs = _admission_files(series, clocks, directory)
            admission_sha = sha(canonical(inputs))
            _json(directory/"admission-input-locations.json", locations)
            _json(directory/"admission-input-inventory.json", inputs)
        total = sum(item["bytes"] for item in _inventory(directory).values())
        if total > policy.max_artifact_bytes:
            status, failure = "HOLD", {"reason":"native_artifact_budget_exceeded_originals_retained"}
        _json(directory/"result.json", {"kind":"native_development_collection_v4b_outcome", "status":status,
            "failure":failure, "profile_sha256":profile_sha, "source_receipt_sha256":expected_source_sha256,
            "policy_sha256":expected_policy_sha256, "admission_input_inventory_sha256":admission_sha,
            "source_service_keys_network_audit_changes":False, "estimator_accuracy_measured":False})
        inventory = _inventory(directory); artifact_sha = sha(canonical(inventory))
        _json(directory/"sealed-artifact-inventory.json", inventory)
    return NativeCollectionOutcomeV4b(directory, status, artifact_sha, admission_sha, profile_sha, expected_source_sha256)


def _series_files(series):
    files = {path.name:path.read_bytes() for path in series.directory.iterdir()}
    files["acquisition-series.json"] = canonical({"schema_version":3, "kind":native_providers()[0].SERIES_KIND,
        "profile_sha256":sha(canonical(series.profile)), "entries":series.entries})+b"\n"
    return files


def _verify_open_prefix(series, clocks, enrollment, evidence):
    files = _series_files(series)
    pairs = {asset:clock.capsules for asset, clock in clocks.items()}
    inputs = {name:sha(raw) for name, raw in files.items()}
    for asset, values in pairs.items():
        for index, pair in enumerate(values):
            for name, raw in zip((f"clock-{asset}-{index:03}.json", f"clock-receipt-{asset}-{index:03}.json"), pair):
                inputs[name] = sha(raw)
    return evidence.verify_native_series_v3(files, pairs, enrollment,
        expected_input_inventory_sha256=sha(canonical(inputs)))


def _admission_files(series, clocks, directory):
    locations = {path.name:path.relative_to(directory).as_posix() for path in series.directory.iterdir()}
    for asset, clock in clocks.items():
        for index in range(len(clock.capsules)):
            for name, physical in ((f"clock-{asset}-{index:03}.json", f"clock-{index:03}.json"),
                    (f"clock-receipt-{asset}-{index:03}.json", f"clock-receipt-{index:03}.json")):
                locations[name] = (clock.directory/physical).relative_to(directory).as_posix()
    return locations, {name:sha((directory/path).read_bytes()) for name, path in locations.items()}


def verify_native_development_collection_v4b(directory, *, expected_artifact_inventory_sha256,
        expected_admission_inventory_sha256, expected_profile_sha256, expected_policy_sha256):
    """Replay every original; only the genuine immutable native type is returned."""
    _, evidence = native_providers(); directory = Path(directory).resolve(strict=True)
    inventory = json.loads((directory/"sealed-artifact-inventory.json").read_bytes())
    require(sha(canonical(inventory)) == expected_artifact_inventory_sha256, "sealed_native_inventory_pin_changed")
    actual = _inventory(directory); actual.pop("sealed-artifact-inventory.json", None)
    require(actual == inventory, "sealed_native_artifacts_changed_or_extra_file")
    policy = NativeCollectionPolicyV4b.from_bytes((directory/"prospective-policy.json").read_bytes(), expected_policy_sha256)
    outcome = json.loads((directory/"result.json").read_bytes())
    require(outcome["status"] == "complete_native_V4b_acquisition_pending_independent_verification",
            "incomplete_native_collection_never_admitted")
    accounting = json.loads((directory/"attempt-accounting.json").read_bytes())
    require(accounting["clock_capsules"] == {asset:policy.expected_clock_capsules_per_asset for asset in ASSETS} and
            len(accounting["attempts"]) == policy.poll_count*2 and
            {(item["asset_id"], item["poll"]) for item in accounting["attempts"]} ==
            {(asset, index) for asset in ASSETS for index in range(policy.poll_count)} and
            all(item["status"] == "captured" for item in accounting["attempts"]) and
            accounting["client_released_once"] and accounting["client_finished"], "complete_native_schedule_and_client_required")
    inputs = json.loads((directory/"admission-input-inventory.json").read_bytes())
    require(sha(canonical(inputs)) == expected_admission_inventory_sha256, "native_input_inventory_pin_changed")
    locations = json.loads((directory/"admission-input-locations.json").read_bytes())
    require(set(inputs) == set(locations), "complete_native_input_location_map_required")
    files = {}
    for name, relative in locations.items():
        path = (directory/relative).resolve(strict=True)
        require(path.is_relative_to(directory), "native_input_location_escapes_collection")
        files[name] = _read_pinned(path, inputs[name])
    pairs = {asset:[(files.pop(f"clock-{asset}-{index:03}.json"),
                    files.pop(f"clock-receipt-{asset}-{index:03}.json"))
                   for index in range(policy.expected_clock_capsules_per_asset)] for asset in ASSETS}
    enrollment = evidence.verify_enrollment(json.loads(files["profile.json"]), expected_profile_sha256=expected_profile_sha256)
    return evidence.verify_native_series_v3(files, pairs, enrollment,
        expected_input_inventory_sha256=expected_admission_inventory_sha256)


def native_feasibility_summary_v4b(batch):
    """Observed proof only; permitted or compromised intent remains in the oracle."""
    _, evidence = native_providers()
    require(type(batch) is evidence.VerifiedNativeV3Series, "genuine_verified_native_series_required")
    value = batch.authorized_record(); sessions = {}; delays = {}
    entity_fields = ("asset_id", "boot_id", "producer_id", "process_ref", "server_session_id")
    child_keys = {tuple(event["entity"][name] for name in entity_fields) for event in value["events"]
        if event["record_type"] == "lineage_update" and
        event["origin_attribution"]["status"] == "verified_parent_child_TLS_chain"}
    for event in value["events"]:
        fact = event.get("fact")
        if event["record_type"] != "activity" or not fact:
            continue
        entity = event["entity"]
        key = tuple(entity[name] for name in entity_fields)
        counts = sessions.setdefault(key, {})
        operation = fact["operation"]; counts[operation] = counts.get(operation, 0)+1
        delays.setdefault(fact["asset_id"], []).append({
            "lower":event["proof_complete_epoch"]-event["occurred_interval_upper_epoch"],
            "upper":event["proof_complete_epoch"]-event["occurred_interval_lower_epoch"]})
    children = [{"entity":dict(zip(entity_fields, key)),
        "inventory_count":counts.get("discovery_action", 0), "read_count":counts.get("collection_action", 0)}
        for key, counts in sessions.items() if key[0] == "INTERNAL" and key in child_keys]
    return {"kind":"native_development_V4_observed_feasibility", "events":len(value["events"]),
        "pending":len(value["pending"]), "sessions":len(sessions), "internal_child_sessions":children,
        "same_child_two_inventory_two_read_observed":any(item["inventory_count"] >= 2 and item["read_count"] >= 2 for item in children),
        "evidence_delay_interval_seconds_by_source":delays, "permissions_or_client_claims_used_as_state_GT":False,
        "physical_agent_or_compromise_attribution_proved":False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-prospective-policy", type=Path)
    args = parser.parse_args()
    raw = canonical(asdict(NativeCollectionPolicyV4b().validate()))+b"\n"
    if args.write_prospective_policy:
        durable_write(args.write_prospective_policy, raw)
    print(json.dumps({"status":"prepared_no_SSH_client_or_service_action", "policy_raw_sha256":sha(raw),
        "policy":json.loads(raw), "actual_collection":"Python callable with pinned connections and owned controller only"}))


if __name__ == "__main__":
    main()
