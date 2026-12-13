"""Collect three status decisions per local read and record the actual service marker."""
import argparse
from hashlib import sha256
import json
import multiprocessing as mp
from multiprocessing.connection import wait
import os
from pathlib import Path
import platform
from random import Random
from tempfile import TemporaryDirectory
import time
from uuid import uuid4


HERE = Path(__file__).resolve().parent
MS = 1_000_000
CONTENTS = b"independent local status observation\n"
ARMS = ("baseline", "age", "probe")


def plan(p):
    rng = Random(p["seed"])
    rows = []
    for block in range(p["blocks"]):
        delays = list(p["snapshot_to_use_target_ms"])
        rng.shuffle(delays)
        for delay in delays:
            orders = list(p["snapshot_to_finish_fraction"])
            rng.shuffle(orders)
            for order in orders:
                rows.append(dict(index=len(rows), block=block, delay_ms=delay, condition=order))
    return rows


def now():
    return time.perf_counter_ns()


def until(deadline):
    while True:
        remaining = deadline - now()
        if remaining <= 0:
            return
        if remaining > MS:
            time.sleep((remaining - MS) / 1e9)


def fractional(duration, fraction):
    numerator, denominator = fraction
    return duration * numerator // denominator


def recv(channel):
    if not channel.poll(8):
        raise TimeoutError("local service or observer timed out")
    return channel.recv()


def line(stream, row):
    stream.write(json.dumps(row, sort_keys=True, allow_nan=False) + "\n")
    stream.flush()


def service(driver, observer, folder, marker_path):
    task = handle = None
    doc = Path(folder) / "document.txt"
    doc.write_bytes(CONTENTS)
    with open(marker_path, "x", encoding="utf-8", newline="\n") as markers:
        driver.send("ready")
        while True:
            for channel in wait((driver, observer)):
                kind, key, payload = channel.recv()
                if kind == "stop" and channel == driver:
                    return
                if kind == "begin" and channel == driver and handle is None:
                    handle = doc.open("rb")
                    task = key
                    channel.send({"task": key, "snapshot_ns": now(), "active": True})
                elif kind == "end" and channel == driver and key == task and handle:
                    if handle.read() != CONTENTS:
                        raise ValueError("unexpected file contents")
                    handle.close()
                    handle = None
                    channel.send({"task": key, "end_ns": now(), "content_sha256": sha256(CONTENTS).hexdigest()})
                elif kind == "status" and channel == observer and key == task:
                    channel.send({"task": key, "source_ns": now(), "active": handle is not None})
                elif kind == "apply" and channel == observer and key == task:
                    if set(payload) != set(ARMS) or any(type(v) != bool for v in payload.values()):
                        raise ValueError("invalid action request")
                    start = now()
                    arms = [arm for arm in ARMS if payload[arm]]
                    for arm in arms:
                        line(markers, {"task": key, "kind": "marker", "arm": arm, "start_ns": start})
                    if not arms:
                        line(markers, {"task": key, "kind": "withheld", "start_ns": start})
                    os.fsync(markers.fileno())
                    channel.send({"task": key, "start_ns": start, "commit_ns": now()})
                else:
                    raise ValueError("incorrect peer, request or lifecycle order")


def observer(driver, service_pipe, limits):
    driver.send("ready")
    while True:
        command = recv(driver)
        if command is None:
            return
        snapshot, delay = command
        key, start = snapshot["task"], snapshot["snapshot_ns"]
        duration = delay * MS
        until(start + fractional(duration, limits["probe_fraction"]))
        request = now()
        service_pipe.send(("status", key, None))
        reply = recv(service_pipe)
        received = now()
        if reply["task"] != key:
            raise ValueError("wrong status reply")
        until(start + duration)
        decision = now()
        age = decision - start
        baseline = snapshot["active"] and age <= limits["baseline_ms"] * MS
        selections = {"baseline": baseline, "age": baseline and age <= limits["age_ms"] * MS,
                      "probe": baseline and reply["active"]}
        service_pipe.send(("apply", key, selections))
        applied = recv(service_pipe)
        if applied["task"] != key:
            raise ValueError("wrong marker acknowledgement")
        driver.send(dict(task=key, snapshot_ns=start, request_ns=request, reply=reply,
                         received_ns=received, decision_ns=decision, selections=selections, applied=applied))


def collect(destination):
    pins = json.loads((HERE / "registration.json").read_bytes())
    for name, digest in pins["sha256"].items():
        if sha256((HERE / name).read_bytes()).hexdigest() != digest:
            raise ValueError("registered file changed: " + name)
    p = json.loads((HERE / "protocol.json").read_bytes())
    schedule = plan(p)
    destination.mkdir(exist_ok=False)
    ctx = mp.get_context("spawn")
    control, service_control = ctx.Pipe()
    watch, watch_control = ctx.Pipe()
    status_service, status_watch = ctx.Pipe()
    limits = {"age_ms": p["age_only_limit_ms"], "baseline_ms": p["legacy_limit_ms"],
              "probe_fraction": p["snapshot_to_probe_fraction"]}
    with TemporaryDirectory() as working:
        registry = ctx.Process(target=service, args=(service_control, status_service, working,
                                                     destination / "markers.jsonl"))
        watcher = ctx.Process(target=observer, args=(watch_control, status_watch, limits))
        registry.start()
        watcher.start()
        try:
            if recv(control) != "ready" or recv(watch) != "ready":
                raise RuntimeError("local actors did not start")
            with (destination / "environment.json").open("x", encoding="utf-8", newline="\n") as file:
                line(file, {"system": platform.system(), "python": platform.python_version(),
                            "clock": vars(time.get_clock_info("perf_counter")),
                            "registration_sha256": sha256((HERE / "registration.json").read_bytes()).hexdigest()})
            with (destination / "predictions.jsonl").open("x", encoding="utf-8", newline="\n") as pred, \
                 (destination / "references.jsonl").open("x", encoding="utf-8", newline="\n") as ref:
                for setting in schedule:
                    key = uuid4().hex
                    control.send(("begin", key, None))
                    snapshot = recv(control)
                    watch.send((snapshot, setting["delay_ms"]))
                    finish = fractional(setting["delay_ms"] * MS, p["snapshot_to_finish_fraction"][setting["condition"]])
                    until(snapshot["snapshot_ns"] + finish)
                    control.send(("end", key, None))
                    end = recv(control)
                    prediction = recv(watch)
                    line(pred, prediction)
                    line(ref, {**setting, **end, "begin_ns": snapshot["snapshot_ns"]})
            watch.send(None)
            control.send(("stop", None, None))
            for worker in (watcher, registry):
                worker.join(8)
                if worker.exitcode != 0:
                    raise RuntimeError("local actor did not finish")
        finally:
            for worker in (watcher, registry):
                if worker.is_alive():
                    worker.terminate()
                    worker.join()
            for connection in (control, service_control, watch, watch_control, status_service, status_watch):
                connection.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_directory", type=Path)
    collect(parser.parse_args().new_directory.resolve())
