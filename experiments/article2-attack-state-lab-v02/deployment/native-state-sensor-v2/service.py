#!/usr/bin/python3
"""SOURCE ONLY native-v2 launcher around the exact reviewed bounded v1 worker."""
import argparse
import os
import signal
import socket
import subprocess
from pathlib import Path

from native_v2_contract import ASSETS, TRANSPORT, V2_RUNTIME, load_base, outgoing_public_pin
from native_v2_producer import ContextEmitter


def worker(fd):
    base = load_base("service.py", runtime=True)
    base.CONFIG = Path(TRANSPORT)
    config = base.load_config()
    emitter = ContextEmitter.protected()
    if config["asset_id"] != emitter.enrollment["asset_id"]:raise ValueError("native-v2 transport/context role mismatch")
    original_remote = base.remote_inventory
    def outgoing(config, identity, session, incoming):
        key = (identity["boot_id"], identity["process_ref"], session)
        peer = emitter.authenticated.get(key)
        selected = [row for row in emitter.enrollment["outgoing_credentials"] if row["peer_certificate_sha256"] == peer]
        if len(selected) != 1:raise ValueError("actual native TLS peer lacks one explicit own-role outgoing credential mapping")
        choice = selected[0]
        emitter.selected_outgoing[key] = outgoing_public_pin(choice)
        active = {**config, "remote_client_cert": choice["certificate_path"], "remote_client_key": choice["private_key_path"]}
        return original_remote(active, identity, session, incoming)
    base.emit = emitter.emit
    base.remote_inventory = outgoing
    base.run_worker(fd, config)


def serve():
    base = load_base("service.py", runtime=True)
    base.CONFIG = Path(TRANSPORT)
    config = base.load_config()
    # Verify independent policy custody/signature before listening, and again
    # in each real exec worker so one session uses one registry publication.
    emitter = ContextEmitter.protected()
    if emitter.enrollment["asset_id"] != config["asset_id"]:raise ValueError("native-v2 enrollment role mismatch")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((ASSETS[config["asset_id"]], 9443)); listener.listen(1)
        while True:
            raw, _ = listener.accept()
            with raw:
                child = subprocess.Popen([config["python_executable"], str(V2_RUNTIME / "service.py"), "worker", "--fd", str(raw.fileno())],
                    pass_fds=(raw.fileno(),), close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    start_new_session=True, cwd=str(V2_RUNTIME), env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"})
                try:child.wait(timeout=22)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL); child.wait(timeout=3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("serve", "worker")); parser.add_argument("--fd", type=int)
    args = parser.parse_args()
    if args.mode == "serve" and args.fd is None:serve()
    elif args.mode == "worker" and args.fd is not None and args.fd >= 3:worker(args.fd)
    else:parser.error("only a real inherited accepted fd may start the fixed worker")


if __name__ == "__main__":main()
