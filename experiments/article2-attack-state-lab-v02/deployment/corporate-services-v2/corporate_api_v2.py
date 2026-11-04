"""Isolated V2 wrapper over the unchanged, hash-pinned measured TLS API."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import ssl
import time
import uuid
from wsgiref.simple_server import make_server

import api_contract as contract
import authz_context as authz


def load_base(path=None):
    if path is None:
        candidate = Path(__file__).with_name("corporate_api_base.py")
        path = candidate if candidate.is_file() else Path(__file__).parent.parent / "corporate-services" / "corporate_api.py"
    path = Path(path)
    if contract.digest(path.read_bytes()) != contract.BASE_SHA256:
        raise ValueError("immutable API base digest mismatch")
    specification = importlib.util.spec_from_file_location("lab02_immutable_api_base", path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def source_hashes(base_path=None):
    base = load_base(base_path)
    return {"base": contract.digest(Path(base.__file__).read_bytes()),
            "wrapper": contract.digest(Path(__file__).read_bytes()),
            "contract": contract.digest(Path(contract.__file__).read_bytes()),
            "authz": contract.digest(Path(authz.__file__).read_bytes())}


class ProtectedJournal:
    def __init__(self, directory, metadata):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700)
        for name, raw in (("producer.json", contract.encode(metadata) + b"\n"), ("requests.jsonl", b"")):
            descriptor = os.open(self.directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw)

    def append(self, name, row):
        if name != "requests.jsonl":
            raise ValueError("V2 writes only its own protected journal")
        raw = contract.encode(row) + b"\n"
        if len(raw) > 32768:
            raise ValueError("bounded protected request row exceeded")
        descriptor = os.open(self.directory / name, os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()


class TrackingStore:
    """Per-request actual store results; no HTTP identity/authorization claims."""
    def __init__(self, store, ledger):
        self.store, self.ledger = store, ledger
        self.before = self.after = self.accepted = self.authentication = None
        self.old_token = self.token = None
        self.fault = False

    def session(self, cookie, now):
        # A V1/earlier-case cookie never imports unchecked historical identity.
        key = hashlib.sha256((cookie or "").encode()).hexdigest()
        prior = self.ledger.get(key)
        result = self.store.session(cookie if prior is not None else None, now)
        token, sid, principal = result
        if prior is not None and sid == prior["session_id"]:
            if principal != prior["principal"]:
                self.fault = True
                raise ValueError("database/session authentication provenance mismatch")
            self.accepted = sid
            self.before = dict(prior)
        else:
            if principal is not None:
                self.fault = True
                raise ValueError("unproven pre-existing authenticated session refused")
            self.before = {"session_id": sid, "principal": None, "authentication_ref": None}
        self.after = dict(self.before)
        self.token = token
        return result

    def authenticate_session(self, old_token, principal, now):
        if self.authentication != {"attempted_account": principal, "result": "success"}:
            self.fault = True
            raise ValueError("actual LDAP success required before session rotation")
        result = self.store.authenticate_session(old_token, principal, now)
        token, sid, actual_principal = result
        if actual_principal != principal or sid == self.before["session_id"]:
            self.fault = True
            raise ValueError("actual rotated session differs from LDAP result")
        self.old_token, self.token = old_token, token
        self.after = {"session_id": sid, "principal": actual_principal, "authentication_ref": None}
        return result

    def items(self, *args):
        return self.store.items(*args)


def make_app(store, journal, registry, metadata, *, authenticate=None, clock=time.time, base=None):
    base = load_base() if base is None else base
    authenticate = base.ldap_authenticate if authenticate is None else authenticate
    contract.validate_metadata(metadata, metadata["source_sha256"])
    if (metadata["registry_sha256"] != registry.registry_sha256 or metadata["public_key_sha256"] != registry.public_key_sha256
            or metadata["issuer_id"] != registry.issuer_id):
        raise ValueError("producer must pin one verified registry for its whole case")
    ledger = {}
    sequence = 0

    def app(environ, start_response):
        nonlocal sequence
        if environ.get("REQUEST_METHOD", "GET") not in contract.METHODS:
            start_response("400 Bad Request", [("Content-Length", "0")])
            return [b""]
        # One WSGI server process is deliberately single-threaded. Each request
        # gets its own tracker; the identity never lives in a client header.
        tracker = TrackingStore(store, ledger)

        def actual_authentication(username, password):
            success = bool(authenticate(username, password))
            tracker.authentication = {"attempted_account": username, "result": "success" if success else "failure"}
            return success

        class ContextJournal:
            def append(self, name, access):
                nonlocal sequence
                # Immutable base still emits its legacy rows. V2 consumes only
                # the access callback and never writes/relabels the V1 files.
                if name != "api-access.jsonl":
                    return
                access = dict(access)
                access["sensor_id"] = contract.sensor(metadata["producer_id"])
                if tracker.fault:
                    raise ValueError("incomplete protected session transition")
                auth = None
                reference = contract.evidence_ref(metadata["producer_id"], access["request_id"])
                if tracker.authentication is not None:
                    auth = {**tracker.authentication, "method": "ldap_bind", "evidence_ref": reference}
                    if auth["result"] == "success":
                        if access["status"] != 200 or tracker.after is None or tracker.after["principal"] != auth["attempted_account"]:
                            raise ValueError("LDAP outcome lacks committed session rotation")
                        tracker.after["authentication_ref"] = reference
                row = {"schema_version": 2, "revision": contract.REVISION, "case_id": metadata["case_id"],
                       "producer_id": metadata["producer_id"], "sequence": sequence + 1, "access": access,
                       "accepted_session_id": tracker.accepted, "session_before": tracker.before,
                       "session_after": tracker.after, "authentication": auth}
                row["authorization"] = {key: assessment.to_dict() for key, assessment in contract.contexts(registry, row).items()}
                journal.append("requests.jsonl", row)
                sequence += 1
                if tracker.old_token is not None:
                    ledger.pop(hashlib.sha256(tracker.old_token.encode()).hexdigest(), None)
                if tracker.token is not None:
                    ledger[hashlib.sha256(tracker.token.encode()).hexdigest()] = dict(tracker.after)
                # Bound the in-memory cookie ownership ledger; expiry is still
                # revalidated by the actual PostgreSQL store on every request.
                if len(ledger) > 100000:
                    raise ValueError("per-case session capacity exceeded")

        return base.make_app(tracker, ContextJournal(), authenticate=actual_authentication, clock=clock)(environ, start_response)
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--registry-issuer", required=True)
    parser.add_argument("--public-key-sha256", required=True)
    parser.add_argument("--log-parent", type=Path, default=Path("/var/lib/lab02-api-v2"))
    args = parser.parse_args()
    case = contract.identifier(args.case_id)
    registry = authz.load_registry(args.registry, args.public_key, expected_issuer=args.registry_issuer,
                                   expected_public_key_sha256=args.public_key_sha256)
    base = load_base()
    created, producer = time.time(), str(uuid.uuid4())
    metadata = {"schema_version": 2, "revision": contract.REVISION, "case_id": case, "producer_id": producer,
                "pid": os.getpid(), "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                "created_epoch": created, "source_sha256": source_hashes(), "registry_sha256": registry.registry_sha256,
                "public_key_sha256": registry.public_key_sha256, "issuer_id": registry.issuer_id}
    case_folder = args.log_parent / case
    case_folder.mkdir(mode=0o700, exist_ok=True)
    journal = ProtectedJournal(case_folder / producer, metadata)
    store = base.PostgresStore("dbname=lab02_app user=lab02api host=/run/lab02-db port=55432")
    app = make_app(store, journal, registry, metadata, base=base)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/etc/lab02-api/server.crt", "/etc/lab02-api/server.key")
    context.load_verify_locations("/etc/lab02-api/ca.crt")
    context.verify_mode = ssl.CERT_REQUIRED
    server = make_server("10.10.30.10", 8443, app, handler_class=base.QuietHandler, server_class=base.TLSLabServer)
    server.tls_context = context
    server.serve_forever()


if __name__ == "__main__":
    main()
