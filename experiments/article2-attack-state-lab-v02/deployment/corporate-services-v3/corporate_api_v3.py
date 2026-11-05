"""New V3 server entrypoint; never installs or activates its reference unit.

Stage the four unchanged legacy sources in ./legacy-v2 before deployment.
Source enrollment, root custody/FD capture and API-specific event admission
must be reviewed before this endpoint is used by a measured campaign.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import ssl
import time
import uuid
from wsgiref.simple_server import make_server

import request_response_correlation_v3 as correlation

LOG_PARENT = Path("/var/lib/lab02-api-v3")
RELEASE = Path("/opt/lab02-services-v3/release-v3")
UNIT = "lab02-api-v3.service"


def build(store, journal, registry, metadata, **options):
    return correlation.make_app(store, journal, registry, metadata, **options)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--public-key", required=True, type=Path)
    parser.add_argument("--registry-issuer", required=True)
    parser.add_argument("--public-key-sha256", required=True)
    args = parser.parse_args()
    if os.name != "posix":raise ValueError("enrolled Linux producer required")
    case = correlation.identifier(args.case_id)
    legacy = correlation.load_legacy(); base = legacy.load_base()
    registry = legacy.authz.load_registry(args.registry, args.public_key, expected_issuer=args.registry_issuer,
        expected_public_key_sha256=args.public_key_sha256)
    producer = str(uuid.uuid4())
    original_metadata = {"schema_version": 2, "revision": legacy.contract.REVISION, "case_id": case,
        "producer_id": producer, "pid": os.getpid(),
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "created_epoch": time.time(),
        "source_sha256": dict(correlation.LEGACY_PINS), "registry_sha256": registry.registry_sha256,
        "public_key_sha256": registry.public_key_sha256, "issuer_id": registry.issuer_id}
    metadata = correlation.enrollment(original_metadata)
    case_folder = LOG_PARENT / case; case_folder.mkdir(mode=0o700, exist_ok=True)
    journal = correlation.DurableJournal(case_folder / producer, metadata)
    server = None
    try:
        store = base.PostgresStore("dbname=lab02_app user=lab02api host=/run/lab02-db port=55432")
        app = build(store, journal, registry, metadata)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain("/etc/lab02-api/server.crt", "/etc/lab02-api/server.key")
        context.load_verify_locations("/etc/lab02-api/ca.crt");context.verify_mode = ssl.CERT_REQUIRED
        server = make_server("10.10.30.10", 8443, app, handler_class=base.QuietHandler, server_class=base.TLSLabServer)
        server.tls_context = context
        server.serve_forever()
    finally:
        if server is not None:server.server_close()
        journal.close()


if __name__ == "__main__":main()
