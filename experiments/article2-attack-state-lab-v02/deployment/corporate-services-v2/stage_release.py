"""Render a new private V2 release bundle. No registry/key creation or activation."""
from __future__ import annotations

import argparse
from pathlib import Path

import api_contract as contract
import capture_observations_v2 as capture
import corporate_api_v2 as api


def stage(output):
    output = capture.private_output(output)
    here = Path(__file__).resolve().parent
    base = api.load_base()
    payloads = {"release-v2/" + name: (here / name).read_bytes()
                for name in ("api_contract.py", "corporate_api_v2.py", "capture_observations_v2.py")}
    payloads.update({"release-v2/corporate_api_base.py": Path(base.__file__).read_bytes(),
        "release-v2/authz_context.py": Path(contract.authz.__file__).read_bytes(),
        "units/lab02-api-v2.service": (here / "lab02-api-v2.service").read_bytes()})
    pins = {"producer_sources": api.source_hashes(), "capture_source_sha256": contract.digest(Path(capture.__file__).read_bytes())}
    payloads["source-pins.json"] = contract.encode(pins) + b"\n"
    manifest = {"schema_version": 2, "kind": "source_only_api_v2_release_not_installed",
                "files_sha256": {name: contract.digest(raw) for name, raw in payloads.items()},
                "source_pins": pins, "activated": False, "registry_created": False, "credentials_included": False}
    output.mkdir(mode=0o700)
    for name, raw in {**payloads, "manifest.json": contract.encode(manifest) + b"\n"}.items():
        path = output / name;path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:stream.write(raw)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(contract.encode(stage(args.output)).decode())


if __name__ == "__main__":main()
