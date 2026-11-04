"""Exact 9443 policy candidates and versioned persistence payload construction.

No apply command is exposed. The reviewed operator must use a single nft batch,
a rollback armed before it, and a fresh SSH confirmation before publishing the
two owned systemd overrides. Existing enrollment/helper bytes are preserved.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import types

HERE = Path(__file__).resolve().parent
NETWORK = HERE.parent
ROLES = ("edge", "dmz", "internal")
BASE_SHA = {
    "edge": "de0b6bbb8da43d384bbebf8cd347a84da9925b697c2c3723892d2b5672ea76dd",
    "dmz": "cda1b1eb16f65c12c6019eb05c95867bb3463189532252636fb36ddcca7a2d7c",
    "internal": "b78c5f57aab6a69ca1b09e618fc90567738ce9563055c41b465742027ab21366",
}
CANDIDATE_SHA = {
    "edge": "5b10a2dea5b7c93bd5defe516e3d4c2bc9adc1478f720185a9127df18b60fe2d",
    "dmz": "ed5738f289be5181e15cf1f13ad6989de5408eb6632d32bf096dfad8d600d1ce",
    "internal": "2646f9bf7b12a103d33e7d1043767aabb9e9a55e2fc28d5d18fbcac2e89d16e9",
}
HELPER_SHA = "4c173cda0034c6397a123b561f4eb0d747a1588310f9e28e10999aac53b501b8"
CONFIG = "/etc/lab02/guest-boundary-native-v1"
HELPER = "/usr/local/libexec/lab02-guest-boundary-native-v1.py"
LOAD = "lab02-guest-boundary-load.service"
VERIFY = "lab02-guest-boundary-verify.service"
OVERRIDE = "70-lab02-native-v1.conf"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def lf(raw):
    return raw.replace(b"\r\n", b"\n")


def source_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def base_batch(role):
    if role not in ROLES:
        raise ValueError("reviewed native role required")
    staged = HERE / (role + "-base.nft")
    if staged.is_file():
        raw = staged.read_bytes()
    elif role == "edge":
        module = source_module("native_edge_renderer", NETWORK / "guest-policies/render_guest_policy.py")
        raw = module.render_edge("services-candidate").encode()
    else:
        module = source_module("native_managed_renderer", NETWORK / "managed-policies/render_managed_policy.py")
        raw = module.render(role, "services-candidate").encode()
    if sha(raw) != BASE_SHA[role]:
        raise ValueError("baseline renderer drift; no implicit upgrade")
    return raw


def specifications(role):
    # chain, interface-match(es), source, destination, source/destination port,
    # states. Each initiating tuple receives exactly one scoped reverse tuple.
    if role not in ROLES:
        raise ValueError("reviewed native role required")
    if role == "edge":
        initiations = [("forward", (("iifname", "ext"), ("oifname", "dmz")), "198.18.0.10", "10.10.10.10"),
            ("forward", (("iifname", "users"), ("oifname", "dmz")), "10.10.20.10", "10.10.10.10"),
            ("forward", (("iifname", "dmz"), ("oifname", "servers")), "10.10.10.10", "10.10.30.10")]
    elif role == "dmz":
        initiations = [("input", (("iifname", "dmz"),), "198.18.0.10", "10.10.10.10"),
            ("input", (("iifname", "dmz"),), "10.10.20.10", "10.10.10.10"),
            ("output", (("oifname", "dmz"),), "10.10.10.10", "10.10.30.10")]
    else:
        initiations = [("input", (("iifname", "servers"),), "10.10.10.10", "10.10.30.10")]
    result = []
    for number, (chain, interfaces, source, destination) in enumerate(initiations):
        result.append((chain, interfaces, source, destination, "dport", ("new", "established"), f"lab02-native-v1-{number}-request"))
        reverse_chain = {"input": "output", "output": "input", "forward": "forward"}[chain]
        reverse_interfaces = tuple(({"iifname": "oifname", "oifname": "iifname"}[key], value) for key, value in interfaces)
        result.append((reverse_chain, reverse_interfaces, destination, source, "sport", ("established",), f"lab02-native-v1-{number}-reply"))
    return result


def native_lines(role):
    result = []
    for chain, interfaces, source, destination, port, states, comment in specifications(role):
        state = states[0] if len(states) == 1 else "{ " + ", ".join(states) + " }"
        expression = " ".join(f'{key} "{value}"' for key, value in interfaces)
        result.append((chain, f'add rule inet lab02_{role}_filter {chain} {expression} ip saddr {source} ip daddr {destination} tcp {port} 9443 ct state {state} counter accept comment "{comment}"'))
    return result


def candidate_batch(role):
    baseline = base_batch(role).decode()
    result = []
    inserted = set()
    for line in baseline.splitlines():
        for chain in ("input", "output", "forward"):
            if line == f"add rule inet lab02_{role}_filter {chain} counter drop":
                result.extend(rule for name, rule in native_lines(role) if name == chain)
                inserted.add(chain)
        result.append(line)
    if inserted != {"input", "output", "forward"}:
        raise ValueError("terminal drop layout changed")
    raw = ("\n".join(result) + "\n").encode()
    if sha(raw) != CANDIDATE_SHA[role]:raise ValueError("reviewed candidate source drift")
    return raw


def replacement_batch(role, creating):
    if creating not in (base_batch(role), candidate_batch(role)):
        raise ValueError("only exact reviewed base/candidate may replace its owned table")
    return f"delete table inet lab02_{role}_filter\n".encode() + creating


def helper_source(role, original):
    if role not in ROLES:raise ValueError("reviewed native role required")
    original = lf(original)
    if sha(original) != HELPER_SHA:
        raise ValueError("installed persistence helper drift")
    text = original.decode()
    changes = {
        'CONFIG = Path("/etc/lab02/guest-boundary")': f'CONFIG = Path("{CONFIG}")',
        'HELPER = Path("/usr/local/libexec/lab02-guest-boundary.py")': f'HELPER = Path("{HELPER}")',
        f'EDGE_SERVICES_BATCH_SHA256 = "{BASE_SHA["edge"]}"': f'EDGE_SERVICES_BATCH_SHA256 = "{sha(candidate_batch("edge"))}"',
    }
    for before, after in changes.items():
        if text.count(before) != 1:
            raise ValueError("helper patch location changed")
        text = text.replace(before, after)
    return text.encode()


def helper_module(raw):
    module = types.ModuleType("staged_native_guest_boundary")
    exec(compile(raw, "staged-native-guest-boundary.py", "exec"), module.__dict__)
    return module


def expected_rule(role, specification):
    chain, interfaces, source, destination, port, states, comment = specification
    def match(left, right):
        return {"match": {"op": "==", "left": left, "right": right}}
    expressions = [match({"meta": {"key": key}}, value) for key, value in interfaces]
    expressions += [match({"payload": {"protocol": "ip", "field": "saddr"}}, source),
        match({"payload": {"protocol": "ip", "field": "daddr"}}, destination),
        match({"payload": {"protocol": "tcp", "field": port}}, 9443),
        match({"ct": {"key": "state"}}, states[0] if len(states) == 1 else {"set": sorted(states)}),
        {"counter": {}}, {"accept": None}]
    return {"rule": {"family": "inet", "table": f"lab02_{role}_filter", "chain": chain,
                     "expr": expressions, "comment": comment}}


def sort_state_sets(value):
    if isinstance(value, list):return [sort_state_sets(x) for x in value]
    if not isinstance(value, dict):return value
    if set(value) == {"set"} and isinstance(value["set"], list) and all(isinstance(x, str) for x in value["set"]):
        return {"set": sorted(value["set"])}
    result = {key: sort_state_sets(item) for key, item in value.items()}
    # nft versions may spell the implicit finite CT flag-membership relation
    # as == or in. Exact flags and every other expression remain unchanged.
    if (set(result) == {"match"} and result["match"].get("left") == {"ct": {"key": "state"}} and
            result["match"].get("op") in {"==", "in"}):
        result["match"]["op"] = "in"
    return result


def validate_kernel_delta(role, before, after, boundary):
    kernel_fingerprint = boundary.fingerprint(after, role)
    before = boundary.normalized_table(before, role)
    after = boundary.normalized_table(after, role)
    expected = {spec[-1]: sort_state_sets(expected_rule(role, spec)) for spec in specifications(role)}
    retained, found = [], set()
    for entry in after["nftables"]:
        comment = entry.get("rule", {}).get("comment", "")
        if comment.startswith("lab02-native-v1-"):
            if comment in found or comment not in expected or sort_state_sets(entry) != expected[comment]:
                raise ValueError("unexpected or broadened native rule")
            found.add(comment)
        else:retained.append(entry)
    if found != set(expected) or {"nftables": retained} != before:
        raise ValueError("native candidate changed baseline policy or lacks exact tuples")
    return kernel_fingerprint


def persistence_payload(role, old_profile, before, after, confirmation, original_helper):
    """Build NEW files after actual atomic apply + independent fresh SSH proof.

    Caller must authenticate that proof. It is operator control, not evaluator
    evidence. No raw caller flag authorizes a native attack state.
    """
    raw = helper_source(role, original_helper)
    boundary = helper_module(lf(original_helper))
    native = helper_module(raw)
    boundary.validate_profile(old_profile)
    if old_profile["role"] != role or old_profile["batch_sha256"] != BASE_SHA[role]:
        raise ValueError("only current reviewed services enrollment supported")
    if boundary.fingerprint(before, role) != old_profile["kernel_fingerprint"]:
        raise ValueError("baseline enrolled kernel fingerprint differs")
    fingerprint = validate_kernel_delta(role, before, after, boundary)
    fields = {"schema_version", "status", "role", "table", "boot_id", "batch_sha256", "kernel_fingerprint", "confirmed_epoch"}
    if (not isinstance(confirmation,dict) or set(confirmation) != fields or type(confirmation["schema_version"]) is not int or confirmation["schema_version"] != 1 or
            confirmation["status"] != "fresh_ssh_confirmed" or confirmation["role"] != role or
            confirmation["table"] != f"lab02_{role}_filter" or confirmation["batch_sha256"] != sha(candidate_batch(role)) or
            confirmation["kernel_fingerprint"] != fingerprint):
        raise ValueError("fresh exact-candidate SSH confirmation required")
    confirmation_raw = (json.dumps(confirmation, indent=2, allow_nan=False) + "\n").encode()
    profile = copy.deepcopy(old_profile)
    profile.update(batch_sha256=sha(candidate_batch(role)), kernel_fingerprint=fingerprint,
                   confirmation_sha256=sha(confirmation_raw))
    native.validate_profile(profile)
    result = {
        HELPER: (raw, 0o755),
        CONFIG + "/policy.nft": (candidate_batch(role), 0o600),
        CONFIG + "/enrollment.json": ((json.dumps(profile, indent=2)+"\n").encode(), 0o600),
        CONFIG + "/confirmation.json": (confirmation_raw, 0o600),
    }
    for unit, phase in ((LOAD, "load"), (VERIFY, "verify")):
        result[f"/etc/systemd/system/{unit}.d/{OVERRIDE}"] = (
            f"[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I {HELPER} {phase}\n".encode(), 0o644)
    return result


def stage_new_configuration(files):
    """Write ONLY absent versioned helper/config paths; no active unit changes.

    The caller must keep its rollback timer armed and publish the separately
    returned override bytes only after a new transport verifies these files.
    A partial stage is retained for console review; no cleanup/overwrite occurs.
    """
    allowed = {HELPER, *(CONFIG + "/" + name for name in ("policy.nft", "enrollment.json", "confirmation.json"))}
    if set(files) - allowed != {f"/etc/systemd/system/{unit}.d/{OVERRIDE}" for unit in (LOAD, VERIFY)}:
        raise ValueError("unexpected persistence payload destinations")
    for target in allowed:
        path = Path(target)
        if path.exists() or path.is_symlink():raise ValueError("preserve existing versioned destination")
        for parent in path.parents:
            if parent.exists() or parent.is_symlink():
                info = parent.lstat()
                if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    raise ValueError("root-owned unwritable parent required")
    for target in sorted(allowed):
        path = Path(target)
        if not path.parent.exists():path.parent.mkdir(mode=0o700)
        raw, mode = files[target]
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        with os.fdopen(descriptor, "wb") as handle:
            os.fchmod(handle.fileno(), mode); handle.write(raw); handle.flush(); os.fsync(handle.fileno())
    return {target: raw for target, (raw, _) in files.items() if target not in allowed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=ROLES)
    args = parser.parse_args()
    print(json.dumps({"status": "review_only_not_applied", "role": args.role,
        "base_sha256": BASE_SHA[args.role], "candidate_sha256": sha(candidate_batch(args.role)),
        "native_rules_added": len(specifications(args.role)), "atomic_replace_sha256": sha(replacement_batch(args.role, candidate_batch(args.role))),
        "rollback_sha256": sha(replacement_batch(args.role, base_batch(args.role))),
        "old_enrollment_and_helper_preserved": True, "forwarding_changed": False}, indent=2))


if __name__ == "__main__":
    main()
