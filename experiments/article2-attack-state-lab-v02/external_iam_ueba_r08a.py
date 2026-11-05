"""Frozen descriptive IAM/UEBA source audit, never supervised attack evaluation.

The input stays local. Typed tokens are used only for within-file set counts;
neither tokens, unknown field values nor source rows enter the returned report.
Real input integrity is checked before CSV parsing. Software fixtures are
explicitly ineligible for a publisher-data or measured-performance claim.
"""
from __future__ import annotations

import argparse
from collections import Counter
import csv
from datetime import date, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

PROTOCOL_SHA256 = "a9c748855d946723cdb4c079c327fd3ae84fde792d585d3d035fc7320e8cb227"
PUBLISHED_SIZE = 227648807
MAX_ROWS = 3_000_000
MAX_UNIQUE_TOKENS = 500_000
MAX_FIELD_CHARS = 4096
MAX_PHYSICAL_LINE_BYTES = MAX_FIELD_CHARS * 17 * 4 + 256
MAX_TOKEN_CHARS = 128
HEADER = ("event_id", "timestamp", "event_source", "actor", "session", "action",
          "action_target", "action_data", "os_family", "os_variant", "os_version",
          "browser_family", "browser_version", "is_mobile", "geo_ip", "geo_country", "geo_city")
CHANNELS = ("login_portal", "provisioning_api", "service_api", "admin_console", "system_jobs")
# Target/data pairs come from the publisher's exact 34-verb table. Empty target
# is an observed semantic state, distinct from the literal unrecoverable subject.
ACTION_RULES = {
    "log_in": ("blank", None), "log_out": ("blank", None),
    "close_session": ("blank_or_user", None), "flag_session_mismatch": ("blank", None),
    "exceed_session_limit": ("blank", None), "exceed_failed_password_limit": ("blank", None),
    "notify_password_expiring": ("user", None), "complete_password_reset": ("user", None),
    "request_password_reset": ("unknown", None),
    "assign_role": ("user", "role"), "unassign_role": ("user", "role"),
    "assign_group": ("user", "group"), "unassign_group": ("user", "group"),
    "assign_app": ("user", "app"), "unassign_app": ("user", "app"),
    "create_user": ("user", None), "delete_user": ("user", None),
    "update_user": ("user", None), "enable_user": ("user", None), "lock_user": ("user", None),
    "update_settings": ("blank", None), "update_app": ("blank", "app"),
    "delete_app": ("unknown", None), "disable_app": ("blank", "app"),
    "update_site": ("blank", None), "update_policy": ("blank", None),
    "create_role": ("blank", None), "delete_role": ("blank", None),
    "create_access_key": ("blank", None), "configure_otp": ("user", None),
    "force_otp_reconfigure": ("user", None), "request_country_access": ("blank", None),
    "resolve_country_access": ("user", None), "remove_ip_from_blacklist": ("blank", "ip"),
}
OS_FAMILIES = {"Windows", "MacOS", "iOS", "Android", "Linux", "ChromeOS"}
BROWSERS = {"Chrome", "Firefox", "Safari", "ChromeiOS", "Microsoft Internet Explorer", "Opera", "MSEdge"}
VARIANT_FAMILIES = {"iPhone": "iOS", "iPad": "iOS", "Ubuntu": "Linux"}
TOKEN = re.compile(r"<(user|session|ip|role|group|app|country|city):[0-9]+>\Z")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\Z")
INTEGER = re.compile(r"[+-]?[0-9]+\Z")
UNKNOWN_BUCKET = "__unrecognized__"
START, STOP = date(2021, 9, 8), date(2024, 10, 26)
ROOT = Path(__file__).resolve().parents[2]


class AuditRefused(ValueError):
    """Only fixed diagnostic codes, never a CSV value or row, are exposed."""


def load_protocol():
    raw = Path(__file__).with_name("config").joinpath("external_iam_ueba_r08a.json").read_bytes()
    normalized = raw.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
    if hashlib.sha256(normalized).hexdigest() != PROTOCOL_SHA256:
        raise AuditRefused("frozen_protocol_pin_mismatch")
    return json.loads(normalized)


def _token(value, kind=None):
    if len(value) > MAX_TOKEN_CHARS:return False
    match = TOKEN.fullmatch(value)
    return bool(match and (kind is None or match.group(1) == kind))


def _timestamp(value):
    if not TIMESTAMP.fullmatch(value):return None
    try:return datetime.fromisoformat(value)
    except ValueError:return None


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _utf8_lines(stream, hasher, maximum_bytes):
    # Decode physical lines independently. TextIOWrapper read-ahead could let a
    # later invalid UTF8 byte prevent delivery even of an earlier valid header.
    while True:
        raw = stream.readline(min(MAX_PHYSICAL_LINE_BYTES + 1, maximum_bytes-stream.tell()+1))
        if not raw:return
        hasher.update(raw)  # Bind exactly the bytes supplied to decode/the CSV parser.
        if stream.tell() > maximum_bytes:raise AuditRefused("source_grew_beyond_parse_byte_bound")
        if len(raw) > MAX_PHYSICAL_LINE_BYTES:raise AuditRefused("physical_csv_line_byte_bound")
        yield raw.decode("utf-8", "strict")


def _source(path, protocol, expected_sha256, software_fixture):
    path = Path(path)
    info = path.lstat()
    flags = getattr(info, "st_file_attributes", 0)
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or flags & (1024 | 4096 | 262144 | 4194304):
        raise AuditRefused("linked_offline_or_nonregular_source_refused")
    if not 0 < info.st_size <= protocol["source"]["max_download_bytes"]:
        raise AuditRefused("source_byte_bound_refused")
    if expected_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256):
        raise AuditRefused("expected_sha256_format_refused")
    sha, md5, hashed = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hashed += len(chunk)
            if hashed > protocol["source"]["max_download_bytes"]:raise AuditRefused("source_grew_beyond_byte_bound")
            sha.update(chunk);md5.update(chunk)
    if _identity(path.stat()) != _identity(info):raise AuditRefused("source_changed_during_hash")
    if expected_sha256 is not None and sha.hexdigest() != expected_sha256.lower():
        raise AuditRefused("expected_sha256_mismatch_before_csv_parse")
    size_match, md5_match = info.st_size == PUBLISHED_SIZE, md5.hexdigest() == protocol["source"]["publisher_md5"]
    if not software_fixture and not (size_match and md5_match):
        raise AuditRefused("publisher_size_or_md5_mismatch_before_csv_parse")
    return path, info, {"bytes": info.st_size, "sha256": sha.hexdigest(), "md5": md5.hexdigest(),
        "expected_sha256_supplied": expected_sha256 is not None,
        "publisher_size_matches": size_match, "publisher_md5_matches": md5_match,
        "publisher_integrity_verified": not software_fixture and size_match and md5_match}


def capability_report(protocol):
    return {"kind": "descriptive_source_capabilities_only", "attribution": protocol["source"]["attribution"],
        "license_and_release_restrictions": protocol["source"]["license"], "source_record": protocol["source"]["record"],
        "schema_descriptor": "https://zenodo.org/records/22871318/preview/README.md?include_deleted=0",
        "source_provenance_assurance": "publisher_claim_not_independent_access_to_originating_organization",
        "schema_support": {"within_file_pseudonymous_user_session_address_correlation": True,
            "channel_and_action_counts": True, "observed_successful_login_verb": True,
            "account_and_assignment_event_stream": True,
            "independently_verified_business_roles": False, "initial_role_membership_snapshot": False,
            "complete_authorization_context": False, "first_receipt_or_decision_latency": False,
            "independently_verified_identity_or_asset_authority": False,
            "real_network_address_or_nat_resolution": False, "ordinary_per_attempt_login_failure_events": False,
            "declared_timezone": False, "native_endpoint_flow_target_outcome_chain": False,
            "attack_or_incident_truth": False, "confirmed_q0_or_benign_baseline": False,
            "full_q0_q5_state_coverage": False, "source_health_or_healthy_idle_exposure": False,
            "continuous_state_path_admission": False, "production_readiness": False},
        "semantic_caveats": list(protocol["analysis"]["semantic_caveats"]),
        "forbidden_claims": list(protocol["analysis"]["forbidden_claims"]),
        "role_replay": "grant_or_revoke_events_do_not_establish_initial_memberships_or_semantic_roles",
        "signal_labels": "flag_session_mismatch_and_exceed_failed_password_limit_are_not_attack_truth",
        "identity_use": "within_this_file_counts_only_no_reidentification_or_cross_source_linkage"}


class _Counts:
    def __init__(self, protocol):
        self.protocol = protocol
        self.rows = Counter();self.issues = Counter();self.vocab = Counter()
        self.channels = Counter();self.actions = Counter();self.targets = Counter()
        self.missing = {channel: Counter() for channel in (*CHANNELS, UNKNOWN_BUCKET)}
        self.target_channels = {channel: Counter() for channel in (*CHANNELS, UNKNOWN_BUCKET)}
        self.actor_users, self.subject_users, self.sessions = set(), set(), set()
        # Reuse one exact string object per token across subjects/actors/strata.
        # This is memory interning only, never token normalization or linkage.
        self.tokens = {};self.geo_ips, self.data_ips = set(), set();self.ids = set()
        self.by_type = {kind: set() for kind in ("role", "group", "app", "country", "city")}
        self.strata = {name: {"rows": 0, "actors": set(), "sessions": set()} for name in protocol["analysis"]["calendar_partitions"]}
        self.daily = Counter();self.previous_time = None;self.earliest = None;self.latest = None
        self.backward, self.equal, self.max_backward = 0, 0, 0.

    def _stratum(self, instant):
        text = instant.isoformat(timespec="seconds")
        for name, (low, high) in self.protocol["analysis"]["calendar_partitions"].items():
            if low <= text < high:return name
        return None

    def row(self, values):
        self.rows["parsed_records"] += 1
        if len(values) != len(HEADER):
            self.rows["malformed_column_records"] += 1;self.rows["invalid_records"] += 1
            self.issues["column_count_mismatch"] += 1;return
        row = dict(zip(HEADER, values));issues, vocab = set(), set()
        if any("\x00" in value or any(ord(c) < 32 for c in value) for value in values):issues.add("control_character_in_field")
        eid = None
        if len(row["event_id"]) <= 64 and INTEGER.fullmatch(row["event_id"]):eid = int(row["event_id"])
        else:issues.add("invalid_event_id")
        if eid is not None and eid in self.ids:issues.add("duplicate_event_id")
        instant = _timestamp(row["timestamp"])
        if instant is None:issues.add("invalid_source_local_timestamp")
        channel = row["event_source"] if row["event_source"] in CHANNELS else UNKNOWN_BUCKET
        action = row["action"] if row["action"] in ACTION_RULES else UNKNOWN_BUCKET
        if channel == UNKNOWN_BUCKET:vocab.add("event_source")
        if action == UNKNOWN_BUCKET:vocab.add("action")
        if row["actor"] != "system" and not _token(row["actor"], "user"):issues.add("invalid_actor")
        if row["session"] and not _token(row["session"], "session"):issues.add("invalid_session")
        target = row["action_target"]
        target_kind = "blank_no_subject_or_self" if not target else "literal_unknown_subject" if target == "unknown" else "user_subject" if _token(target, "user") else "invalid_subject"
        if target_kind == "invalid_subject":issues.add("invalid_action_target")
        if row["action_data"] and not _token(row["action_data"]):issues.add("invalid_action_data_token")
        for field, kind in (("geo_ip", "ip"), ("geo_country", "country"), ("geo_city", "city")):
            if row[field] and not _token(row[field], kind):issues.add("invalid_" + field)
        if row["os_family"] and row["os_family"] not in OS_FAMILIES:vocab.add("os_family")
        if row["browser_family"] and row["browser_family"] not in BROWSERS:vocab.add("browser_family")
        # Only the three explicitly described refinements are constrained here;
        # other variants are discrepancies, never emitted as raw output values.
        if row["os_variant"]:
            if row["os_variant"] not in VARIANT_FAMILIES:vocab.add("os_variant")
            elif VARIANT_FAMILIES[row["os_variant"]] != row["os_family"]:issues.add("os_variant_family_mismatch")
        if row["is_mobile"] not in {"", "true", "false"}:vocab.add("is_mobile")
        if channel == "system_jobs" and row["actor"] != "system":issues.add("scheduler_actor_not_system")
        if action in {"notify_password_expiring", "remove_ip_from_blacklist"} and row["actor"] != "system":issues.add("scheduler_action_actor_not_system")
        if action in ACTION_RULES:
            expected_target, expected_data = ACTION_RULES[action]
            target_ok = {"blank": not target, "unknown": target == "unknown", "user": _token(target, "user"),
                "blank_or_user": not target or _token(target, "user")}[expected_target]
            if not target_ok:issues.add("action_target_semantics_mismatch")
            if action == "close_session" and target and target == row["actor"]:issues.add("self_session_target_must_be_blank")
            if not ((not row["action_data"]) if expected_data is None else _token(row["action_data"], expected_data)):
                issues.add("action_data_semantics_mismatch")
        # Capacity checks precede changing sets/counters for this exact-width row.
        typed = {value for field, value in row.items() if field in {"actor", "session", "action_target", "action_data", "geo_ip", "geo_country", "geo_city"} and _token(value)}
        if eid is not None and eid not in self.ids and len(self.ids) >= MAX_ROWS:raise AuditRefused("event_id_inventory_capacity")
        if len(self.tokens) + len(typed.difference(self.tokens)) > MAX_UNIQUE_TOKENS:raise AuditRefused("typed_token_inventory_capacity")
        if eid is not None:self.ids.add(eid)
        for token in typed:self.tokens.setdefault(token, token)
        for field in ("actor", "session", "action_target", "action_data", "geo_ip", "geo_country", "geo_city"):
            if row[field] in typed:row[field] = self.tokens[row[field]]
        self.rows["exact_width_records"] += 1;self.rows["invalid_records" if issues or vocab else "valid_records"] += 1
        self.issues.update(issues);self.vocab.update(vocab);self.channels[channel] += 1;self.actions[action] += 1
        self.targets[target_kind] += 1;self.target_channels[channel][target_kind] += 1
        self.missing[channel].update(field for field, value in row.items() if value == "")
        actor, session = row["actor"], row["session"]
        if _token(actor, "user"):self.actor_users.add(actor)
        if actor == "system":self.rows["system_actor_records"] += 1
        if _token(target, "user"):self.subject_users.add(target)
        if _token(session, "session"):self.sessions.add(session)
        if _token(row["geo_ip"], "ip"):self.geo_ips.add(row["geo_ip"])
        if _token(row["action_data"], "ip"):self.data_ips.add(row["action_data"])
        for token in typed:
            token = self.tokens[token]
            kind = TOKEN.fullmatch(token).group(1)
            if kind in self.by_type:self.by_type[kind].add(token)
        if instant is not None:
            self.rows["valid_timestamp_records"] += 1
            if self.previous_time is not None:
                delta = (instant-self.previous_time).total_seconds()
                if delta < 0:self.backward += 1;self.max_backward = max(self.max_backward, -delta)
                if delta == 0:self.equal += 1
            self.previous_time = instant
            self.earliest = instant if self.earliest is None else min(self.earliest, instant)
            self.latest = instant if self.latest is None else max(self.latest, instant)
            name = self._stratum(instant)
            if name is None:self.rows["outside_fixed_calendar_records"] += 1
            else:
                self.daily[instant.date().isoformat()] += 1;part = self.strata[name];part["rows"] += 1
                if _token(actor, "user"):part["actors"].add(actor)
                if _token(session, "session"):part["sessions"].add(session)

    def report(self):
        days, gaps, run = [], [], None
        current = START
        while current < STOP:
            key = current.isoformat();count = self.daily[key];days.append({"source_local_date": key, "recorded_events": count})
            if count == 0 and run is None:run = current
            if count and run is not None:
                gaps.append({"start_date": run.isoformat(), "end_date_inclusive": (current-timedelta(days=1)).isoformat(), "days": (current-run).days});run = None
            current += timedelta(days=1)
        if run is not None:gaps.append({"start_date": run.isoformat(), "end_date_inclusive": (STOP-timedelta(days=1)).isoformat(), "days": (STOP-run).days})
        strata, overlaps, seen_actors, seen_sessions = {}, [], set(), set()
        names = list(self.strata)
        for name, part in self.strata.items():
            actors, sessions = part["actors"], part["sessions"]
            strata[name] = {"interval_source_local": self.protocol["analysis"]["calendar_partitions"][name], "records_with_valid_timestamp": part["rows"],
                "unique_user_actors": len(actors), "unique_sessions": len(sessions),
                "user_actors_new_from_all_earlier_strata": len(actors-seen_actors), "sessions_new_from_all_earlier_strata": len(sessions-seen_sessions)}
            seen_actors.update(actors);seen_sessions.update(sessions)
        for i, a in enumerate(names):
            for b in names[i+1:]:overlaps.append({"left": a, "right": b,
                "shared_user_actors": len(self.strata[a]["actors"] & self.strata[b]["actors"]),
                "shared_sessions": len(self.strata[a]["sessions"] & self.strata[b]["sessions"])})
        total = sum(item["recorded_events"] for item in days)
        accounting = {key: self.rows[key] for key in ("parsed_records", "exact_width_records", "valid_records", "invalid_records",
            "malformed_column_records", "unaggregated_capacity_records", "unparsed_structural_error_records", "system_actor_records",
            "valid_timestamp_records", "outside_fixed_calendar_records")}
        return {"row_accounting": accounting, "issue_counts": dict(sorted(self.issues.items())),
            "vocabulary_discrepancies_by_field": dict(sorted(self.vocab.items())),
            "aggregate_population": "recognized fields of all exact-width parsed records, including semantically invalid rows; malformed-width rows counted separately",
            "event_source_counts": {key: self.channels[key] for key in (*CHANNELS, UNKNOWN_BUCKET)},
            "action_counts": {key: self.actions[key] for key in (*ACTION_RULES, UNKNOWN_BUCKET)},
            "action_target_states": dict(self.targets), "action_target_states_by_channel": {key: dict(value) for key, value in self.target_channels.items()},
            "blank_fields_by_channel": {key: {field: value[field] for field in HEADER} for key, value in self.missing.items()},
            "unique_counts": {"surrogate_event_ids": len(self.ids), "user_actors": len(self.actor_users), "user_subjects": len(self.subject_users),
                "all_user_tokens": len(self.actor_users | self.subject_users), "subject_only_user_tokens": len(self.subject_users-self.actor_users),
                "sessions": len(self.sessions), "client_address_tokens": len(self.geo_ips), "action_data_address_tokens": len(self.data_ips),
                "all_address_tokens": len(self.geo_ips | self.data_ips), **{kind+"_tokens": len(values) for kind, values in self.by_type.items()}},
            "timestamp_diagnostics": {"semantics": "source_local_naive_no_timezone_or_latency_inferred", "backward_adjacent_records": self.backward,
                "comparison_population": "consecutive_exact_width_records_with_valid_source_local_timestamps",
                "equal_adjacent_records": self.equal, "maximum_backward_source_local_seconds": self.max_backward,
                "minimum_source_local_timestamp": None if self.earliest is None else self.earliest.isoformat(),
                "maximum_source_local_timestamp": None if self.latest is None else self.latest.isoformat()},
            "daily_rates": {"denominator": "fixed_calendar_days_not_host_or_healthy_exposure", "calendar_days": len(days),
                "mean_recorded_events_per_calendar_day": total/len(days), "days_with_records": sum(item["recorded_events"] > 0 for item in days),
                "days_without_recorded_events": sum(item["recorded_events"] == 0 for item in days), "days": days},
            "calendar_gaps": {"semantics": "no_recorded_events_not_healthy_idle_or_a_proven_collection_outage", "runs": gaps},
            "calendar_strata": strata, "strata_overlap": overlaps,
            "strata_assurance": "descriptive_fixed_calendar_strata_shared_identity_overlap_disclosed_not_independent_train_test"}


def audit_csv(path, *, expected_sha256=None, software_fixture=False):
    protocol = load_protocol()
    if type(software_fixture) is not bool:raise AuditRefused("explicit_fixture_type_required")
    path, info, integrity = _source(path, protocol, expected_sha256, software_fixture)
    counts = _Counts(protocol);failure = None;parse_sha = hashlib.sha256();hash_complete = True
    old_limit = csv.field_size_limit(MAX_FIELD_CHARS)
    try:
        with path.open("rb") as stream:
            if _identity(os.fstat(stream.fileno())) != _identity(info):raise AuditRefused("source_changed_before_parse")
            reader = csv.reader(_utf8_lines(stream, parse_sha, protocol["source"]["max_download_bytes"]), strict=True)
            try:header = next(reader)
            except StopIteration:raise AuditRefused("missing_csv_header") from None
            if tuple(header) != HEADER:raise AuditRefused("exact_17_column_header_required")
            while True:
                try:values = next(reader)
                except StopIteration:break
                except (csv.Error, UnicodeError, AuditRefused):
                    counts.rows["unparsed_structural_error_records"] += 1;failure = "csv_or_utf8_parse_failure_remaining_input_not_claimed";break
                if counts.rows["parsed_records"] >= MAX_ROWS:
                    counts.rows["parsed_records"] += 1
                    counts.rows["unaggregated_capacity_records"] += 1;failure = "row_inventory_capacity_remaining_input_not_claimed";break
                try:counts.row(values)
                except AuditRefused as error:
                    counts.rows["unaggregated_capacity_records"] += 1;failure = str(error);break
                if counts.rows["parsed_records"] % 4096 == 0 and _identity(os.fstat(stream.fileno())) != _identity(info):
                    failure = "source_changed_during_parse";break
            # On a refused CSV suffix, finish hashing this same FD without
            # interpreting any more rows. Actual parsed bytes and the retained
            # preparse source pin must match even if size/mtime were restored.
            maximum = protocol["source"]["max_download_bytes"]
            while True:
                if stream.tell() > maximum:
                    hash_complete = False;failure = "source_grew_beyond_parse_byte_bound";break
                raw = stream.read(min(1024*1024, maximum-stream.tell()+1))
                if not raw:break
                parse_sha.update(raw)
    finally:csv.field_size_limit(old_limit)
    digest_match = hash_complete and parse_sha.hexdigest() == integrity["sha256"]
    unchanged = _identity(path.stat()) == _identity(info) and digest_match
    if not unchanged:failure = "source_changed_during_parse"
    result = {"schema_version": 1, "kind": "external_iam_ueba_descriptive_audit_r08a",
        "protocol_sha256_utf8_lf": PROTOCOL_SHA256, "parent_amendment_sha256": protocol["parent_amendment_sha256"],
        "status": ("completed_with_discrepancies" if counts.rows["invalid_records"] else "completed") if failure is None else "stopped_with_explicit_unparsed_or_unaggregated_suffix",
        "failure": failure, "complete_input_parsed": failure is None, "software_fixture": software_fixture,
        "source_integrity": {**integrity, "source_unchanged_after_parse": unchanged,
            "parse_pass_sha256": parse_sha.hexdigest(), "parse_pass_hash_complete": hash_complete,
            "parse_pass_sha256_matches_preparse": digest_match,
            "aggregates_bound_to_reported_source_sha256": digest_match},
        "bounds": {"max_source_bytes": protocol["source"]["max_download_bytes"], "max_records": MAX_ROWS,
            "max_surrogate_event_ids": MAX_ROWS, "max_distinct_typed_tokens": MAX_UNIQUE_TOKENS,
            "max_csv_field_characters": MAX_FIELD_CHARS, "max_physical_line_bytes": MAX_PHYSICAL_LINE_BYTES},
        "raw_tokens_or_rows_in_report": False, "supervised_fitting_performed": False,
        "capability_report": capability_report(protocol), **counts.report()}
    return result


def _new_report_path(path):
    path = Path(path)
    if not path.is_absolute() or path.parent.resolve(strict=True) != path.parent or path.is_relative_to(ROOT):
        raise AuditRefused("new_report_must_be_canonical_absolute_outside_git_repository")
    if path.exists() or path.is_symlink():raise FileExistsError("report_destination_already_exists")
    return path


def write_new_report(path, result):
    path = _new_report_path(path)
    raw = (json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)+"\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return hashlib.sha256(raw).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path);parser.add_argument("--expectedSHA256", "--expected-sha256", dest="expected_sha256")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        _new_report_path(args.output)  # Refuse an unusable destination before reading source bytes.
        result = audit_csv(args.csv, expected_sha256=args.expected_sha256)
        pin = write_new_report(args.output, result)
        print(json.dumps({"status": result["status"], "output": str(args.output), "report_sha256": pin}))
        return 0 if result["complete_input_parsed"] else 2
    except (AuditRefused, OSError, UnicodeError, csv.Error) as error:
        print("descriptive audit refused: "+(str(error) if isinstance(error, AuditRefused) else type(error).__name__), file=sys.stderr)
        return 2


if __name__ == "__main__":raise SystemExit(main())
