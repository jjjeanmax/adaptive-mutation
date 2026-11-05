"""Exact-schema software fixtures only; no publisher events.csv is read here."""
import copy
import csv
from contextlib import redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import external_iam_ueba_r08a as audit


def row(event_id=1, **changes):
    value = dict(zip(audit.HEADER, [str(event_id), "2022-01-03T12:30:00", "login_portal", "<user:900001>",
        "<session:900001>", "log_in", "", "", "Windows", "", "10", "Chrome", "120.1", "false",
        "<ip:900001>", "<country:900001>", "<city:900001>"]))
    value.update(changes)
    return [value[name] for name in audit.HEADER]


def csv_bytes(rows, header=audit.HEADER):
    stream = io.StringIO(newline="");writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(header);writer.writerows(rows)
    return stream.getvalue().encode("utf-8")


class ExternalIAMTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="iam-software-fixture-")
        self.addCleanup(self.temp.cleanup);self.path = Path(self.temp.name)/"fixture.csv"

    def run_audit(self, rows=None, *, raw=None, **kwargs):
        self.path.write_bytes(csv_bytes(rows) if raw is None else raw)
        return audit.audit_csv(self.path, software_fixture=True, **kwargs)

    def test_frozen_protocol_and_complete_published_schema(self):
        self.assertEqual(audit.load_protocol()["protocol_id"], "lab02-r08a-external-iam-feasibility-v1")
        self.assertEqual(len(audit.HEADER), 17);self.assertEqual(len(audit.ACTION_RULES), 34)
        report = self.run_audit([row()]);cap = report["capability_report"]["schema_support"]
        for key in ("full_q0_q5_state_coverage", "confirmed_q0_or_benign_baseline", "independently_verified_business_roles",
                    "first_receipt_or_decision_latency", "source_health_or_healthy_idle_exposure", "production_readiness"):
            self.assertIs(cap[key], False)
        self.assertIs(report["supervised_fitting_performed"], False)
        self.assertIs(report["source_integrity"]["publisher_integrity_verified"], False)

    def test_all_34_action_target_and_data_rules_are_descriptive(self):
        rows = []
        for index, (action, (target, kind)) in enumerate(audit.ACTION_RULES.items()):
            changes = {"action": action, "action_target": {"blank": "", "blank_or_user": "", "user": "<user:900002>", "unknown": "unknown"}[target],
                "action_data": "" if kind is None else "<"+kind+":900001>"}
            if action in {"notify_password_expiring", "remove_ip_from_blacklist"}:
                changes.update(actor="system", event_source="system_jobs")
            rows.append(row(index, **changes))
        result = self.run_audit(rows)
        self.assertEqual(result["row_accounting"]["valid_records"], 34)
        self.assertTrue(all(result["action_counts"][name] == 1 for name in audit.ACTION_RULES))
        self.assertEqual(result["unique_counts"]["role_tokens"], 1)
        self.assertIs(result["capability_report"]["schema_support"]["complete_authorization_context"], False)

    def test_blank_unknown_and_user_subject_are_not_collapsed(self):
        result = self.run_audit([row(1), row(2, action="request_password_reset", action_target="unknown"),
            row(3, action="create_user", action_target="<user:900002>")])
        self.assertEqual(result["action_target_states"], {"blank_no_subject_or_self": 1, "literal_unknown_subject": 1, "user_subject": 1})
        self.assertEqual(result["blank_fields_by_channel"]["login_portal"]["action_target"], 1)
        self.assertEqual(result["blank_fields_by_channel"]["login_portal"]["is_mobile"], 0)

    def test_system_jobs_subject_does_not_become_the_actor_or_a_business_role(self):
        result = self.run_audit([row(1, actor="system", session="", event_source="system_jobs", action="notify_password_expiring", action_target="<user:900002>")])
        self.assertEqual(result["unique_counts"]["user_actors"], 0)
        self.assertEqual(result["unique_counts"]["user_subjects"], 1)
        self.assertEqual(result["row_accounting"]["system_actor_records"], 1)
        self.assertEqual(result["blank_fields_by_channel"]["system_jobs"]["session"], 1)
        bad = self.run_audit([row(event_source="system_jobs")])
        self.assertEqual(bad["issue_counts"]["scheduler_actor_not_system"], 1)

    def test_self_close_session_and_unknown_subject_rules_are_checked(self):
        result = self.run_audit([row(1, action="close_session", action_target="<user:900001>"),
            row(2, action="close_session", action_target="<user:900002>"), row(3, action="delete_app", action_target="")])
        self.assertEqual(result["row_accounting"]["valid_records"], 1)
        self.assertEqual(result["issue_counts"]["self_session_target_must_be_blank"], 1)
        self.assertEqual(result["issue_counts"]["action_target_semantics_mismatch"], 1)

    def test_unknown_verbs_and_channels_are_masked_not_attack_labels(self):
        secret_like = "unpublished_login_failure_900001"
        result = self.run_audit([row(action=secret_like, event_source="unpublished_channel_900001")])
        self.assertEqual(result["action_counts"][audit.UNKNOWN_BUCKET], 1)
        self.assertEqual(result["vocabulary_discrepancies_by_field"], {"action": 1, "event_source": 1})
        public = json.dumps(result)
        for value in (secret_like, "unpublished_channel_900001", "<user:900001>", "<session:900001>", "<ip:900001>"):
            self.assertNotIn(value, public)

    def test_token_types_action_data_and_mobile_vocabulary_fail_explicitly(self):
        result = self.run_audit([row(action="assign_role", action_target="<user:900002>", action_data="<group:900001>",
            session="<user:900001>", geo_ip="<country:900001>", is_mobile="False")])
        self.assertEqual(result["row_accounting"]["invalid_records"], 1)
        self.assertEqual(result["issue_counts"]["action_data_semantics_mismatch"], 1)
        self.assertEqual(result["issue_counts"]["invalid_session"], 1)
        self.assertEqual(result["issue_counts"]["invalid_geo_ip"], 1)
        self.assertEqual(result["vocabulary_discrepancies_by_field"]["is_mobile"], 1)

    def test_administration_channel_and_opaque_role_do_not_establish_privilege(self):
        result = self.run_audit([row(event_source="admin_console", action="assign_role", action_target="<user:900002>", action_data="<role:900005>")])
        self.assertEqual(result["row_accounting"]["valid_records"], 1)
        cap = result["capability_report"]["schema_support"]
        self.assertFalse(cap["independently_verified_business_roles"]);self.assertFalse(cap["initial_role_membership_snapshot"])

    def test_numeric_surrogate_duplicates_and_source_local_order_are_diagnostics(self):
        result = self.run_audit([row("1"), row("01", timestamp="2022-01-03T12:29:00"), row(3, timestamp="2022-01-03T12:29:00")])
        self.assertEqual(result["issue_counts"]["duplicate_event_id"], 1)
        self.assertEqual(result["unique_counts"]["surrogate_event_ids"], 2)
        self.assertEqual(result["timestamp_diagnostics"]["backward_adjacent_records"], 1)
        self.assertEqual(result["timestamp_diagnostics"]["equal_adjacent_records"], 1)
        self.assertEqual(result["timestamp_diagnostics"]["maximum_backward_source_local_seconds"], 60)

    def test_timestamp_timezone_is_not_invented_or_stripped(self):
        result = self.run_audit([row(timestamp="2022-01-03T12:30:00Z")])
        self.assertEqual(result["issue_counts"]["invalid_source_local_timestamp"], 1)
        self.assertEqual(result["row_accounting"]["valid_timestamp_records"], 0)
        self.assertIsNone(result["timestamp_diagnostics"]["minimum_source_local_timestamp"])

    def test_fixed_calendar_boundaries_overlap_and_new_identity_counts(self):
        rows = [row(1, timestamp="2023-06-30T23:59:59"), row(2, timestamp="2023-07-01T00:00:00"),
            row(3, timestamp="2024-01-31T23:59:59", actor="<user:900002>", session="<session:900002>"),
            row(4, timestamp="2024-02-01T00:00:00"), row(5, timestamp="2024-10-26T00:00:00")]
        result = self.run_audit(rows);parts = result["calendar_strata"]
        self.assertEqual([parts[x]["records_with_valid_timestamp"] for x in ("early", "middle", "late")], [1, 2, 1])
        self.assertEqual([parts[x]["user_actors_new_from_all_earlier_strata"] for x in ("early", "middle", "late")], [1, 1, 0])
        self.assertEqual(result["strata_overlap"][0]["shared_sessions"], 1)
        self.assertEqual(result["row_accounting"]["outside_fixed_calendar_records"], 1)
        self.assertEqual(result["daily_rates"]["days_with_records"], 4)
        self.assertTrue(result["calendar_gaps"]["runs"])
        self.assertIn("not_healthy_idle", result["calendar_gaps"]["semantics"])

    def test_malformed_width_is_counted_without_alignment_guess(self):
        result = self.run_audit([row(1), row(2)[:-1], row(3)+["unreserved_extra_field"]])
        counts = result["row_accounting"]
        self.assertEqual(counts["parsed_records"], 3);self.assertEqual(counts["exact_width_records"], 1)
        self.assertEqual(counts["malformed_column_records"], 2)
        self.assertEqual(sum(result["event_source_counts"].values()), 1)

    def test_bad_csv_suffix_preserves_prefix_and_never_claims_remaining_rows(self):
        prefix = csv_bytes([row()]);result = self.run_audit(raw=prefix+b'"unclosed quoted suffix\n')
        self.assertFalse(result["complete_input_parsed"])
        self.assertEqual(result["row_accounting"]["valid_records"], 1)
        self.assertEqual(result["row_accounting"]["unparsed_structural_error_records"], 1)
        self.assertNotIn("unclosed quoted", json.dumps(result))

    def test_invalid_utf8_suffix_does_not_erase_an_earlier_valid_prefix(self):
        result = self.run_audit(raw=csv_bytes([row()])+b'\xff,unparseable\n')
        self.assertFalse(result["complete_input_parsed"])
        self.assertEqual(result["row_accounting"]["valid_records"], 1)
        self.assertEqual(result["row_accounting"]["unparsed_structural_error_records"], 1)

    def test_oversized_physical_line_is_bounded_before_decoding(self):
        with patch.object(audit, "MAX_PHYSICAL_LINE_BYTES", 1000):
            result = self.run_audit(raw=csv_bytes([row()])+b'x'*1001+b'\n')
        self.assertFalse(result["complete_input_parsed"])
        self.assertEqual(result["row_accounting"]["valid_records"], 1)

    def test_field_and_row_bounds_stop_explicitly(self):
        result = self.run_audit([row(1), row(2, os_version="x"*(audit.MAX_FIELD_CHARS+1))])
        self.assertFalse(result["complete_input_parsed"])
        self.assertEqual(result["row_accounting"]["valid_records"], 1)
        with patch.object(audit, "MAX_ROWS", 2):result = self.run_audit([row(1), row(2), row(3)])
        self.assertEqual(result["row_accounting"]["parsed_records"], 3)
        self.assertEqual(result["row_accounting"]["valid_records"], 2)
        self.assertEqual(result["row_accounting"]["unaggregated_capacity_records"], 1)

    def test_token_budget_does_not_publish_partial_or_raw_id_inventory(self):
        with patch.object(audit, "MAX_UNIQUE_TOKENS", 1):result = self.run_audit([row()])
        self.assertEqual(result["failure"], "typed_token_inventory_capacity")
        self.assertEqual(result["row_accounting"]["unaggregated_capacity_records"], 1)
        self.assertEqual(result["unique_counts"]["user_actors"], 0)
        self.assertNotIn("<user:900001>", json.dumps(result))

    def test_token_storage_reuses_exact_strings_across_calendar_sets(self):
        counts = audit._Counts(audit.load_protocol())
        for i, instant in enumerate(("2022-01-03T12:30:00", "2023-08-03T12:30:00", "2024-08-03T12:30:00")):
            values = [value.encode().decode() for value in row(i, timestamp=instant)]
            counts.row(values)
        canonical_actor = counts.tokens["<user:900001>"]
        self.assertIs(next(iter(counts.actor_users)), canonical_actor)
        for name in counts.strata:self.assertIs(next(iter(counts.strata[name]["actors"])), canonical_actor)

    def test_sha_and_publisher_integrity_fail_before_csv_parser(self):
        self.path.write_bytes(csv_bytes([row()]))
        with patch.object(audit.csv, "reader", side_effect=AssertionError("must not parse")):
            with self.assertRaisesRegex(audit.AuditRefused, "sha256_mismatch_before_csv_parse"):
                audit.audit_csv(self.path, expected_sha256="0"*64, software_fixture=True)
            with self.assertRaisesRegex(audit.AuditRefused, "publisher_size_or_md5"):
                audit.audit_csv(self.path)
        expected = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.assertEqual(audit.audit_csv(self.path, expected_sha256=expected, software_fixture=True)["source_integrity"]["sha256"], expected)

    def test_in_place_same_size_rewrite_with_restored_mtime_cannot_keep_old_source_pin(self):
        self.path.write_bytes(csv_bytes([row()]))
        original_source = audit._source
        def swap_after_hash(*args, **kwargs):
            result = original_source(*args, **kwargs);before = self.path.stat()
            self.path.write_bytes(self.path.read_bytes().replace(b'log_in', b'foobar'))
            os.utime(self.path, ns=(before.st_atime_ns, before.st_mtime_ns))
            return result
        with patch.object(audit, "_source", side_effect=swap_after_hash):
            result = audit.audit_csv(self.path, software_fixture=True)
        self.assertFalse(result["complete_input_parsed"])
        self.assertEqual(result["failure"], "source_changed_during_parse")
        self.assertFalse(result["source_integrity"]["source_unchanged_after_parse"])
        self.assertFalse(result["source_integrity"]["parse_pass_sha256_matches_preparse"])
        self.assertNotEqual(result["source_integrity"]["sha256"], result["source_integrity"]["parse_pass_sha256"])

    def test_exact_header_and_fixture_boolean_are_required(self):
        with self.assertRaisesRegex(audit.AuditRefused, "17_column_header"):
            self.run_audit(raw=csv_bytes([row()], header=tuple(reversed(audit.HEADER))))
        self.path.write_bytes(csv_bytes([row()]))
        with self.assertRaisesRegex(audit.AuditRefused, "fixture_type"):
            audit.audit_csv(self.path, software_fixture=1)

    def test_output_is_new_and_outside_repository(self):
        result = self.run_audit([row()]);output = Path(self.temp.name)/"aggregate.json"
        pin = audit.write_new_report(output, result)
        self.assertEqual(hashlib.sha256(output.read_bytes()).hexdigest(), pin)
        with self.assertRaises(FileExistsError):audit.write_new_report(output, result)
        with self.assertRaisesRegex(audit.AuditRefused, "outside_git_repository"):
            audit.write_new_report(audit.ROOT/"must-not-create-iam-report.json", result)

    def test_cli_refuses_unusable_output_before_source_parsing(self):
        output = Path(self.temp.name)/"existing.json";output.write_text("keep", encoding="utf-8")
        with patch.object(audit, "audit_csv", side_effect=AssertionError("source must remain unread")), redirect_stderr(io.StringIO()):
            self.assertEqual(audit.main([str(self.path), "--output", str(output)]), 2)
            self.assertEqual(audit.main([str(self.path), "--output", str(audit.ROOT/"must-not-create-iam-report.json")]), 2)


if __name__ == "__main__":unittest.main()
