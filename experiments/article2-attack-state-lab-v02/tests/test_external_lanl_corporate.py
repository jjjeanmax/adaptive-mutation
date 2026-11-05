"""Artificial schema/stream fixtures; no LANL downloads or performance claims."""
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import external_lanl_corporate as lanl


PIN = "a" * 64


class ExternalLanlCorporateTests(unittest.TestCase):
    def source(self, root, kind, text, *, compressed=False):
        path = root/(kind+".txt"+(".gz" if compressed else ""))
        raw = text.encode("utf-8")
        if compressed:
            raw = gzip.compress(raw, mtime=0)
        path.write_bytes(raw)
        return {"path": str(path), "sha256": hashlib.sha256(raw).hexdigest()}

    def inputs(self, root, *, auth=None, redteam=None, compressed=False):
        auth = auth if auth is not None else "10,U1@D1,U1@D1,C1,C2,Kerberos,Network,LogOn,Success\n11,U2@D1,U2@D1,C3,C4,NTLM,Network,LogOn,Fail\n"
        redteam = redteam if redteam is not None else "10,U1@D1,C1,C2\n"
        return {"auth": self.source(root, "auth", auth, compressed=compressed),
                "redteam": self.source(root, "redteam", redteam, compressed=compressed)}

    def rows(self, path):
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def test_all_five_publisher_schemas_preserve_values_unknowns_and_source_clock(self):
        examples = {
            "auth": "1,C1$@D1,U1@D1,C1,C1,Negotiate,Batch,LogOn,Success",
            "proc": "2,U1@D1,C1,P7,Start",
            "dns": "3,C1,C2",
            "flows": "4,9,C1,N123,C2,443,6,3,144",
            "redteam": "5,U1@D1,C1,C2",
        }
        for kind, line in examples.items():
            with self.subTest(kind=kind):
                record = lanl.parse_record(kind, line, file_sha256=PIN, line_number=7)
                self.assertEqual(record["source_kind"], kind)
                self.assertEqual(record["origin"], {"file_sha256": PIN, "physical_line": 7})
                self.assertEqual(record["clock"]["domain"], "publisher_relative_seconds")
                self.assertIsNone(record["clock"]["first_received_time"])
                self.assertFalse(record["clock"]["epoch_disclosed"])
                self.assertNotIn("state_label", record)
                if kind != "redteam":
                    self.assertEqual(record["annotation_status"], "not_fully_labeled")
        flow = lanl.parse_record("flows", examples["flows"], file_sha256=PIN, line_number=1)
        self.assertEqual(flow["fields"]["source_port"], "N123")
        self.assertEqual(flow["fields"]["destination_port"], "443")
        self.assertEqual(flow["fields"]["byte_count"], 144)
        unknown = lanl.parse_record("auth", ",".join(["?"] * 9), file_sha256=PIN, line_number=2)
        self.assertTrue(all(value is None for value in unknown["fields"].values()))
        self.assertEqual(len(unknown["unknown_fields"]), 9)
        self.assertEqual(unknown["annotation_status"], "not_fully_labeled")

    def test_record_identity_is_bound_to_kind_actual_file_pin_and_original_physical_line(self):
        kwargs = {"file_sha256": PIN, "line_number": 17}
        first = lanl.parse_record("dns", "7,C1,C2", **kwargs)
        self.assertEqual(first, lanl.parse_record("dns", "7,C1,C2", **kwargs))
        self.assertNotEqual(first["record_id"], lanl.parse_record("dns", "7,C1,C2", file_sha256="b"*64, line_number=17)["record_id"])
        self.assertNotEqual(first["record_id"], lanl.parse_record("dns", "7,C1,C2", file_sha256=PIN, line_number=18)["record_id"])

    def test_plain_and_gzip_prepare_without_whole_file_read_bytes_or_source_changes(self):
        for compressed in (False, True):
            with self.subTest(compressed=compressed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory);sources = self.inputs(root, compressed=compressed)
                sources["proc"] = self.source(root, "proc", "2,U1@D1,C1,P7,Start\n", compressed=compressed)
                sources["dns"] = self.source(root, "dns", "3,C1,C2\n", compressed=compressed)
                sources["flows"] = self.source(root, "flows", "4,9,C1,N123,C2,443,6,3,144\n", compressed=compressed)
                before = {name: (Path(v["path"]).read_bytes(), Path(v["path"]).stat().st_mtime_ns) for name,v in sources.items()}
                output = root/"prepared"
                with patch.object(Path, "read_bytes", side_effect=AssertionError("unbounded whole-file read refused")):
                    result = lanl.prepare(sources, output)
                self.assertEqual(result["status"], "prepared_historical_sources_with_explicit_partial_annotation_scope")
                raw = (output/"manifest.json").read_bytes();manifest = json.loads(raw)
                self.assertEqual(result["manifest_sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(set(manifest["sources"]), set(lanl.FIELDS))
                self.assertFalse(manifest["model_evaluated"])
                self.assertFalse(manifest["unmarked_events_assumed_benign"])
                self.assertFalse(manifest["state_labels_created"])
                self.assertFalse(manifest["live_latency_measured"])
                for name, values in manifest["sources"].items():
                    self.assertTrue(values["scan_complete"])
                    self.assertTrue(values["original_descriptor_unchanged"])
                    self.assertEqual(values["invalid_records"], 0)
                for name, pin in manifest["files_sha256"].items():
                    self.assertEqual(hashlib.sha256((output/name).read_bytes()).hexdigest(), pin)
                self.assertEqual(before, {name: (Path(v["path"]).read_bytes(), Path(v["path"]).stat().st_mtime_ns) for name,v in sources.items()})

    def test_partial_positive_links_remain_separate_and_user_field_roles_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = self.inputs(root,
                auth="10,U1@D1,U2@D1,C1,C2,Kerberos,Network,LogOn,Success\n"
                     "10,U3@D1,U1@D1,C1,C2,Kerberos,Network,LogOn,Success\n"
                     "10,U1@D1,U1@D1,C1,C2,Kerberos,Network,LogOn,Success\n"
                     "11,U4@D1,U4@D1,C1,C3,Kerberos,Network,LogOn,Success\n",
                redteam="10,U1@D1,C1,C2\n12,U9@D1,C5,C6\n")
            output = root/"prepared";lanl.prepare(sources, output)
            auth, annotations, links = self.rows(output/"auth.jsonl"), self.rows(output/"redteam.jsonl"), self.rows(output/"redteam-auth-links.jsonl")
            self.assertEqual(len(links), 3)
            self.assertEqual([link["matched_authentication_user_fields"] for link in links],
                             [["source_user"], ["destination_user"], ["source_user", "destination_user"]])
            self.assertEqual(len({row["record_id"] for row in auth}), 4)
            self.assertTrue(all(row["annotation_status"] == "not_fully_labeled" for row in auth))
            self.assertTrue(all("publisher_annotation" not in row and "state_label" not in row for row in auth))
            self.assertTrue(all(not row["state_label_assigned"] for row in links))
            self.assertTrue(all(row["publisher_annotation"] == "known_redteam_authentication_compromise_event" for row in annotations))
            report = json.loads((output/"manifest.json").read_bytes())
            self.assertEqual(report["partial_annotation_diagnostic"]["publisher_annotations_with_auth_key_candidates"], 1)
            self.assertEqual(report["partial_annotation_diagnostic"]["publisher_annotations_without_scanned_auth_key_candidates"], 1)
            self.assertNotIn("accuracy", report)
            self.assertNotIn("fpr", report)
            self.assertNotIn("recall", report)

    def test_missing_fields_do_not_create_a_false_positive_link_or_benign_label(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = self.inputs(root, auth=",".join(["?"]*9)+"\n", redteam="?,?,C1,C2\n")
            output=root/"prepared";lanl.prepare(sources, output)
            report=json.loads((output/"manifest.json").read_bytes())
            self.assertEqual(report["sources"]["auth"]["unknown_field_values"], 9)
            self.assertEqual(report["sources"]["auth"]["records_with_unknown_fields"], 1)
            self.assertEqual(self.rows(output/"redteam-auth-links.jsonl"), [])
            self.assertEqual(self.rows(output/"auth.jsonl")[0]["annotation_status"], "not_fully_labeled")

    def test_bad_pin_and_existing_or_git_output_refuse_before_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);sources=self.inputs(root);bad={key:dict(value) for key,value in sources.items()}
            bad["auth"]["sha256"]="0"*64
            with self.assertRaisesRegex(ValueError, "checksum"):
                lanl.prepare(bad, root/"bad-pin")
            self.assertFalse((root/"bad-pin").exists())
            with self.assertRaisesRegex(ValueError, "new absolute"):
                lanl.prepare(sources, root)
            git=root/"workspace";git.mkdir();(git/".git").mkdir()
            with self.assertRaisesRegex(ValueError, "outside Git"):
                lanl.prepare(sources, git/"prepared")
            self.assertFalse((git/"prepared").exists())

    def test_schema_error_default_preserves_failure_and_never_publishes_complete_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);sources=self.inputs(root,
                auth="10,U1@D1,U1@D1,C1,C2,Kerberos,Network,LogOn,Success\nNOT-A-VALID-RECORD\n")
            output=root/"failed"
            with self.assertRaisesRegex(ValueError, "schema error"):
                lanl.prepare(sources, output)
            self.assertFalse((output/"manifest.json").exists())
            failure=json.loads((output/"failure.json").read_bytes())
            self.assertEqual(failure["status"], "refused_partial_outputs_preserved")
            self.assertEqual(failure["sources"]["auth"]["invalid_records"], 1)
            self.assertEqual(len(self.rows(output/"auth.jsonl")), 1)
            self.assertEqual(len(self.rows(output/"schema-errors.jsonl")), 1)
            self.assertFalse(failure["state_labels_created"])

    def test_record_errors_count_and_keep_original_line_numbers_without_copying_invalid_bodies(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);sources=self.inputs(root,
                auth="10,U1@D1,U1@D1,C1,C2,Kerberos,Network,LogOn,Success\n"
                     "NOT-VALID-SENSITIVE-MARKER\n"
                     "12,U2@D1,U2@D1,C2,C3,Kerberos,Network,LogOn,Success\n")
            output=root/"recorded";lanl.prepare(sources, output, error_policy="record")
            report=json.loads((output/"manifest.json").read_bytes())
            self.assertEqual(report["sources"]["auth"]["physical_lines_scanned"], 3)
            self.assertEqual(report["sources"]["auth"]["valid_records"], 2)
            self.assertEqual(report["sources"]["auth"]["invalid_records"], 1)
            self.assertEqual([row["origin"]["physical_line"] for row in self.rows(output/"auth.jsonl")], [1,3])
            self.assertNotIn("SENSITIVE-MARKER", (output/"schema-errors.jsonl").read_text())
            self.assertEqual(self.rows(output/"schema-errors.jsonl")[0]["physical_line"], 2)

    def test_prefix_limit_is_explicit_not_a_complete_corporate_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);sources=self.inputs(root);output=root/"prefix"
            lanl.prepare(sources, output, max_lines_per_source=1)
            report=json.loads((output/"manifest.json").read_bytes())
            self.assertFalse(report["sources"]["auth"]["scan_complete"])
            self.assertEqual(report["sources"]["auth"]["stop_reason"], "max_lines_prefix_limit")
            self.assertEqual(report["sources"]["auth"]["physical_lines_scanned"], 1)
            self.assertFalse(report["model_evaluated"])
            self.assertFalse(report["live_latency_measured"])

    def test_decompressed_line_input_and_output_bounds_refuse_without_normal_state(self):
        for kwargs in ({"max_decompressed_bytes_per_source":30}, {"max_line_bytes":20},
                       {"max_input_bytes_per_source":5}, {"max_output_bytes":10}):
            with self.subTest(bounds=kwargs), tempfile.TemporaryDirectory() as directory:
                root=Path(directory);sources=self.inputs(root, compressed=True);output=root/"limited"
                with self.assertRaises(ValueError):lanl.prepare(sources, output, **kwargs)
                self.assertFalse((output/"manifest.json").exists())
                if (output/"failure.json").exists():
                    failure=json.loads((output/"failure.json").read_bytes())
                    self.assertEqual(failure["status"], "refused_partial_outputs_preserved")
                    self.assertFalse(failure["state_labels_created"])

    def test_invalid_source_fields_and_bounds_are_refused(self):
        cases=[("auth", "0,U1,U1,C1,C2,K,N,L,Success"), ("flows", "1,-1,C1,N1,C2,443,6,1,1"),
               ("dns", "1.5,C1,C2"), ("proc", "1,U1,C1,P1"), ("redteam", "1,,C1,C2"),
               ("auth", "1,"+"X"*513+",U1,C1,C2,K,N,L,Success"), ("dns", "1,C1,C2\n")]
        for kind,line in cases:
            with self.subTest(kind=kind,line=line[:40]), self.assertRaises(ValueError):
                lanl.parse_record(kind,line,file_sha256=PIN,line_number=1)
        with self.assertRaises(ValueError):lanl.parse_record("dns","1,C1,C2",file_sha256=PIN,line_number=True)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);sources=self.inputs(root)
            for kwargs in ({"max_lines_per_source":True}, {"max_errors":0}, {"error_policy":"benign"}):
                with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                    lanl.prepare(sources,root/"invalid",**kwargs)
            missing=dict(sources);missing.pop("redteam")
            with self.assertRaises(ValueError):lanl.prepare(missing,root/"missing")

    def test_cli_help_and_optional_source_pair_validation_are_inert(self):
        source=Path(lanl.__file__)
        result=subprocess.run([sys.executable,str(source),"--help"],capture_output=True,text=True)
        self.assertEqual(result.returncode,0)
        self.assertIn("--auth-sha256",result.stdout)
        self.assertIn("--max-output-bytes",result.stdout)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);sources=self.inputs(root);output=root/"not-created"
            args=[sys.executable,str(source),"--auth",sources["auth"]["path"],"--auth-sha256",sources["auth"]["sha256"],
                  "--redteam",sources["redteam"]["path"],"--redteam-sha256",sources["redteam"]["sha256"],
                  "--proc",sources["auth"]["path"],"--output",str(output)]
            result=subprocess.run(args,capture_output=True,text=True)
            self.assertEqual(result.returncode,2)
            self.assertFalse(output.exists())


if __name__=="__main__":
    unittest.main()
