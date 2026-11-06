"""Authority-free lexical/index contracts; no native host or source admission."""
import copy
import hashlib
from pathlib import Path
import random
import sys
import unittest
import uuid

SOURCE = Path(__file__).resolve().parents[1] / "deployment/native-state-sensor-v3"
sys.path.insert(0, str(SOURCE))
import native_audit_index_v3b as index
import evidence_v3 as frozen


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def line(kind, body, serial=7, when="1700000000.100", ending="\n"):
    return f"type={kind} msg=audit({when}:{serial}): {body}{ending}".encode()


def syscall(serial=7, number=63):
    return line("SYSCALL", f'arch=c000003e syscall={number} success=yes exit=0 pid=23 uid=62020 key="lab02_native_v3_uid"', serial)


class NativeAuditTailIndexV3bTests(unittest.TestCase):
    def setUp(self):
        self.key = {"profile_canonical_sha256": "a" * 64, "provider_module_sha256": "b" * 64,
                    "source_epoch": {"asset_id": "INTERNAL", "boot_id": str(uuid.uuid4()), "producer_id": str(uuid.uuid4())},
                    "audit_device": 8, "audit_inode": 900, "audit_start_offset": 500}
        self.custody = "c" * 64

    def create(self, **limits):
        return index.NativeAuditTailIndexV3b(self.key, custody_sha256=self.custody, **limits)

    def append(self, cache, raw, counter=1, **changes):
        args = {"key": self.key, "custody_sha256": self.custody, "raw_receipt_epoch": 100 + counter / 1000,
                "capture_sha256": sha(b"capture" + str(counter).encode()), "receipt_sha256": sha(b"receipt" + str(counter).encode())}
        args.update(changes)
        return cache.append_cumulative(raw, **args)

    def test_every_seeded_byte_chunk_matches_both_frozen_full_prefix_parsers(self):
        raw = b"unrelated\rignored prefix\n" + syscall()
        raw += line("PROCTITLE", "proctitle=707974686f6e", ending="\r\n")
        raw += syscall(8, 257) + line("PATH", 'item=0 name="/tmp/тест" inode=3 dev=08:01', 8)
        raw += line("PATH", 'item=1 name="/srv/lab02-native/fixture.bin" inode=4 dev=08:01', 8)
        raw += syscall(9, 59) + line("EXECVE", 'argc=1 a0="/usr/bin/python3"', 9)
        raw += b"trailing UTF-8 fragment \xd0"
        for seed in range(40):
            with self.subTest(seed=seed):
                rng = random.Random(seed); cache = self.create(); end = 0; count = 0
                while end < len(raw):
                    end = min(len(raw), end + rng.randint(1, 41)); count += 1
                    self.append(cache, raw[:end], count)
                    self.assertEqual(cache.records(), frozen.parse_audit_records(raw[:end], 500))
                    self.assertEqual(cache.groups(), frozen.parse_audit(raw[:end], 500))
                self.assertEqual(cache.diagnostics()["lexically_parsed_bytes"], raw.rfind(b"\n") + 1)

    def test_partial_line_first_receipt_is_when_LF_first_arrives(self):
        raw = syscall(); cache = self.create()
        self.assertEqual(self.append(cache, raw[:-1], 1), ())
        observations = self.append(cache, raw, 2)
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]["first_raw_receipt_epoch"], 100.002)
        self.assertEqual(observations[0]["first_capture_sha256"], sha(b"capture2"))
        self.assertEqual(observations[0]["record"]["absolute_start"], 500)
        self.assertEqual(observations[0]["record"]["absolute_end"], 500 + len(raw))

    def test_CRLF_and_utf8_fragments_are_held_until_complete_LF(self):
        raw = line("PATH", 'item=0 name="/tmp/тест"', ending="\r\n")
        cache = self.create()
        for n, end in enumerate((raw.index(b"\xd1") + 1, len(raw) - 1, len(raw)), 1):
            self.append(cache, raw[:end], n)
            self.assertEqual(cache.records(), frozen.parse_audit_records(raw[:end], 500))

    def test_LF_span_cap_includes_delimiter_and_embedded_CR_cannot_bypass_it(self):
        cache = self.create(max_line_bytes=32)
        self.append(cache, b"x" * 31 + b"\n")
        self.assertEqual(cache.diagnostics()["source_bytes"], 32)
        for raw in (b"x" * 32 + b"\n", b"x" * 20 + b"\r" + b"y" * 20 + b"\n"):
            cache = self.create(max_line_bytes=32)
            with self.subTest(raw=raw), self.assertRaisesRegex(index.AuditIndexRefusal, "line_byte_capacity"):
                self.append(cache, raw)
            self.assertTrue(cache.diagnostics()["halted"])
            self.assertEqual(cache.diagnostics()["source_bytes"], 0)
            self.assertEqual(cache.diagnostics()["lexical_parse_calls"], 0)

    def test_late_EXECVE_PATH_and_optional_PROCTITLE_preserve_prior_line_receipts(self):
        raw = syscall(number=59); cache = self.create(); first = self.append(cache, raw, 1)
        old_groups = cache.groups()
        raw += line("EXECVE", 'argc=1 a0="/usr/bin/python3"')
        self.append(cache, raw, 2)
        raw += line("PATH", 'item=0 name="/tmp/a"') + line("PROCTITLE", "proctitle=7079")
        self.append(cache, raw, 3)
        self.assertEqual(cache.groups(), frozen.parse_audit(raw, 500))
        self.assertEqual(cache.observations()[0], first[0])
        self.assertEqual(old_groups[0]["end"], len(syscall(number=59)))
        self.assertGreater(cache.groups()[0]["end"], old_groups[0]["end"])

    def test_duplicate_required_companions_and_SYSCALL_halt_like_frozen_parser(self):
        for extra in (syscall(), line("EXECVE", 'argc=1 a0="x"') * 2,
                      line("SOCKADDR", "saddr=02000000") * 2,
                      line("PATH", 'item=0 name="/tmp/a"') + line("PATH", 'item=0 name="/tmp/b"')):
            cache = self.create(); self.append(cache, syscall(), 1)
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                frozen.parse_audit(syscall() + extra, 500)
            with self.assertRaises(index.AuditIndexRefusal): self.append(cache, syscall() + extra, 2)
            self.assertTrue(cache.diagnostics()["halted"])
            self.assertEqual(cache.diagnostics()["record_count"], 1)
            with self.assertRaisesRegex(index.AuditIndexRefusal, "halted"): cache.records()

    def test_companion_conflict_before_SYSCALL_becomes_fatal_when_relevant(self):
        raw = line("EXECVE", 'argc=1 a0="x"') * 2; cache = self.create()
        self.append(cache, raw, 1); self.assertEqual(cache.groups(), [])
        with self.assertRaisesRegex(index.AuditIndexRefusal, "duplicate.*EXECVE"):
            self.append(cache, raw + syscall(number=59), 2)

    def test_every_bound_identity_change_invalidates_the_index(self):
        variants = []
        for field in ("profile_canonical_sha256", "provider_module_sha256", "audit_device", "audit_inode", "audit_start_offset"):
            key = copy.deepcopy(self.key); key[field] = "f" * 64 if field.endswith("sha256") else key[field] + 1; variants.append(key)
        for field in ("boot_id", "producer_id", "asset_id"):
            key = copy.deepcopy(self.key); key["source_epoch"][field] = "DMZ" if field == "asset_id" else str(uuid.uuid4()); variants.append(key)
        for changed in variants:
            cache = self.create(); self.append(cache, syscall(), 1)
            with self.subTest(changed=changed), self.assertRaisesRegex(index.AuditIndexRefusal, "epoch_changed"):
                self.append(cache, syscall(), 2, key=changed)
            self.assertEqual(cache.diagnostics()["record_count"], 1)

    def test_rotation_custody_truncation_and_prefix_conflict_are_failclosed(self):
        for raw, changes, reason in ((syscall()[:-1], {}, "truncated"),
                                     (b"X" + syscall()[1:], {}, "prefix_changed"),
                                     (syscall(), {"custody_sha256": "d" * 64}, "custody_changed")):
            cache = self.create(); self.append(cache, syscall(), 1)
            with self.subTest(reason=reason), self.assertRaisesRegex(index.AuditIndexRefusal, reason):
                self.append(cache, raw, 2, **changes)
            self.assertTrue(cache.diagnostics()["refusal"]["external_original_capture_retention_required"])

    def test_custody_digest_excludes_only_growing_audit_size(self):
        snapshot = {"audit_file_custody_before": {"size": 10, "mode": 0o640, "inode": 1},
                    "custody": {"code": "same"}, "listener_binding": {"pid": 3}}
        digest = index.custody_digest(snapshot); snapshot["audit_file_custody_before"]["size"] = 20
        self.assertEqual(index.custody_digest(snapshot), digest)
        for field in ("mode", "inode"):
            changed = copy.deepcopy(snapshot); changed["audit_file_custody_before"][field] += 1
            self.assertNotEqual(index.custody_digest(changed), digest)
        changed = copy.deepcopy(snapshot); changed["listener_binding"]["pid"] = 4
        self.assertNotEqual(index.custody_digest(changed), digest)

    def test_duplicate_acquisition_is_idempotent_but_conflicting_receipt_is_fatal(self):
        cache = self.create(); self.append(cache, syscall(), 1)
        self.assertEqual(self.append(cache, syscall(), 1), ())
        self.assertEqual(cache.diagnostics()["ingest_count"], 1)
        with self.assertRaisesRegex(index.AuditIndexRefusal, "receipt_conflict"):
            self.append(cache, syscall(), 1, capture_sha256="f" * 64)

    def test_receipt_regression_nonfinite_boolean_and_missing_provenance_refuse(self):
        for value in (99, float("nan"), float("inf"), True):
            cache = self.create(); self.append(cache, syscall(), 1)
            with self.subTest(value=value), self.assertRaises(index.AuditIndexRefusal):
                self.append(cache, syscall(), 2, raw_receipt_epoch=value)
        cache = self.create()
        with self.assertRaisesRegex(index.AuditIndexRefusal, "digest"):
            self.append(cache, syscall(), 1, receipt_sha256=None)

    def test_byte_record_ingest_line_and_retention_limits_do_not_evict_or_commit(self):
        cases = [({"max_records": 1}, syscall() + syscall(8), "record_inventory"),
                 ({"max_retained_bytes": 100}, syscall(), "retained_inventory"),
                 ({"max_source_bytes": 64, "max_line_bytes": 64}, syscall(), "source_byte"),
                 ({"max_line_bytes": 32}, b"x" * 33, "line_byte")]
        for limits, raw, reason in cases:
            cache = self.create(**limits)
            with self.subTest(reason=reason), self.assertRaisesRegex(index.AuditIndexRefusal, reason): self.append(cache, raw)
            self.assertEqual(cache.diagnostics()["source_bytes"], 0)
        cache = self.create(max_ingests=1); self.append(cache, b"", 1)
        with self.assertRaisesRegex(index.AuditIndexRefusal, "acquisition_inventory"): self.append(cache, b"", 2)
        cache = self.create(max_retention_s=1); self.append(cache, syscall(), 1)
        with self.assertRaisesRegex(index.AuditIndexRefusal, "retention_span"): self.append(cache, syscall(), 2, raw_receipt_epoch=102)

    def test_malformed_completed_lines_halt_without_mutating_prior_output(self):
        for malformed in (line("PATH", 'name="unclosed'), line("PATH", "name=x name=y"), b"\xff\n"):
            cache = self.create(); prior = self.append(cache, syscall(), 1)
            with self.subTest(malformed=malformed), self.assertRaises(ValueError): frozen.parse_audit_records(syscall() + malformed, 500)
            with self.assertRaisesRegex(index.AuditIndexRefusal, "malformed"): self.append(cache, syscall() + malformed, 2)
            self.assertEqual(cache.diagnostics()["record_count"], 1)
            self.assertEqual(prior[0]["record"], frozen.parse_audit_records(syscall(), 500)[0])

    def test_accessors_return_copies_and_mint_no_source_authority(self):
        cache = self.create(); observations = self.append(cache, syscall(), 1)
        observations[0]["record"]["fields"]["pid"] = "changed"
        cache.records()[0]["fields"]["pid"] = "changed"
        cache.groups()[0]["records"][0]["fields"]["pid"] = "changed"
        self.assertEqual(cache.records(), frozen.parse_audit_records(syscall(), 500))
        self.assertEqual(cache.groups(), frozen.parse_audit(syscall(), 500))
        self.assertFalse(hasattr(cache, "authorized_record"))
        self.assertEqual(cache.diagnostics()["authority"], "none")
        empty = self.create(); self.append(empty, b"", 1)
        self.assertEqual(empty.records(), []); self.assertEqual(empty.groups(), [])
        self.assertTrue(empty.diagnostics()["empty_input_establishes_no_q0_or_healthy_idle"])

    def test_bad_key_and_bound_aliases_fail_before_any_index_exists(self):
        key = copy.deepcopy(self.key); key["audit_device"] = True
        with self.assertRaisesRegex(index.AuditIndexRefusal, "integer"): index.NativeAuditTailIndexV3b(key, custody_sha256=self.custody)
        with self.assertRaisesRegex(index.AuditIndexRefusal, "integer"): self.create(max_records=True)


if __name__ == "__main__":
    unittest.main()
