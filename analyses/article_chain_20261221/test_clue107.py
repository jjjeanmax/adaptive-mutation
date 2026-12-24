"""Offline tests, no network and no real event rows."""

import hashlib
import json
import struct
import unittest
import zlib
from unittest.mock import Mock, patch

if __package__:
    from . import clue107 as audit
else:
    import clue107 as audit


def encode(*rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


class CoverageTest(unittest.TestCase):
    def test_exact_slice_and_no_proxy_fields(self):
        event = dict(type="file_accessed", params={"path": "omitted"}, id=1,
                     uid="private", time="2000-01-01T00:00:00Z")
        rows = encode({"type": "different"}, event) + b"bad\n"
        result = audit.aggregate(rows, 2)
        counters = result["file_accessed"]
        self.assertEqual(result["records"], 2)
        for field in ("access", "path_only_params", "known_root_only", "event_time_iso"):
            self.assertEqual(counters[field], 1)
        for field in ("has_received_ns", "session_task", "http_triple", "task_interval"):
            self.assertEqual(counters[field], 0)
        for value in ("private", "omitted", "2000-01-01"):
            self.assertNotIn(value, json.dumps(result))

    def test_same_event_required(self):
        left = dict(type="file_accessed", params={"bytes": 0}, method="GET", status=200)
        right = dict(type="file_accessed", params={}, task_start_ns=0, task_end_ns=11,
                     received_ns=5, session="test", task="job")
        both = right | left
        counters = audit.aggregate(encode(left, right, both, both | {"task": None}), 4)["file_accessed"]
        for field in ("http_triple", "task_interval", "has_bytes", "has_received_ns"):
            self.assertEqual(counters[field], 3)
        self.assertEqual(counters["http_interval_receipt"], 2)
        self.assertEqual(counters["http_interval_receipt_with_key"], 1)

    def test_missing_or_malformed_record_fails(self):
        for data in (b"", b'{"type":"x"}', b'{"type":"x","type":"x"}\n', b"{}\n",
                     encode({"type": "file_accessed", "params": []})):
            with self.assertRaises(ValueError):
                audit.aggregate(data, 1)

    def test_strict_http_validation(self):
        response = Mock(status=206)
        response.geturl.return_value = audit.URL
        response.read.return_value = b"abc"
        response.headers = {"Content-Range": f"bytes 0-2/{audit.ARCHIVE_BYTES}",
                            "Content-Length": "3"}
        digest = hashlib.sha256(b"abc").hexdigest()
        with patch.object(audit, "PREFIX_BYTES", 3), patch.object(audit, "PREFIX_SHA256", digest):
            self.assertEqual(audit.read_prefix(response), b"abc")
            response.read.assert_called_once_with(3)
            for content in (b"ab", b"abd"):
                response.read.return_value = content
                with self.assertRaises(ValueError):
                    audit.read_prefix(response)
            response.read.reset_mock()
            for headers in ({"Content-Range": "bytes 1-3/4"}, {"Content-Length": "4"},
                            {"Content-Encoding": "gzip"}):
                with patch.dict(response.headers, headers), self.assertRaises(ValueError):
                    audit.read_prefix(response)
            response.status = 200
            with self.assertRaises(ValueError):
                audit.read_prefix(response)
            response.read.assert_not_called()

    def test_first_zip64_member(self):
        body = encode({"type": "x"})
        header = struct.pack("<4s5H3I2H", b"PK\x03\x04", 45, 0, 8, 0, 0, 0,
                             0xFFFFFFFF, 0xFFFFFFFF, 9, 20)
        extra = struct.pack("<HHQQ", 1, 16, 14_862_210_499, 635_105_368)
        payload = header + b"x"*9 + extra + zlib.compress(body, wbits=-15)
        self.assertEqual(audit.inflate(payload), body)
        with self.assertRaises(ValueError):
            audit.inflate(b"!" + payload[1:])

    def test_recorded_aggregate(self):
        result = json.loads(audit.RESULT.read_text(encoding="utf-8"))
        self.assertEqual(result["prefix_sha256"], audit.PREFIX_SHA256)
        self.assertEqual(result["records"], 100000)
        counts = result["file_accessed"]
        for name in ("access", "event_time_iso", "known_root_only", "path_only_params",
                     "scalar_root_except_params"):
            self.assertEqual(counts.pop(name), 33389)
        self.assertEqual(counts["http_interval_receipt"], 0)
        self.assertEqual(set(counts.values()), {0})


if __name__ == "__main__":
    unittest.main()
